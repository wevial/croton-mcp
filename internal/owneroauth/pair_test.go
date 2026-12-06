//go:build linux || darwin

package owneroauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/internal/owneroauth"
	"golang.org/x/oauth2"
)

// lockedBuffer is a terminal display written by one goroutine and read by another.
type lockedBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.String()
}

func TestPairWithoutBrowserLink(t *testing.T) {
	const (
		origin = "https://127.0.0.1:8787"
		form   = "application/x-www-form-urlencoded"
		prompt = "Enter the comparison code shown in the browser that started sign-in: "
	)

	root, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	parent, err := os.MkdirTemp(root, "croton-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	dir := filepath.Join(parent, "state")

	var offset atomic.Int64
	settings := owneroauth.Defaults()
	settings.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	// The registration limit exceeds the request limit, so requests are what fill up.
	settings.PendingLimit = 10
	advance := func(d time.Duration) { offset.Add(int64(d)) }
	a, err := owneroauth.Open(dir, origin, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)

	field := func(body, pattern string) string {
		t.Helper()
		match := regexp.MustCompile(pattern).FindStringSubmatch(body)
		if match == nil {
			t.Fatalf("missing %s", pattern)
		}
		return match[1]
	}
	send := func(method, path, media, body string, cookie *http.Cookie, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		if media != "" {
			r.Header.Set("Content-Type", media)
		}
		if method == http.MethodPost && strings.HasPrefix(path, "/owner/") {
			r.Header.Set("Origin", origin)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s returned HTTP %d, want %d", method, path, w.Code, status)
		}
		return w
	}
	type client struct{ id, name, redirect string }
	register := func(n int, status int) client {
		t.Helper()
		c := client{name: fmt.Sprintf("Pairing \"client\" %d.test", n), redirect: fmt.Sprintf("https://client.test/callback/%d", n)}
		body, err := json.Marshal(map[string]any{"client_name": c.name, "redirect_uris": []string{c.redirect}, "token_endpoint_auth_method": "none"})
		if err != nil {
			t.Fatal(err)
		}
		w := send("POST", "/register", "application/json", string(body), nil, status)
		if status != http.StatusCreated {
			return c
		}
		var registered struct {
			ID string `json:"client_id"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &registered); err != nil || registered.ID == "" {
			t.Fatal("registration returned no client ID")
		}
		c.id = registered.ID
		return c
	}

	// One sign-in in a browser that never opened any pairing link.
	type signin struct {
		client
		verifier, challenge, request, code, owner string
		cookie                                    *http.Cookie
	}
	authorizePath := func(s signin) string {
		return "/authorize?" + url.Values{
			"client_id": {s.id}, "redirect_uri": {s.redirect}, "response_type": {"code"}, "resource": {origin + "/mcp"},
			"code_challenge": {s.challenge}, "code_challenge_method": {"S256"}, "state": {"state.test"},
		}.Encode()
	}
	attempt := func(c client, n int) signin {
		s := signin{client: c, verifier: fmt.Sprintf("pairing.test-verifier-%02d-0123456789abcdef0123456789abcdef", n)}
		s.challenge = oauth2.S256ChallengeFromVerifier(s.verifier)
		return s
	}
	start := func(c client, n int) signin {
		t.Helper()
		s := attempt(c, n)
		w := send("GET", authorizePath(s), "", "", nil, http.StatusOK)
		s.request = field(w.Body.String(), `name="request" value="([^"]+)"`)
		for _, c := range w.Result().Cookies() {
			if strings.HasPrefix(c.Name, "croton-request-") {
				s.cookie = c
			}
		}
		// A service on another port of this host receives the cookie, so
		// its name must not reveal the request ID that signs in.
		if s.cookie == nil || strings.Contains(s.cookie.Name, s.request) {
			t.Fatal("authorization set no request cookie that hides the request ID")
		}
		page := send("POST", "/owner/signin", form, url.Values{"request": {s.request}}.Encode(), s.cookie, http.StatusOK).Body.String()
		s.code = field(page, `<strong>([^<]+)</strong>`)
		s.owner = field(page, `name="owner" value="([^"]+)"`)
		return s
	}
	finish := func(s signin, status int) *httptest.ResponseRecorder {
		t.Helper()
		return send("POST", "/owner/finish", form, url.Values{"request": {s.request}, "owner": {s.owner}}.Encode(), s.cookie, status)
	}
	approve := func(input string) (string, error) {
		var display bytes.Buffer
		err := owneroauth.Terminal(t.Context(), dir, "approve", terminal{strings.NewReader(input), &display})
		return display.String(), err
	}
	// listed reports whether approve showed all six fields of the request
	// before its prompt, and never its code.
	listed := func(display string, s signin) bool {
		t.Helper()
		if strings.Contains(display, s.code) {
			t.Fatal("approve displayed a comparison code")
		}
		fields := fmt.Sprintf("Self-reported client name: %+q\nClient ID: %+q\nFull redirect: %+q\nResource: %+q\nRequested scopes: %s\nS256 challenge: %+q\n",
			s.name, s.id, s.redirect, origin+"/mcp", owneroauth.ScopeRead, s.challenge)
		i := strings.Index(display, fields)
		return i >= 0 && i < strings.Index(display, prompt)
	}
	waitFor := func(display *lockedBuffer, text string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !strings.Contains(display.String(), text); {
			if time.Now().After(deadline) {
				t.Fatalf("approve did not print %q: %q", text, display.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	// With no window open, registration is refused. approve waits for a
	// request even before pair opens a window, and pair prints no link.
	register(0, http.StatusForbidden)
	input, typed := io.Pipe()
	t.Cleanup(func() { _ = typed.Close() })
	display := &lockedBuffer{}
	approved := make(chan error, 1)
	go func() {
		approved <- owneroauth.Terminal(t.Context(), dir, "approve", terminal{input, display})
	}()
	waitFor(display, "Waiting for a client to start sign-in")
	var paired bytes.Buffer
	if err := owneroauth.Terminal(t.Context(), dir, "pair", &paired); err != nil {
		t.Fatal(err)
	}
	if out := paired.String(); !strings.HasPrefix(out, "Pairing window open until ") || strings.Contains(out, "://") || strings.Contains(out, "#") || strings.Contains(out, "/owner/") {
		t.Fatalf("pair printed %q", out)
	}
	send("GET", "/owner/pair", "", "", nil, http.StatusNotFound)

	// approve lists the request without its code and approves the request
	// whose browser code the owner enters.
	first := start(register(1, http.StatusCreated), 1)
	waitFor(display, prompt)
	if !listed(display.String(), first) {
		t.Fatalf("approve did not list the request before the prompt: %q", display.String())
	}
	finish(first, http.StatusForbidden)
	if _, err := io.WriteString(typed, strings.ToLower(first.code)+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := <-approved; err != nil {
		t.Fatal(err)
	}

	location, err := url.Parse(finish(first, http.StatusSeeOther).Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	query := location.Query()
	if location.Scheme+"://"+location.Host+location.Path != first.redirect || query.Get("code") == "" || query.Get("state") != "state.test" || query.Get("iss") != origin {
		t.Fatal("finish did not redirect with the code")
	}
	token := send("POST", "/token", form, url.Values{
		"grant_type": {"authorization_code"}, "code": {query.Get("code")}, "client_id": {first.id},
		"redirect_uri": {first.redirect}, "resource": {origin + "/mcp"}, "code_verifier": {first.verifier},
	}.Encode(), nil, http.StatusOK)
	var issued struct {
		Access string `json:"access_token"`
	}
	if err := json.Unmarshal(token.Body.Bytes(), &issued); err != nil || issued.Access == "" {
		t.Fatal("code exchange issued no access token")
	}
	// Its registration completed one approval, so it starts no other.
	send("GET", authorizePath(attempt(first.client, 2)), "", "", nil, http.StatusForbidden)

	// A code that matches no pending request approves nothing.
	stale := start(register(2, http.StatusCreated), 3)
	advance(2 * time.Minute)
	live := start(register(3, http.StatusCreated), 4)
	shown, err := approve("NOMATCH000\n")
	if err == nil {
		t.Fatal("approved an unmatched code")
	}
	if !listed(shown, stale) || !listed(shown, live) {
		t.Fatalf("approve did not list every pending request: %q", shown)
	}
	finish(stale, http.StatusForbidden)
	finish(live, http.StatusForbidden)

	// A request older than three minutes can no longer be approved.
	advance(time.Minute + time.Second)
	shown, err = approve(stale.code + "\n")
	if err == nil {
		t.Fatal("approved an expired request")
	}
	if listed(shown, stale) || !listed(shown, live) {
		t.Fatalf("approve listed an expired request: %q", shown)
	}
	finish(stale, http.StatusForbidden)
	if _, err := approve(live.code + "\n"); err != nil {
		t.Fatal(err)
	}
	finish(live, http.StatusSeeOther)

	// With 5 requests pending, a sixth is refused and creates nothing, and
	// the 5 stay approvable. The stale client is still registered.
	// A registration's retry is refused while its request is pending, so
	// the code its first browser shows stays approvable.
	pending := []signin{start(stale.client, 5)}
	send("GET", authorizePath(attempt(stale.client, 14)), "", "", nil, http.StatusForbidden)
	spare := register(4, http.StatusCreated)
	for n := 5; n < 9; n++ {
		pending = append(pending, start(register(n, http.StatusCreated), n+1))
	}
	refused := send("GET", authorizePath(attempt(spare, 13)), "", "", nil, http.StatusServiceUnavailable)
	if !strings.Contains(refused.Body.String(), `"temporarily_unavailable"`) || len(refused.Result().Cookies()) != 0 {
		t.Fatal("sixth request was not refused as temporarily unavailable")
	}
	// At the limit a pending registration's retry is refused the same way.
	retry := send("GET", authorizePath(attempt(stale.client, 16)), "", "", nil, http.StatusServiceUnavailable)
	if !strings.Contains(retry.Body.String(), `"temporarily_unavailable"`) || len(retry.Result().Cookies()) != 0 {
		t.Fatal("a pending registration's retry at the limit was not refused as temporarily unavailable")
	}
	for n, s := range pending {
		shown, err := approve(s.code + "\n")
		if err != nil {
			t.Fatal(err)
		}
		for _, other := range pending[n:] {
			if !listed(shown, other) {
				t.Fatalf("approve did not list every pending request: %q", shown)
			}
		}
		if got := strings.Count(shown, "Client ID: "); got != len(pending)-n {
			t.Fatalf("approve listed %d requests, want %d", got, len(pending)-n)
		}
		finish(s, http.StatusSeeOther)
	}

	// approve binds the code to the requests it displayed, so a request
	// started while it waits is not approved unseen, even after the clock
	// steps back.
	listedFirst := start(register(9, http.StatusCreated), 17)
	input, typed = io.Pipe()
	t.Cleanup(func() { _ = typed.Close() })
	display = &lockedBuffer{}
	go func() {
		approved <- owneroauth.Terminal(t.Context(), dir, "approve", terminal{input, display})
	}()
	waitFor(display, prompt)
	if !listed(display.String(), listedFirst) {
		t.Fatalf("approve did not list the request before the prompt: %q", display.String())
	}
	advance(-time.Minute)
	unshown := start(register(10, http.StatusCreated), 18)
	if _, err := io.WriteString(typed, unshown.code+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := <-approved; err == nil {
		t.Fatal("approved a request approve never displayed")
	}
	finish(unshown, http.StatusForbidden)
	advance(time.Minute)
	if shown, err := approve(unshown.code + "\n"); err != nil || !listed(shown, unshown) {
		t.Fatalf("approve did not approve the displayed request: %v", err)
	}
	finish(unshown, http.StatusSeeOther)

	// Once the window closes, authorization and registration are refused
	// again, and approve keeps waiting until the owner stops it.
	late := attempt(register(11, http.StatusCreated), 15)
	advance(settings.PairingWindow)
	send("GET", authorizePath(late), "", "", nil, http.StatusForbidden)
	register(12, http.StatusForbidden)
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	var waiting bytes.Buffer
	if err := owneroauth.Terminal(ctx, dir, "approve", terminal{strings.NewReader("NOMATCH000\n"), &waiting}); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(waiting.String(), "Waiting for a client to start sign-in") {
		t.Fatalf("approve with nothing pending returned %v", err)
	}
}
