//go:build linux || darwin

package owneroauth_test

import (
	"bytes"
	"encoding/json"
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
		origin   = "https://127.0.0.1:8787"
		redirect = "https://client.test/callback"
		verifier = "pairing.test-verifier-0123456789abcdef0123456789abcdef"
		form     = "application/x-www-form-urlencoded"
		prompt   = "Enter the comparison code shown in the browser that started sign-in: "
	)
	challenge := oauth2.S256ChallengeFromVerifier(verifier)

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
	register := func(name string, status int) string {
		t.Helper()
		body, err := json.Marshal(map[string]any{"client_name": name, "redirect_uris": []string{redirect}, "token_endpoint_auth_method": "none"})
		if err != nil {
			t.Fatal(err)
		}
		w := send("POST", "/register", "application/json", string(body), nil, status)
		if status != http.StatusCreated {
			return ""
		}
		var registered struct {
			ID string `json:"client_id"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &registered); err != nil || registered.ID == "" {
			t.Fatal("registration returned no client ID")
		}
		return registered.ID
	}
	authorizePath := func(client string) string {
		return "/authorize?" + url.Values{
			"client_id": {client}, "redirect_uri": {redirect}, "response_type": {"code"}, "resource": {origin + "/mcp"},
			"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {"state.test"},
		}.Encode()
	}

	// One sign-in in a browser that never opened any pairing link.
	type signin struct {
		client, request, code, owner string
		cookie                       *http.Cookie
	}
	start := func(client string) signin {
		t.Helper()
		w := send("GET", authorizePath(client), "", "", nil, http.StatusOK)
		s := signin{client: client, request: field(w.Body.String(), `name="request" value="([^"]+)"`)}
		for _, c := range w.Result().Cookies() {
			if c.Name == "croton-request-"+s.request {
				s.cookie = c
			}
		}
		if s.cookie == nil {
			t.Fatal("authorization set no request cookie")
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
	listed := func(display string, s signin) bool {
		return strings.Contains(display, fmt.Sprintf("Client ID: %+q\n", s.client))
	}

	// With no window open, registration is refused, and pair prints no link.
	register("Closed client.test", http.StatusForbidden)
	var paired bytes.Buffer
	if err := owneroauth.Terminal(t.Context(), dir, "pair", &paired); err != nil {
		t.Fatal(err)
	}
	if out := paired.String(); !strings.HasPrefix(out, "Pairing window open until ") || strings.Contains(out, "://") || strings.Contains(out, "#") || strings.Contains(out, "/owner/") {
		t.Fatalf("pair printed %q", out)
	}
	send("GET", "/owner/pair", "", "", nil, http.StatusNotFound)

	// approve waits for a request, lists it without its code, and approves
	// the request whose browser code the owner enters.
	name := "Pairing \"client\".test"
	client := register(name, http.StatusCreated)
	input, typed := io.Pipe()
	t.Cleanup(func() { _ = typed.Close() })
	display := &lockedBuffer{}
	approved := make(chan error, 1)
	go func() {
		approved <- owneroauth.Terminal(t.Context(), dir, "approve", terminal{input, display})
	}()
	waitFor := func(text string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !strings.Contains(display.String(), text); {
			if time.Now().After(deadline) {
				t.Fatalf("approve did not print %q: %q", text, display.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitFor("Waiting for a client to start sign-in")
	first := start(client)
	waitFor(prompt)
	shown := display.String()
	for _, want := range []string{
		fmt.Sprintf("Self-reported client name: %+q\n", name), fmt.Sprintf("Client ID: %+q\n", client),
		fmt.Sprintf("Full redirect: %+q\n", redirect), fmt.Sprintf("Resource: %+q\n", origin+"/mcp"),
		"Requested scopes: " + owneroauth.ScopeRead + "\n", fmt.Sprintf("S256 challenge: %+q\n", challenge),
	} {
		if i := strings.Index(shown, want); i < 0 || i > strings.Index(shown, prompt) {
			t.Fatalf("approve did not show %q before the prompt: %q", want, shown)
		}
	}
	if strings.Contains(shown, first.code) {
		t.Fatal("approve displayed the comparison code")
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
	if location.Scheme+"://"+location.Host+location.Path != redirect || query.Get("code") == "" || query.Get("state") != "state.test" || query.Get("iss") != origin {
		t.Fatal("finish did not redirect with the code")
	}
	token := send("POST", "/token", form, url.Values{
		"grant_type": {"authorization_code"}, "code": {query.Get("code")}, "client_id": {client},
		"redirect_uri": {redirect}, "resource": {origin + "/mcp"}, "code_verifier": {verifier},
	}.Encode(), nil, http.StatusOK)
	var issued struct {
		Access string `json:"access_token"`
	}
	if err := json.Unmarshal(token.Body.Bytes(), &issued); err != nil || issued.Access == "" {
		t.Fatal("code exchange issued no access token")
	}

	// A code that matches no pending request approves nothing.
	other := register("Other client.test", http.StatusCreated)
	stale := start(other)
	advance(2 * time.Minute)
	live := start(client)
	shown, err = approve("NOMATCH000\n")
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

	// With 8 requests pending, a ninth is refused and creates nothing, and the 8 stay approvable.
	var pending []signin
	for n := range 8 {
		pending = append(pending, start([]string{client, other}[n%2]))
	}
	refused := send("GET", authorizePath(client), "", "", nil, http.StatusServiceUnavailable)
	if !strings.Contains(refused.Body.String(), `"temporarily_unavailable"`) || len(refused.Result().Cookies()) != 0 {
		t.Fatal("ninth request was not refused as temporarily unavailable")
	}
	for n, s := range pending {
		shown, err := approve(s.code + "\n")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(shown, "Client ID: "); got != len(pending)-n {
			t.Fatalf("approve listed %d requests, want %d", got, len(pending)-n)
		}
		finish(s, http.StatusSeeOther)
	}

	// Once the window closes, registration and authorization are refused again.
	advance(settings.PairingWindow)
	register("Late client.test", http.StatusForbidden)
	send("GET", authorizePath(client), "", "", nil, http.StatusForbidden)
	if _, err := approve("NOMATCH000\n"); err == nil {
		t.Fatal("approved with no window and no pending request")
	}
}
