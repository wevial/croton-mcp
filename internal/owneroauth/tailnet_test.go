//go:build linux || darwin

package owneroauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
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

	bolt "go.etcd.io/bbolt"
)

// The fake CLI records every call and answers from fixture files.
const tailnetScript = `#!/bin/sh
cd "${0%/*}"
printf '%s\n' "$*" >> calls
if [ -f "slow-$1" ]; then exec sleep 30; fi
case "$*" in
  'status --json --peers=false') exec cat status ;;
  'whois --json '*) [ "$#" = 3 ] || exit 2; exec cat whois ;;
  *) exit 2 ;;
esac
`

const (
	tailnetStatus = `{"BackendState":"Running","Self":{"ID":"nodeServer.test","UserID":7},
		"CurrentTailnet":{"Name":"owner.test","StableID":"Towner.test","MagicDNSSuffix":"tail.test"}}`
	tailnetWhois = `{"Node":{"ID":2,"StableID":"nodeLaptop.test","Name":"laptop.tail.test.","User":7},
		"UserProfile":{"ID":7,"LoginName":"owner@example.test","DisplayName":"Owner"},"CapMap":{}}`
)

type tailnetFixture struct {
	a            *Authority
	cli, private string
	client       *http.Client
	offset       *atomic.Int64
	sampled      atomic.Pointer[chan struct{}] // closed after the next clock reading
	mu           sync.Mutex
	local        string
}

func newTailnetFixture(t *testing.T, settings Settings) *tailnetFixture {
	t.Helper()
	f := &tailnetFixture{cli: t.TempDir(), offset: new(atomic.Int64)}
	f.write(t, "tailscale", tailnetScript)
	f.write(t, "status", tailnetStatus)
	f.write(t, "whois", tailnetWhois)

	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	f.private = "https://" + server.Listener.Addr().String()
	settings.Now = func() time.Time {
		now := time.Now().Add(time.Duration(f.offset.Load()))
		if sampled := f.sampled.Swap(nil); sampled != nil {
			close(*sampled)
		}
		return now
	}
	settings.Tailnet = Tailnet{Origin: f.private, CLI: filepath.Join(f.cli, "tailscale"), TailnetID: "Towner.test", Owner: 7}
	f.a = openTest(t, privateDir(t), settings)
	server.Config.Handler = f.a.PrivateHandler(nil)
	server.StartTLS()

	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err == nil {
			f.mu.Lock()
			f.local = conn.LocalAddr().String()
			f.mu.Unlock()
		}
		return conn, err
	}
	f.client = &http.Client{Transport: transport}
	return f
}

func (f *tailnetFixture) write(t *testing.T, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.cli, name), []byte(data), 0700); err != nil {
		t.Fatal(err)
	}
}

func (f *tailnetFixture) calls(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.cli, "calls"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func (f *tailnetFixture) lastLocalAddress() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.local
}

// privateRequest reaches the dedicated listener over TLS.
func (f *tailnetFixture) privateRequest(t *testing.T, method, rawQuery string, form url.Values, origin string, headers http.Header) (int, string) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, f.private+"/owner/approve", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.URL.RawQuery = rawQuery
	for name, values := range headers {
		r.Header[name] = values
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	resp, err := f.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func (f *tailnetFixture) approve(t *testing.T, p *tailnetPending, decision string, status int) string {
	t.Helper()
	form := url.Values{"request": {p.request}, "code": {p.comparison}, "decision": {decision}}
	code, body := f.privateRequest(t, "POST", "", form, f.private, nil)
	if code != status {
		t.Fatalf("private %s returned %d, want %d", decision, code, status)
	}
	return body
}

func publicRequest(a *Authority, method, path string, form url.Values, cookies []*http.Cookie, headers http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, issuer+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", issuer)
	for name, values := range headers {
		r.Header[name] = values
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

type tailnetPending struct {
	cookies            []*http.Cookie
	owner, comparison  string
	request            string // rendered in the finish form
	approvePage        string
	clientID, redirect string
}

func (p *tailnetPending) finishForm() url.Values {
	return url.Values{"owner": {p.owner}, "request": {p.request}}
}

// signIn opens a terminal window and reaches the approval page in the
// browser that starts sign-in.
func (f *tailnetFixture) signIn(t *testing.T, scope string) *tailnetPending {
	t.Helper()
	f.a.start()
	return f.reachApproval(t, scope)
}

// unattendedSignIn starts sign-in on the public issuer without a terminal
// window and reaches the comparison code in that browser.
func (f *tailnetFixture) unattendedSignIn(t *testing.T) *tailnetPending {
	t.Helper()
	return f.reachApproval(t, "")
}

// reachApproval registers a client through DCR, signs in from the browser
// that started the request and keeps the values the approval page's finish
// form carries.
func (f *tailnetFixture) reachApproval(t *testing.T, scope string) *tailnetPending {
	t.Helper()
	status, id := publicRegister(f.a)
	if status != http.StatusCreated {
		t.Fatalf("register returned %d", status)
	}
	p := f.authorize(t, id, scope)
	f.signInRequest(t, p)
	return p
}

// authorize starts an authorization request for the client.
func (f *tailnetFixture) authorize(t *testing.T, clientID, scope string) *tailnetPending {
	t.Helper()
	p := &tailnetPending{clientID: clientID, redirect: "http://127.0.0.1:9876/callback?source=test"}
	q := authorizationQuery(p.clientID, p.redirect)
	if scope != "" {
		q.Set("scope", scope)
	}
	authorize := publicRequest(f.a, "GET", "/authorize?"+q.Encode(), nil, nil, nil)
	if authorize.Code != http.StatusOK {
		t.Fatalf("authorize returned %d", authorize.Code)
	}
	// Either lane's request cookie outlives the request by the code lifetime.
	p.cookies = authorize.Result().Cookies()
	if len(p.cookies) != 1 || p.cookies[0].MaxAge != int((requestLifetime+f.a.settings.CodeLifetime)/time.Second) {
		t.Fatal("request cookie lifetime")
	}

	started := renderedRequest.FindStringSubmatch(authorize.Body.String())
	if started == nil {
		t.Fatal("sign-in form carries no request")
	}
	p.request = started[1]
	return p
}

var renderedRequest = regexp.MustCompile(`name="request" value="([A-Za-z0-9_-]+)"`)
var renderedOwner = regexp.MustCompile(`name="owner" value="([A-Za-z0-9_-]+)"`)

// signInRequest posts the request from the browser that started it.
func (f *tailnetFixture) signInRequest(t *testing.T, p *tailnetPending) {
	t.Helper()
	signin := publicRequest(f.a, "POST", "/owner/signin", url.Values{"request": {p.request}}, p.cookies, nil)
	body := signin.Body.String()
	comparison := regexp.MustCompile(`<strong>([A-Z0-9_-]+)</strong>`).FindStringSubmatch(body)
	proof := renderedOwner.FindStringSubmatch(body)
	request := renderedRequest.FindStringSubmatch(body)
	if signin.Code != http.StatusOK || comparison == nil || proof == nil || request == nil {
		t.Fatal("public browser did not reach approval")
	}
	p.comparison, p.owner, p.request, p.approvePage = comparison[1], proof[1], request[1], body
}

func (f *tailnetFixture) finish(t *testing.T, p *tailnetPending, form url.Values, cookies []*http.Cookie, status int) *url.URL {
	t.Helper()
	w := publicRequest(f.a, "POST", "/owner/finish", form, cookies, nil)
	if w.Code != status {
		t.Fatalf("finish returned %d, want %d", w.Code, status)
	}
	if status != http.StatusSeeOther {
		return nil
	}
	callback, err := url.Parse(w.Header().Get("Location"))
	if err != nil || callback.Host != "127.0.0.1:9876" || callback.Query().Get("iss") != issuer || callback.Query().Get("code") == "" {
		t.Fatal("wrong callback")
	}
	return callback
}

// finishDuringWrite continues after approval while a mail write in flight
// holds the authority lock, and returns the callback.
func (f *tailnetFixture) finishDuringWrite(t *testing.T, p *tailnetPending) *url.URL {
	t.Helper()
	f.a.mu.Lock()
	finished := make(chan *httptest.ResponseRecorder, 1)
	go func() { finished <- publicRequest(f.a, "POST", "/owner/finish", p.finishForm(), p.cookies, nil) }()
	var w *httptest.ResponseRecorder
	select {
	case w = <-finished:
	case <-time.After(5 * time.Second):
	}
	f.a.mu.Unlock()
	if w == nil || w.Code != http.StatusSeeOther {
		t.Fatal("handoff waited for the authority lock")
	}
	callback, _ := url.Parse(w.Header().Get("Location"))
	return callback
}

// exchange redeems the code with the S256 verifier at the public token endpoint.
func (f *tailnetFixture) exchange(t *testing.T, p *tailnetPending, callback *url.URL) string {
	t.Helper()
	form := url.Values{"grant_type": {"authorization_code"}, "code": {callback.Query().Get("code")}, "client_id": {p.clientID},
		"redirect_uri": {p.redirect}, "resource": {issuer + "/mcp"}, "code_verifier": {verifier}}
	w := PostToken(f.a, form)
	var token struct {
		Access string `json:"access_token"`
		Scope  string
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &token) != nil || token.Access == "" || token.Scope != ScopeRead {
		t.Fatalf("token exchange returned %d", w.Code)
	}
	bearer, ok := f.a.Access(token.Access)
	if !ok || bearer.Client != p.clientID || len(bearer.Scopes) != 1 || bearer.Scopes[0] != ScopeRead {
		t.Fatal("tailnet pairing did not issue a read token")
	}
	return token.Access
}

func TestTailnetOwnerPairing(t *testing.T) {
	t.Run("Flow", func(t *testing.T) {
		f := newTailnetFixture(t, Defaults())
		p := f.signIn(t, "")
		if !strings.Contains(p.approvePage, "<code>"+f.private+"/owner/approve</code>") {
			t.Fatal("approval page does not offer tailnet approval")
		}
		// Another client signs in during the same window.
		other := f.reachApproval(t, "")

		status, page := f.privateRequest(t, "GET", "", nil, "", nil)
		for _, r := range []*tailnetPending{p, other} {
			if status != http.StatusOK || !strings.Contains(page, `name="request" value="`+r.request+`"`) || strings.Contains(page, r.comparison) {
				t.Fatal("private review page")
			}
		}
		if !strings.Contains(page, `value="approve"`) || !strings.Contains(page, `value="deny"`) {
			t.Fatal("private review page offers no decision")
		}
		// A request is approved only with its own comparison code.
		crossed := url.Values{"request": {p.request}, "code": {other.comparison}, "decision": {"approve"}}
		if status, _ := f.privateRequest(t, "POST", "", crossed, f.private, nil); status != http.StatusForbidden {
			t.Fatal("approved with another request's code")
		}
		if !strings.Contains(f.approve(t, p, "approve", http.StatusOK), "Continue after approval") {
			t.Fatal("approval did not send the owner back to the browser")
		}
		f.exchange(t, p, f.finish(t, p, p.finishForm(), p.cookies, http.StatusSeeOther))
		if calls := f.calls(t); len(calls) != 6 || calls[4] != "status --json --peers=false" || calls[5] != "whois --json "+f.lastLocalAddress() {
			t.Fatalf("unexpected CLI calls %q", calls)
		}

		// The terminal path still completes while tailnet approval is
		// configured, and the tailnet approval left the other request pending.
		stop, err := f.a.ListenOwner(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		p = other
		before := len(f.calls(t))
		if err := Terminal(t.Context(), filepath.Dir(f.a.db.Path()), "approve", bytes.NewBufferString(p.comparison+"\n")); err != nil {
			t.Fatal(err)
		}
		f.exchange(t, p, f.finish(t, p, p.finishForm(), p.cookies, http.StatusSeeOther))
		if len(f.calls(t)) != before {
			t.Fatal("terminal approval consulted Tailscale")
		}
	})

	t.Run("Peer", func(t *testing.T) {
		f := newTailnetFixture(t, Defaults())
		p := f.signIn(t, "")
		forwarded := http.Header{
			"X-Forwarded-For": {"100.64.0.9"}, "Forwarded": {"for=100.64.0.9"}, "X-Real-Ip": {"100.64.0.9"},
			"Tailscale-User-Login": {"owner@example.test"}, "Tailscale-User-Name": {"Owner"},
		}

		// Public routes never consult Tailscale or honour identity headers.
		for _, method := range []string{"GET", "POST"} {
			form := url.Values{"request": {p.request}, "code": {p.comparison}, "decision": {"approve"}}
			if w := publicRequest(f.a, method, "/owner/approve", form, p.cookies, forwarded); w.Code != http.StatusNotFound {
				t.Fatalf("public %s /owner/approve returned %d", method, w.Code)
			}
		}
		f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)
		if f.calls(t) != nil {
			t.Fatal("public route consulted Tailscale")
		}

		// The CLI sees the accepted connection's address, not forwarded headers.
		if status, _ := f.privateRequest(t, "GET", "", nil, "", forwarded); status != http.StatusOK {
			t.Fatalf("owner peer refused: %d", status)
		}
		local := f.lastLocalAddress()
		if calls := f.calls(t); len(calls) != 2 || calls[1] != "whois --json "+local || strings.Contains(calls[1], "100.64.0.9") {
			t.Fatalf("whois did not use the accepted peer %q", calls)
		}

		owner := strings.NewReplacer(`"User":7`, `"User":8`, `"ID":7`, `"ID":8`)
		for _, tc := range []struct{ name, file, data string }{
			{"non-owner", "whois", owner.Replace(tailnetWhois)},
			{"profile of another user", "whois", strings.Replace(tailnetWhois, `"ID":7`, `"ID":8`, 1)},
			{"tagged", "whois", strings.Replace(tailnetWhois, `"User":7`, `"User":7,"Tags":["tag:laptop"]`, 1)},
			{"shared", "whois", strings.Replace(tailnetWhois, `"User":7`, `"User":7,"Sharer":9`, 1)},
			{"serving node", "whois", strings.Replace(tailnetWhois, "nodeLaptop.test", "nodeServer.test", 1)},
			{"missing node", "whois", `{"UserProfile":{"ID":7}}`},
			{"missing identity", "whois", `{}`},
			{"case alias", "whois", strings.Replace(tailnetWhois, `"Node"`, `"node"`, 1)},
			{"duplicate node", "whois", strings.Replace(tailnetWhois, `{"Node"`, `{"Node":{"StableID":"x","User":7},"Node"`, 1)},
			{"truncated", "whois", tailnetWhois[:40]},
			{"oversize", "whois", strings.Replace(tailnetWhois, `"CapMap":{}`, `"CapMap":{"pad":"`+strings.Repeat("x", 1<<20)+`"}`, 1)},
			{"other tailnet", "status", strings.Replace(tailnetStatus, "Towner.test", "Tother.test", 1)},
			{"stopped", "status", strings.Replace(tailnetStatus, "Running", "Stopped", 1)},
			{"missing tailnet", "status", `{"BackendState":"Running","Self":{"ID":"nodeServer.test"}}`},
			{"missing serving node ID", "status", strings.Replace(tailnetStatus, `"ID":"nodeServer.test",`, "", 1)},
			{"sharee node", "whois", strings.Replace(tailnetWhois, `"User":7`, `"User":7,"Hostinfo":{"ShareeNode":true}`, 1)},
			{"status timeout", "slow-status", ""},
			{"whois timeout", "slow-whois", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f.write(t, tc.file, tc.data)
				defer func() {
					os.Remove(filepath.Join(f.cli, "slow-status"))
					os.Remove(filepath.Join(f.cli, "slow-whois"))
					f.write(t, "status", tailnetStatus)
					f.write(t, "whois", tailnetWhois)
				}()

				start := time.Now()
				if status, _ := f.privateRequest(t, "GET", "", nil, "", nil); status != http.StatusForbidden {
					t.Fatalf("private review returned %d", status)
				}
				if elapsed := time.Since(start); elapsed > tailnetLookupTimeout+time.Second {
					t.Fatalf("peer check took %v", elapsed)
				}
				if calls := f.calls(t); tc.file == "slow-whois" && !strings.HasPrefix(calls[len(calls)-1], "whois --json ") {
					t.Fatal("WhoIs did not run after status")
				}
				f.approve(t, p, "approve", http.StatusForbidden)
				f.approve(t, p, "deny", http.StatusForbidden)
				f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)
			})
		}

		// The refusals left the request pending for the owner.
		f.approve(t, p, "approve", http.StatusOK)
		f.exchange(t, p, f.finish(t, p, p.finishForm(), p.cookies, http.StatusSeeOther))
	})

	t.Run("Refuse", func(t *testing.T) {
		settings := Defaults()
		settings.RemoteWrites = true
		f := newTailnetFixture(t, settings)
		p := f.signIn(t, "")

		// GET only renders the review, whatever its query.
		form := url.Values{"request": {p.request}, "code": {p.comparison}, "decision": {"approve"}}
		if status, _ := f.privateRequest(t, "GET", form.Encode(), nil, "", nil); status != http.StatusOK {
			t.Fatalf("private review returned %d", status)
		}
		if w := publicRequest(f.a, "GET", "/owner/finish?"+p.finishForm().Encode(), nil, p.cookies, nil); w.Code != http.StatusNotFound {
			t.Fatal("GET finish")
		}
		f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)

		for _, origin := range []string{"", issuer, "https://other.test", f.private + "/"} {
			if status, _ := f.privateRequest(t, "POST", "", form, origin, nil); status != http.StatusForbidden {
				t.Fatalf("approved from Origin %q", origin)
			}
		}
		for key, value := range map[string]string{"request": "other", "code": "INCORRECT", "decision": "maybe"} {
			bad := url.Values{"request": {p.request}, "code": {p.comparison}, "decision": {"approve"}}
			bad.Set(key, value)
			if status, _ := f.privateRequest(t, "POST", "", bad, f.private, nil); status == http.StatusOK {
				t.Fatalf("approved with wrong %s", key)
			}
		}
		f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)

		f.approve(t, p, "approve", http.StatusOK)
		f.approve(t, p, "approve", http.StatusForbidden)
		other := []*http.Cookie{{Name: p.cookies[0].Name, Value: "other-browser"}}
		f.finish(t, p, p.finishForm(), nil, http.StatusForbidden)
		f.finish(t, p, p.finishForm(), other, http.StatusForbidden)
		f.finish(t, p, url.Values{"owner": {"other"}, "request": {p.request}}, p.cookies, http.StatusForbidden)
		if w := publicRequest(f.a, "POST", "/owner/finish", p.finishForm(), p.cookies, http.Header{"Origin": {f.private}}); w.Code != http.StatusForbidden {
			t.Fatal("finished from the private origin")
		}
		callback := f.finish(t, p, p.finishForm(), p.cookies, http.StatusSeeOther)
		f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)
		f.exchange(t, p, callback)

		// An expired receipt delivers nothing.
		p = f.signIn(t, "")
		f.approve(t, p, "approve", http.StatusOK)
		f.offset.Add(int64(settings.CodeLifetime))
		f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)

		// Denial closes the window and drops every pending terminal request.
		p = f.signIn(t, "")
		second := f.reachApproval(t, "")
		f.approve(t, p, "deny", http.StatusOK)
		f.approve(t, p, "approve", http.StatusForbidden)
		f.approve(t, second, "approve", http.StatusForbidden)
		f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)
		if f.a.window.clients != nil || len(f.a.requests) != 0 {
			t.Fatal("denial left the window open")
		}

		// Write scopes need terminal approval even with remote writes enabled.
		for _, scope := range []string{ScopeRead + " " + ScopeOrganize, ScopeOrganize} {
			p = f.signIn(t, scope)
			if strings.Contains(p.approvePage, "/owner/approve") {
				t.Fatal("offered tailnet approval for write scopes")
			}
			if status, _ := f.privateRequest(t, "GET", "", nil, "", nil); status != http.StatusForbidden {
				t.Fatal("private review of write scopes")
			}
			f.approve(t, p, "approve", http.StatusForbidden)
			f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)
			f.approve(t, p, "deny", http.StatusOK)
		}
	})
}

func publicRegister(a *Authority) (int, string) {
	r := httptest.NewRequest("POST", issuer+"/register", strings.NewReader(`{"redirect_uris":["`+nativeRedirect+`"],"token_endpoint_auth_method":"none"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	var out struct {
		ID string `json:"client_id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out.ID
}

// TailnetDecision is one request the owner decided on the tailnet listener.
type TailnetDecision struct {
	Client, Name, Comparison, Request string
}

// TailnetDecisions has the owner approve and then deny from the tailnet a
// terminal-window request, and then an unattended one, each from its own
// named client, on a fresh authority, and returns them in that order.
func TailnetDecisions(t *testing.T, settings Settings) []TailnetDecision {
	t.Helper()
	f := newTailnetFixture(t, settings)
	var decisions []TailnetDecision
	for _, step := range []struct {
		name, decision string
		window         bool
	}{
		{"Window approve.test", "approve", true},
		{"Window deny.test", "deny", true},
		{"Unattended approve.test", "approve", false},
		{"Unattended deny.test", "deny", false},
	} {
		if step.window {
			f.a.start()
		}
		body := `{"client_name":"` + step.name + `","redirect_uris":["` + nativeRedirect + `"],"token_endpoint_auth_method":"none"}`
		r := httptest.NewRequest("POST", issuer+"/register", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.a.ServeHTTP(w, r)
		var registered struct {
			ID string `json:"client_id"`
		}
		if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &registered) != nil {
			t.Fatalf("register returned %d", w.Code)
		}
		p := f.authorize(t, registered.ID, "")
		f.signInRequest(t, p)
		f.approve(t, p, step.decision, http.StatusOK)
		if step.decision == "approve" {
			f.finish(t, p, p.finishForm(), p.cookies, http.StatusSeeOther)
		}
		decisions = append(decisions, TailnetDecision{Client: p.clientID, Name: step.name, Comparison: p.comparison, Request: p.request})
	}
	return decisions
}

func pairedCount(t *testing.T, a *Authority) int {
	t.Helper()
	n := 0
	if err := listClients(a.db, func(pairedClient) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTailnetUnattendedPairing(t *testing.T) {
	t.Run("Flow", func(t *testing.T) {
		settings := Defaults()
		settings.RemoteWrites = true
		f := newTailnetFixture(t, settings)
		p := f.unattendedSignIn(t)
		if !strings.Contains(p.approvePage, "<code>"+f.private+"/owner/approve</code>") || strings.Contains(p.approvePage, "croton-mcp approve") {
			t.Fatal("approval page does not send the owner to the tailnet")
		}
		if w := publicRequest(f.a, "GET", "/authorize?"+authorizationQuery(p.clientID, p.redirect).Encode(), nil, nil, nil); w.Code != http.StatusForbidden {
			t.Fatal("second authorization request for one registration")
		}
		other := []*http.Cookie{{Name: p.cookies[0].Name, Value: "other-browser"}}
		if w := publicRequest(f.a, "POST", "/owner/signin", p.finishForm(), other, nil); w.Code != http.StatusForbidden {
			t.Fatal("another browser saw the comparison code")
		}

		status, page := f.privateRequest(t, "GET", "", nil, "", nil)
		if status != http.StatusOK || !strings.Contains(page, `name="request" value="`+p.request+`"`) || strings.Contains(page, p.comparison) {
			t.Fatal("private review page")
		}

		// A wrong code or the terminal cannot approve.
		wrong := url.Values{"request": {p.request}, "code": {"INCORRECT"}, "decision": {"approve"}}
		if status, _ := f.privateRequest(t, "POST", "", wrong, f.private, nil); status != http.StatusForbidden {
			t.Fatal("approved with a wrong code")
		}
		if f.a.approve(t.Context(), p.request, p.comparison, nil, false) == nil {
			t.Fatal("terminal approved without a window")
		}
		f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)

		// The client becomes durable only when its browser completes the handoff.
		f.approve(t, p, "approve", http.StatusOK)
		f.finish(t, p, p.finishForm(), other, http.StatusForbidden)
		f.finish(t, p, url.Values{"owner": {"other"}, "request": {p.request}}, p.cookies, http.StatusForbidden)
		if pairedCount(t, f.a) != 0 {
			t.Fatal("registration became durable before the browser handoff")
		}
		callback := f.finishDuringWrite(t, p)
		if pairedCount(t, f.a) != 1 {
			t.Fatal("handoff did not record the client")
		}
		f.exchange(t, p, callback)

		// Write scopes cannot start here, and the refusal keeps the slot's request.
		_, id := publicRegister(f.a)
		q := authorizationQuery(id, p.redirect)
		q.Set("scope", ScopeRead+" "+ScopeOrganize)
		if w := publicRequest(f.a, "GET", "/authorize?"+q.Encode(), nil, nil, nil); w.Code != http.StatusForbidden {
			t.Fatal("unattended request for write scopes")
		}
		q.Del("scope")
		if w := publicRequest(f.a, "GET", "/authorize?"+q.Encode(), nil, nil, nil); w.Code != http.StatusOK {
			t.Fatal("refused write scopes consumed the request")
		}

		// Denial drops only that registration.
		p = f.unattendedSignIn(t)
		if page := f.approve(t, p, "deny", http.StatusOK); !strings.Contains(page, "Start sign-in again") || strings.Contains(page, "croton-mcp pair") {
			t.Fatal("denial page sends the owner to the terminal")
		}
		f.approve(t, p, "approve", http.StatusForbidden)
		f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)
		if f.a.unattended[p.clientID] != nil || f.a.unattended[id] == nil || pairedCount(t, f.a) != 1 {
			t.Fatal("denial changed other registrations")
		}

		// An approval expires with its registration, not a code lifetime after it.
		p = f.unattendedSignIn(t)
		f.offset.Add(int64(2*time.Minute + 45*time.Second))
		f.approve(t, p, "approve", http.StatusOK)
		f.offset.Add(int64(30 * time.Second))
		if w := publicRequest(f.a, "POST", "/owner/finish", p.finishForm(), p.cookies, nil); w.Code != http.StatusForbidden ||
			!strings.Contains(w.Body.String(), "no terminal window open, you can instead start sign-in again from your MCP client") ||
			!strings.Contains(w.Body.String(), "without running <code>croton-mcp pair</code>") {
			t.Fatal("expired handoff page does not qualify the browser retry")
		}
		if pairedCount(t, f.a) != 1 {
			t.Fatal("completed a registration after its lifetime")
		}

		// A handoff that waits on another write past the deadline records nothing.
		p = f.unattendedSignIn(t)
		f.approve(t, p, "approve", http.StatusOK)
		held, release := make(chan struct{}), make(chan struct{})
		go f.a.db.Update(func(*bolt.Tx) error { close(held); <-release; return nil })
		<-held
		free := sync.OnceFunc(func() { close(release) })
		defer free()
		// The handoff's first clock reading is its initial prune, so the entry
		// it finds is live and only the check inside the transaction can see
		// the deadline pass.
		sampled := make(chan struct{})
		f.sampled.Store(&sampled)
		done := make(chan int, 1)
		go func() {
			done <- publicRequest(f.a, "POST", "/owner/finish", p.finishForm(), p.cookies, nil).Code
		}()
		select {
		case <-sampled:
		case <-time.After(5 * time.Second):
			t.Fatal("handoff never read the clock")
		}
		f.offset.Add(int64(3 * time.Minute))
		free()
		select {
		case code := <-done:
			if code != http.StatusForbidden || pairedCount(t, f.a) != 1 {
				t.Fatal("handoff completed after its deadline")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("handoff did not return")
		}

		// A handoff sweeps codes that expired without an exchange.
		for range 2 {
			p = f.unattendedSignIn(t)
			f.approve(t, p, "approve", http.StatusOK)
			f.finish(t, p, p.finishForm(), p.cookies, http.StatusSeeOther)
			f.offset.Add(int64(settings.CodeLifetime))
		}
		codes := 0
		if err := f.a.db.View(func(tx *bolt.Tx) error {
			codes = tx.Bucket([]byte("codes")).Stats().KeyN
			return nil
		}); err != nil || codes != 1 {
			t.Fatal("handoff kept an expired code")
		}

		// A restart drops an approval that its browser has not collected.
		paired := pairedCount(t, f.a)
		p = f.unattendedSignIn(t)
		f.approve(t, p, "approve", http.StatusOK)
		f.a = reopenTest(t, f.a, filepath.Dir(f.a.db.Path()), f.a.settings)
		f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)
		if pairedCount(t, f.a) != paired {
			t.Fatal("completed a registration approved before a restart")
		}
	})

	t.Run("Limits", func(t *testing.T) {
		if status, _ := publicRegister(openTest(t, privateDir(t), Defaults())); status != http.StatusForbidden {
			t.Fatal("registered without a window or tailnet approval")
		}

		// Larger terminal settings do not widen the unattended lane.
		settings := Defaults()
		settings.PendingLimit = 9
		settings.PairingWindow = 4 * time.Minute
		f := newTailnetFixture(t, settings)
		waiting := f.unattendedSignIn(t)
		_, idle := publicRegister(f.a)
		f.offset.Add(int64(time.Minute))
		var live []string
		for range 6 {
			status, id := publicRegister(f.a)
			if status != http.StatusCreated {
				t.Fatalf("registration returned %d", status)
			}
			live = append(live, id)
		}
		if status, _ := publicRegister(f.a); status != http.StatusForbidden {
			t.Fatal("ninth pending registration")
		}
		for _, id := range append([]string{waiting.clientID, idle}, live...) {
			if f.a.unattended[id] == nil {
				t.Fatal("the refused registration displaced a live entry")
			}
		}

		// An approved registration keeps its slot until its browser collects the code.
		f.approve(t, waiting, "approve", http.StatusOK)
		if status, _ := publicRegister(f.a); status != http.StatusForbidden {
			t.Fatal("approval freed a slot before the handoff")
		}

		// A terminal window keeps its own slots while the public lane is full,
		// and the uncollected unattended approval does not block it. Denying
		// its request sends the owner back to the terminal.
		stop, err := f.a.ListenOwner(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		p := f.signIn(t, "")
		if page := f.approve(t, p, "deny", http.StatusOK); !strings.Contains(page, "croton-mcp pair") {
			t.Fatal("terminal denial page does not send the owner to the terminal")
		}

		// flood registers anonymous clients until the window refuses one,
		// starting authorization requests for them, when asked, until the
		// pending requests are full.
		flood := func(authorize bool) int {
			for n := range settings.PendingLimit + 1 {
				status, id := publicRegister(f.a)
				if status == http.StatusForbidden {
					return n
				}
				if !authorize || len(f.a.requests) == requestLimit {
					continue
				}
				if w := publicRequest(f.a, "GET", "/authorize?"+authorizationQuery(id, nativeRedirect).Encode(), nil, nil, nil); w.Code != http.StatusOK {
					t.Fatalf("window authorization returned %d", w.Code)
				}
			}
			t.Fatal("registration beyond the window's slots")
			return 0
		}

		// Anonymous registrations sent before the connector's fill the window
		// as they do without tailnet approval, so the window refuses the
		// connector. The owner opens another window and retries.
		f.a.start()
		if flood(false) != settings.PendingLimit {
			t.Fatal("window refused registrations before its slots were full")
		}
		if status, _ := publicRegister(f.a); status != http.StatusForbidden {
			t.Fatal("full window accepted the connector's registration")
		}
		p = f.signIn(t, "")
		if err := Terminal(t.Context(), filepath.Dir(f.a.db.Path()), "approve", bytes.NewBufferString(p.comparison+"\n")); err != nil {
			t.Fatal(err)
		}
		f.exchange(t, p, f.finishDuringWrite(t, p))

		// Anonymous registrations sent between the connector's registration
		// and its authorization request fill the window's registration slots,
		// and their authorization requests fill the pending requests, which
		// the larger registration limit does not widen. The connector's
		// request is refused as busy and displaces none of theirs.
		f.a.start()
		status, id := publicRegister(f.a)
		if status != http.StatusCreated {
			t.Fatalf("register returned %d", status)
		}
		if flood(true) != settings.PendingLimit-1 || len(f.a.requests) != requestLimit {
			t.Fatal("window refused registrations or requests before its slots were full")
		}
		w := publicRequest(f.a, "GET", "/authorize?"+authorizationQuery(id, nativeRedirect).Encode(), nil, nil, nil)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), `"temporarily_unavailable"`) || len(f.a.requests) != requestLimit {
			t.Fatal("window took a request beyond its pending limit")
		}

		// One of them signs in and the owner denies it from the tailnet, which
		// closes the window, so later registrations take the unattended lane again.
		var flooded string
		for id, r := range f.a.requests {
			flooded = id
			if _, _, err := f.a.signin(r.browser, id); err != nil {
				t.Fatal(err)
			}
			break
		}
		f.approve(t, &tailnetPending{request: flooded}, "deny", http.StatusOK)
		f.exchange(t, waiting, f.finish(t, waiting, waiting.finishForm(), waiting.cookies, http.StatusSeeOther))

		// The handoff frees its slot at once.
		late := f.unattendedSignIn(t)
		if status, _ := publicRegister(f.a); status != http.StatusForbidden {
			t.Fatal("handoff freed more than its slot")
		}

		// An uncollected approval frees its slot when its code lifetime ends,
		// before the registration's own three minutes.
		f.approve(t, late, "approve", http.StatusOK)
		f.offset.Add(int64(settings.CodeLifetime))
		f.finish(t, late, late.finishForm(), late.cookies, http.StatusForbidden)
		if status, _ := publicRegister(f.a); status != http.StatusCreated {
			t.Fatal("expired approval kept its slot")
		}

		// The refused and terminal registrations displaced no live entry.
		for _, id := range live {
			if w := publicRequest(f.a, "GET", "/authorize?"+authorizationQuery(id, nativeRedirect).Encode(), nil, nil, nil); w.Code != http.StatusOK {
				t.Fatal("live registration was displaced")
			}
		}

		// Each entry lives three minutes whatever the pairing window, and
		// expiry frees only its own slot.
		f.offset.Add(int64(time.Minute + 30*time.Second))
		if w := publicRequest(f.a, "GET", "/authorize?"+authorizationQuery(idle, nativeRedirect).Encode(), nil, nil, nil); w.Code != http.StatusForbidden {
			t.Fatal("authorized an expired registration")
		}
		if status, _ := publicRegister(f.a); status != http.StatusCreated {
			t.Fatal("expiry did not free capacity")
		}
		if status, _ := publicRegister(f.a); status != http.StatusForbidden {
			t.Fatal("expiry freed more than its slot")
		}
		status, page := f.privateRequest(t, "GET", "", nil, "", nil)
		if status != http.StatusOK || strings.Count(page, `name="request"`) != len(live) {
			t.Fatal("private page lists other requests")
		}
	})
}

func TestDenyLeavesReplacementWindow(t *testing.T) {
	var offset atomic.Int64
	settings := Defaults()
	settings.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	// The window closes before its requests reach three minutes.
	settings.PairingWindow = time.Minute
	a := openTest(t, privateDir(t), settings)
	a.start()
	earlier, err := a.authorize(authorizationQuery(registerClient(t, a, registration{Redirects: []string{nativeRedirect}}), nativeRedirect))
	if err != nil {
		t.Fatal(err)
	}
	a.start()
	later, err := a.authorize(authorizationQuery(registerClient(t, a, registration{Redirects: []string{nativeRedirect}}), nativeRedirect))
	if err != nil {
		t.Fatal(err)
	}

	// The private page shows and denies a terminal request only once its
	// browser has signed in.
	if len(a.tailnetReviews()) != 0 {
		t.Fatal("private page listed a request before its browser signed in")
	}
	if _, err := a.deny(earlier.requestID); err == nil || len(a.requests) != 2 {
		t.Fatal("denied a request before its browser signed in")
	}
	for _, r := range []*authorization{earlier, later} {
		if _, _, err := a.signin(r.browser, r.requestID); err != nil {
			t.Fatal(err)
		}
	}
	// A request whose window was replaced stays pending for the terminal,
	// but the private page neither lists, approves nor denies it.
	if reviews := a.tailnetReviews(); len(reviews) != 1 || reviews[0].RequestID != later.requestID {
		t.Fatal("private page listed a request from a replaced window")
	}
	if a.approve(t.Context(), earlier.requestID, earlier.comparison, nil, true) == nil {
		t.Fatal("approved a request from a replaced window on the private page")
	}
	if _, err := a.deny(earlier.requestID); err == nil {
		t.Fatal("denied a request from a replaced window on the private page")
	}
	if !a.openWindow() || len(a.requests) != 2 {
		t.Fatal("a refused denial changed the window or its requests")
	}
	if closed, err := a.deny(later.requestID); err != nil || !closed {
		t.Fatal("denying a request did not report closing its window", err)
	}
	if a.openWindow() || len(a.requests) != 1 || a.requests[earlier.requestID] == nil {
		t.Fatal("denial left its window open or dropped another window's request")
	}

	// Once its window expires, a live request is out of the private page's
	// reach and its sign-in page stops offering it, but approve can still
	// approve it.
	a.start()
	last, err := a.authorize(authorizationQuery(registerClient(t, a, registration{Redirects: []string{nativeRedirect}}), nativeRedirect))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.signin(last.browser, last.requestID); err != nil {
		t.Fatal(err)
	}
	if !a.tailnetReviewable(last.requestID) {
		t.Fatal("private page cannot act on a signed-in request in the open window")
	}
	offset.Add(int64(settings.PairingWindow))
	if len(a.tailnetReviews()) != 0 || a.tailnetReviewable(last.requestID) {
		t.Fatal("private page offered a request after its window expired")
	}
	if _, err := a.deny(last.requestID); err == nil {
		t.Fatal("denied a request after its window expired")
	}
	if a.approve(t.Context(), last.requestID, last.comparison, nil, true) == nil {
		t.Fatal("approved a request on the private page after its window expired")
	}
	if err := a.approve(t.Context(), "", last.comparison, []string{last.listing}, false); err != nil {
		t.Fatal(err)
	}
}

func TestTailnetApprovalClosesAdmission(t *testing.T) {
	var offset atomic.Int64
	settings := Defaults()
	settings.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	settings.Audit = func(AuditEvent) {}
	a := openTest(t, privateDir(t), settings)
	a.start()
	query := func(id string) url.Values { return authorizationQuery(id, nativeRedirect) }
	approved, err := a.authorize(query(registerClient(t, a, registration{Redirects: []string{nativeRedirect}})))
	if err != nil {
		t.Fatal(err)
	}
	pending, err := a.authorize(query(registerClient(t, a, registration{Redirects: []string{nativeRedirect}})))
	if err != nil {
		t.Fatal(err)
	}
	idle := registerClient(t, a, registration{Redirects: []string{nativeRedirect}})
	if _, _, err := a.signin(approved.browser, approved.requestID); err != nil {
		t.Fatal(err)
	}
	if err := a.approve(t.Context(), approved.requestID, approved.comparison, nil, true); err != nil {
		t.Fatal(err)
	}

	// The private approval closes the window: a registered client starts no
	// request and no new client registers, but the pending request stays
	// approvable from the terminal.
	if _, err := a.authorize(query(idle)); err == nil {
		t.Fatal("authorized a request after a private approval")
	}
	if _, err := a.register(&registration{Redirects: []string{nativeRedirect}}); err == nil {
		t.Fatal("registered a client after a private approval")
	}
	// The pending client keeps its audit name until its request expires,
	// not until the closed window's deadline; the idle client loses it now.
	if _, known := a.lookupName(idle); known {
		t.Fatal("audit still names a registration the closed window dropped")
	}
	if _, known := a.lookupName(pending.Client); !known {
		t.Fatal("audit forgot a client whose request is pending")
	}
	offset.Add(int64(requestLifetime))
	if _, known := a.lookupName(pending.Client); known {
		t.Fatal("audit named a client after its request expired")
	}
	offset.Add(-int64(requestLifetime))
	if err := a.approve(t.Context(), "", pending.comparison, []string{pending.listing}, false); err != nil {
		t.Fatal(err)
	}
}

func TestPendingRequestsStayAttributable(t *testing.T) {
	var offset atomic.Int64
	var mu sync.Mutex
	var events []AuditEvent
	settings := Defaults()
	settings.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	settings.Audit = func(e AuditEvent) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, e)
	}
	last := func() AuditEvent {
		mu.Lock()
		defer mu.Unlock()
		return events[len(events)-1]
	}
	a := openTest(t, privateDir(t), settings)
	start := func(name string) *authorization {
		t.Helper()
		req, err := a.authorize(authorizationQuery(registerClient(t, a, registration{Name: name, Redirects: []string{nativeRedirect}}), nativeRedirect))
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	// named reports whether a refused retry and a refused token request both
	// name the request's client.
	named := func(req *authorization, name string) bool {
		t.Helper()
		if _, err := a.authorize(authorizationQuery(req.Client, nativeRedirect)); err == nil {
			t.Fatal("authorized a retry")
		}
		retry := last()
		PostToken(a, codeForm("unknown.test", req))
		refused := last()
		return retry.Event == "oauth_authorize" && retry.ClientID == req.Client && retry.ClientName == name &&
			refused.Event == "oauth_token_refused" && refused.ClientID == req.Client && refused.ClientName == name
	}

	// A private approval closes the window; the other pending request's
	// client stays named.
	a.start()
	approved, pending := start("Approved.test"), start("Pending.test")
	if _, _, err := a.signin(approved.browser, approved.requestID); err != nil {
		t.Fatal(err)
	}
	if err := a.approve(t.Context(), approved.requestID, approved.comparison, nil, true); err != nil {
		t.Fatal(err)
	}
	if !named(pending, "Pending.test") {
		t.Fatal("a pending request's client went unnamed after a private approval")
	}

	// Replacing the window keeps it named too.
	a.start()
	if !named(pending, "Pending.test") {
		t.Fatal("a pending request's client went unnamed after pair replaced the window")
	}

	// A request started near the window's close stays named after the
	// window expires, until its own three minutes end.
	offset.Add(int64(settings.PairingWindow - time.Minute))
	late := start("Late.test")
	offset.Add(int64(2 * time.Minute))
	if !named(late, "Late.test") {
		t.Fatal("a pending request's client went unnamed after its window expired")
	}
	offset.Add(int64(time.Minute))
	PostToken(a, codeForm("unknown.test", late))
	if refused := last(); refused.ClientID != "" {
		t.Fatal("a client was named after its request expired")
	}
}
