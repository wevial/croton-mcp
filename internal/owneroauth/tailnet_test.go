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
	settings.Now = func() time.Time { return time.Now().Add(time.Duration(f.offset.Load())) }
	settings.Tailnet = Tailnet{Origin: f.private, CLI: filepath.Join(f.cli, "tailscale"), TailnetID: "Towner.test", Owner: 7}
	f.a = openTest(t, privateDir(t), settings)
	server.Config.Handler = f.a.PrivateHandler()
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
	form := url.Values{"request": {p.req.requestID}, "code": {p.comparison}, "decision": {decision}}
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
	req                *authorization
	cookies            []*http.Cookie
	owner, comparison  string
	approvePage        string
	clientID, redirect string
}

func (p *tailnetPending) finishForm() url.Values {
	return url.Values{"owner": {p.owner}, "request": {p.req.requestID}}
}

// signIn pairs the public browser and reaches the approval page in it.
func (f *tailnetFixture) signIn(t *testing.T, scope string) *tailnetPending {
	t.Helper()
	a := f.a
	link := startWindow(t, a)
	paired := publicRequest(a, "POST", link.Path, url.Values{"handoff": {link.Fragment}}, nil, nil)
	proof := regexp.MustCompile(`data-owner="([A-Za-z0-9_-]+)"`).FindStringSubmatch(paired.Body.String())
	if proof == nil {
		t.Fatal("missing owner proof")
	}

	p := &tailnetPending{owner: proof[1], redirect: "http://127.0.0.1:9876/callback?source=test"}
	p.clientID = registerClient(t, a, registration{Redirects: []string{nativeRedirect}})
	q := authorizationQuery(p.clientID, p.redirect)
	if scope != "" {
		q.Set("scope", scope)
	}
	authorize := publicRequest(a, "GET", "/authorize?"+q.Encode(), nil, nil, nil)
	if authorize.Code != http.StatusOK {
		t.Fatalf("authorize returned %d", authorize.Code)
	}
	p.cookies = authorize.Result().Cookies()
	p.req = a.window.requests[p.clientID]

	signin := publicRequest(a, "POST", "/owner/signin", p.finishForm(), p.cookies, nil)
	comparison := regexp.MustCompile(`<strong>([A-Z0-9_-]+)</strong>`).FindStringSubmatch(signin.Body.String())
	if signin.Code != http.StatusOK || comparison == nil {
		t.Fatal("public browser did not reach approval")
	}
	p.comparison, p.approvePage = comparison[1], signin.Body.String()
	return p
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

		status, page := f.privateRequest(t, "GET", "", nil, "", nil)
		if status != http.StatusOK || !strings.Contains(page, `name="request" value="`+p.req.requestID+`"`) ||
			!strings.Contains(page, `value="approve"`) || !strings.Contains(page, `value="deny"`) || strings.Contains(page, p.comparison) {
			t.Fatal("private review page")
		}
		if !strings.Contains(f.approve(t, p, "approve", http.StatusOK), "Continue after approval") {
			t.Fatal("approval did not send the owner back to the browser")
		}
		f.exchange(t, p, f.finish(t, p, p.finishForm(), p.cookies, http.StatusSeeOther))
		if calls := f.calls(t); len(calls) != 4 || calls[2] != "status --json --peers=false" || calls[3] != "whois --json "+f.lastLocalAddress() {
			t.Fatalf("unexpected CLI calls %q", calls)
		}

		// The terminal path still completes while tailnet approval is configured.
		stop, err := f.a.ListenOwner(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		p = f.signIn(t, "")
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
			form := url.Values{"request": {p.req.requestID}, "code": {p.comparison}, "decision": {"approve"}}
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
		form := url.Values{"request": {p.req.requestID}, "code": {p.comparison}, "decision": {"approve"}}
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
			bad := url.Values{"request": {p.req.requestID}, "code": {p.comparison}, "decision": {"approve"}}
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
		f.finish(t, p, url.Values{"owner": {"other"}, "request": {p.req.requestID}}, p.cookies, http.StatusForbidden)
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

		// Denial closes the window.
		p = f.signIn(t, "")
		f.approve(t, p, "deny", http.StatusOK)
		f.approve(t, p, "approve", http.StatusForbidden)
		f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)
		if _, err := f.a.register(registration{Redirects: []string{nativeRedirect}}); err == nil {
			t.Fatal("denial left the window open")
		}

		// Write scopes need terminal approval even with remote writes enabled.
		for _, scope := range []string{ScopeRead + " " + ScopeSeen, ScopeSeen} {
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
