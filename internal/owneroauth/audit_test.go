//go:build linux || darwin

package owneroauth_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/mcpserver"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"golang.org/x/oauth2"
)

type terminal struct {
	io.Reader
	io.Writer
}

func TestOAuthAudit(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(map[bool]string{true: "on", false: "off"}[enabled], func(t *testing.T) {
			testOAuthAudit(t, enabled)
		})
	}
}

func testOAuthAudit(t *testing.T, enabled bool) {
	const (
		origin   = "https://127.0.0.1:8787"
		name     = "Audit \"client\".test"
		redirect = "https://client.test/path-credential.test/callback?access_token=callback-credential.test"
		logged   = "https://client.test"
		verifier = "audit.test-verifier-0123456789abcdef0123456789abcdef"
		form     = "application/x-www-form-urlencoded"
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

	// Read only after Flush, which waits for the audit writer.
	var log bytes.Buffer
	auditor := mcpserver.NewAuditor(bridge.AuditConfig{Enabled: enabled}, &log)
	settings := owneroauth.Defaults()
	if auditor != nil {
		settings.Audit = auditor.OAuth
	}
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

	send := func(method, path, media, body string, header http.Header, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		for key, values := range header {
			r.Header[key] = values
		}
		if media != "" {
			r.Header.Set("Content-Type", media)
		}
		if method == http.MethodPost && strings.HasPrefix(path, "/owner/") {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s returned HTTP %d, want %d", method, path, w.Code, status)
		}
		return w
	}
	register := func(metadata map[string]any, status int) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(metadata)
		if err != nil {
			t.Fatal(err)
		}
		return send("POST", "/register", "application/json", string(body), nil, status)
	}
	valid := map[string]any{
		"client_name": name, "redirect_uris": []string{redirect},
		"token_endpoint_auth_method": "client_secret_post", "grant_types": []string{"authorization_code", "refresh_token"},
	}
	with := func(key string, value any) map[string]any {
		metadata := maps.Clone(valid)
		metadata[key] = value
		return metadata
	}

	// Rejected registrations, before and inside the pairing window.
	register(valid, http.StatusForbidden)
	send("POST", "/register", "application/json", `{"redirect_uris":`, nil, http.StatusBadRequest)
	register(with("redirect_uris", redirect), http.StatusBadRequest)
	register(with("token_endpoint_auth_method", ""), http.StatusBadRequest)
	duplicate, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	duplicate = append(duplicate[:len(duplicate)-1], `,"extension.test":1,"extension.test":2}`...)
	send("POST", "/register", "application/json", string(duplicate), nil, http.StatusBadRequest)
	oversized, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	oversized = append(oversized[:len(oversized)-1], `,"jwks":"`+strings.Repeat("k", 64<<10)+`"}`...)
	send("POST", "/register", "application/json", string(oversized), nil, http.StatusRequestEntityTooLarge)
	// A name repeated before a malformed value is left out.
	repeatedName, err := json.Marshal(name)
	if err != nil {
		t.Fatal(err)
	}
	send("POST", "/register", "application/json", `{"redirect_uris":["https://client.test/callback"],"client_name":`+string(repeatedName)+`,"client_name":`, nil, http.StatusBadRequest)
	send("POST", "/register?tenant=mail.test", "application/json", string(duplicate[:len(duplicate)-len(`,"extension.test":1,"extension.test":2}`)])+"}", nil, http.StatusBadRequest)

	var display bytes.Buffer
	if err := owneroauth.Terminal(t.Context(), dir, "pair", &display); err != nil {
		t.Fatal(err)
	}
	link, err := url.Parse(strings.TrimSpace(display.String()))
	if err != nil || link.Fragment == "" {
		t.Fatal("missing owner handoff")
	}
	paired := send("POST", "/owner/pair", form, url.Values{"handoff": {link.Fragment}}.Encode(), nil, http.StatusOK)
	proof := regexp.MustCompile(`data-owner="([A-Za-z0-9_-]+)"`).FindStringSubmatch(paired.Body.String())
	if proof == nil {
		t.Fatal("missing pairing proof")
	}

	register(with("redirect_uris", []string{"https://user.test:userinfo-credential.test@client.test/callback"}), http.StatusBadRequest)
	register(with("redirect_uris", []string{"http://localhost:8787/dropped-credential.test", "http://example.test/dropped-credential.test"}), http.StatusBadRequest)
	register(with("token_endpoint_auth_method", "private_key_jwt"), http.StatusBadRequest)
	register(with("grant_types", []string{"implicit"}), http.StatusBadRequest)

	// One full pairing: register, authorize, approve, exchange, refresh.
	var registered struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	// Registration drops the unusable loopback-name redirect and keeps the client.
	usable := with("redirect_uris", []string{redirect, "http://localhost:8787/dropped-credential.test"})
	if json.Unmarshal(register(usable, http.StatusCreated).Body.Bytes(), &registered) != nil || registered.ID == "" || registered.Secret == "" {
		t.Fatal("registration response")
	}
	// A refresh before approval names the pending client.
	pending := url.Values{"grant_type": {"refresh_token"}, "client_id": {registered.ID}, "client_secret": {registered.Secret}, "refresh_token": {"pending-refresh.test"}}
	send("POST", "/token", form, pending.Encode(), nil, http.StatusBadRequest)
	// A form ID and Basic credentials naming two known clients name neither.
	var other struct {
		ID string `json:"client_id"`
	}
	if json.Unmarshal(register(map[string]any{"client_name": "Other.test", "redirect_uris": []string{redirect}, "token_endpoint_auth_method": "none"}, http.StatusCreated).Body.Bytes(), &other) != nil || other.ID == "" {
		t.Fatal("second registration response")
	}
	conflict := url.Values{"grant_type": {"refresh_token"}, "client_id": {registered.ID}, "refresh_token": {"pending-refresh.test"}}
	otherBasic := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(other.ID) + ":secret.test"))
	send("POST", "/token", form, conflict.Encode(), http.Header{"Authorization": {"Basic " + otherBasic}}, http.StatusBadRequest)
	// A refusal naming a pending client still names it, without waiting for
	// a mail write holding the authority.
	release := owneroauth.HoldAuthority(a)
	held := time.AfterFunc(5*time.Second, release)
	send("GET", "/authorize?client_id="+url.QueryEscape(other.ID)+"&redirect_uri="+url.QueryEscape(redirect)+"&scope=mail.read&scope=mail.read", "", "", nil, http.StatusBadRequest)
	send("POST", "/token", form, "grant_type=refresh_token&client_id="+url.QueryEscape(other.ID)+"&refresh_token=held.test&refresh_token=held.test", nil, http.StatusBadRequest)
	if !held.Stop() {
		t.Fatal("refusal waited for the authority lock")
	}
	release()
	challenge := oauth2.S256ChallengeFromVerifier(verifier)
	query := url.Values{
		"client_id": {registered.ID}, "redirect_uri": {redirect}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {challenge}, "resource": {origin + "/mcp"}, "state": {"state.test"},
	}
	query.Set("redirect_uri", "https://client.test/other?access_token=other-credential.test")
	send("GET", "/authorize?"+query.Encode(), "", "", nil, http.StatusBadRequest)
	query.Set("redirect_uri", redirect)
	send("GET", "/authorize?"+query.Encode()+"&scope=mail.read&scope=mail.read", "", "", nil, http.StatusBadRequest)
	authorized := send("GET", "/authorize?"+query.Encode(), "", "", nil, http.StatusOK)
	cookies := authorized.Result().Cookies()
	request := regexp.MustCompile(`name="request" value="([A-Za-z0-9_-]+)"`).FindStringSubmatch(authorized.Body.String())
	if len(cookies) != 1 || request == nil {
		t.Fatal("missing sign-in request")
	}
	cookie := http.Header{"Cookie": {cookies[0].Name + "=" + cookies[0].Value}}
	owner := url.Values{"request": {request[1]}, "owner": {proof[1]}}.Encode()
	signin := send("POST", "/owner/signin", form, owner, cookie, http.StatusOK)
	comparison := regexp.MustCompile(`<strong>([A-Z0-9_-]+)</strong>`).FindStringSubmatch(signin.Body.String())
	if comparison == nil {
		t.Fatal("missing comparison code")
	}
	if err := owneroauth.Terminal(t.Context(), dir, "approve", terminal{strings.NewReader(comparison[1] + "\n"), io.Discard}); err != nil {
		t.Fatal(err)
	}
	finished := send("POST", "/owner/finish", form, owner, cookie, http.StatusSeeOther)
	callback, err := url.Parse(finished.Header().Get("Location"))
	code := callback.Query().Get("code")
	if err != nil || code == "" {
		t.Fatal("missing authorization code")
	}
	// Revisiting the authorization URL after approval names the paired client.
	send("GET", "/authorize?"+query.Encode(), "", "", nil, http.StatusForbidden)

	type tokenPair struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	token := func(values url.Values) tokenPair {
		t.Helper()
		values.Set("client_id", registered.ID)
		values.Set("client_secret", registered.Secret)
		var pair tokenPair
		if json.Unmarshal(send("POST", "/token", form, values.Encode(), nil, http.StatusOK).Body.Bytes(), &pair) != nil || pair.Access == "" || pair.Refresh == "" {
			t.Fatal("token response")
		}
		return pair
	}
	exchange := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "resource": {origin + "/mcp"}, "code_verifier": {verifier}, "scope": {"mail.organize"}}
	unapproved := maps.Clone(exchange)
	unapproved.Set("client_id", registered.ID)
	unapproved.Set("client_secret", registered.Secret)
	unapproved.Set("resource", origin)
	send("POST", "/token", form, unapproved.Encode(), nil, http.StatusBadRequest)
	unapproved.Set("resource", origin+"/mcp")
	unapproved.Set("redirect_uri", "https://client.test/wrong-callback")
	send("POST", "/token", form, unapproved.Encode(), nil, http.StatusBadRequest)
	// A verified exchange refusal keeps the grant's redirect for a client
	// without a name record.
	owneroauth.WithoutClientName(t, a, registered.ID, func() {
		send("POST", "/token", form, unapproved.Encode(), nil, http.StatusBadRequest)
	})
	unapproved.Set("redirect_uri", redirect)
	send("POST", "/token", form, unapproved.Encode(), nil, http.StatusBadRequest)
	exchange.Del("scope")
	first := token(exchange)

	// The bearer names its client for the HTTP tool call audit line.
	if access, ok := a.Access(first.Access); !ok || access.Client != registered.ID || access.Name != name {
		t.Fatal("bearer does not name its client")
	}

	second := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.Refresh}})
	// A refused refresh names the client it authenticated, even one paired
	// before client listing and so without a name record.
	owneroauth.WithoutClientName(t, a, registered.ID, func() {
		widened := url.Values{"grant_type": {"refresh_token"}, "client_id": {registered.ID}, "client_secret": {registered.Secret}, "refresh_token": {second.Refresh}, "scope": {"mail.organize"}}
		send("POST", "/token", form, widened.Encode(), nil, http.StatusBadRequest)
	})
	replay := url.Values{"grant_type": {"refresh_token"}, "client_id": {registered.ID}, "client_secret": {registered.Secret}, "refresh_token": {first.Refresh}}
	send("POST", "/token", form, replay.Encode(), nil, http.StatusBadRequest)
	// A form secret beside Basic credentials is refused, still naming the client.
	basic := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(registered.ID) + ":" + url.QueryEscape(registered.Secret)))
	both := url.Values{"grant_type": {"refresh_token"}, "client_secret": {registered.Secret}, "refresh_token": {second.Refresh}}
	send("POST", "/token", form, both.Encode(), http.Header{"Authorization": {"Basic " + basic}}, http.StatusBadRequest)
	stale := url.Values{"grant_type": {"refresh_token"}, "client_id": {"stale-client.test"}, "refresh_token": {second.Refresh}}
	send("POST", "/token", form, stale.Encode(), http.Header{"Authorization": {"Basic " + basic}}, http.StatusBadRequest)
	repeated := url.Values{"grant_type": {"refresh_token"}, "client_id": {registered.ID}, "client_secret": {registered.Secret}, "refresh_token": {second.Refresh}, "scope": {"mail.read", "mail.read"}}
	send("POST", "/token", form, repeated.Encode(), nil, http.StatusBadRequest)
	// An oversized form still names the client its complete fields name.
	send("POST", "/token", form, "grant_type=refresh_token&client_id="+url.QueryEscape(registered.ID)+"&refresh_token="+strings.Repeat("r", 64<<10), nil, http.StatusRequestEntityTooLarge)
	// A client ID cut short at the limit names no client, even when the
	// request is also refused for its query string.
	fields := "&grant_type=refresh_token&client_id=" + registered.ID
	cut := strings.Repeat("p", 64<<10-len(fields)) + fields + "extra"
	send("POST", "/token?tenant=mail.test", form, cut, nil, http.StatusBadRequest)

	// A public client paired before client listing is named by its own
	// refresh token alone, not by its ID beside another pairing's token.
	public, publicPair := owneroauth.PairFixture(t, a, owneroauth.ScopeRead)
	owneroauth.WithoutClientName(t, a, public, func() {
		foreign := url.Values{"grant_type": {"refresh_token"}, "client_id": {public}, "refresh_token": {second.Refresh}}
		send("POST", "/token", form, foreign.Encode(), nil, http.StatusBadRequest)
		own := url.Values{"grant_type": {"refresh_token"}, "client_id": {public}, "refresh_token": {publicPair.Refresh}, "scope": {"mail.organize"}}
		send("POST", "/token", form, own.Encode(), nil, http.StatusBadRequest)
	})

	if err := owneroauth.Admin(t.Context(), dir, "unpair", registered.ID, io.Discard); err != nil {
		t.Fatal(err)
	}

	// The owner approves and denies terminal-window and unattended requests
	// from the tailnet, each decision naming its own client.
	tailnet := owneroauth.TailnetDecisions(t, settings)

	auditor.Flush()
	if !enabled {
		if log.String() != "" {
			t.Fatalf("audit off wrote lines: %s", log.String())
		}
		return
	}

	for _, secret := range []string{
		registered.Secret, first.Access, first.Refresh, second.Access, second.Refresh, publicPair.Access, publicPair.Refresh, code, verifier, challenge,
		comparison[1], link.Fragment, proof[1], request[1], cookies[0].Value,
		tailnet[0].Comparison, tailnet[0].Request, tailnet[1].Comparison, tailnet[1].Request,
		tailnet[2].Comparison, tailnet[2].Request, tailnet[3].Comparison, tailnet[3].Request,
		"secret.test", "callback-credential.test", "path-credential.test", "userinfo-credential.test", "other-credential.test", "dropped-credential.test",
	} {
		if strings.Contains(log.String(), secret) {
			t.Fatalf("audit leaked a secret: %s", log.String())
		}
	}

	id := registered.ID
	want := []map[string]any{
		{"event": "oauth_register", "outcome": "rejected", "reason": "no_window", "client_name": name, "redirect_uri": logged},
		{"event": "oauth_register", "outcome": "rejected", "reason": "body"},
		{"event": "oauth_register", "outcome": "rejected", "reason": "body", "client_name": name},
		{"event": "oauth_register", "outcome": "rejected", "reason": "body", "client_name": name, "redirect_uri": logged},
		{"event": "oauth_register", "outcome": "rejected", "reason": "body", "client_name": name, "redirect_uri": logged},
		{"event": "oauth_register", "outcome": "rejected", "reason": "body", "client_name": name, "redirect_uri": logged},
		{"event": "oauth_register", "outcome": "rejected", "reason": "body", "redirect_uri": logged},
		{"event": "oauth_register", "outcome": "rejected", "reason": "body", "client_name": name, "redirect_uri": logged},
		{"event": "oauth_pairing_window"},
		{"event": "oauth_register", "outcome": "rejected", "reason": "redirect", "client_name": name, "redirect_uri": logged},
		{"event": "oauth_redirect_dropped", "client_name": name, "redirect_uri": logged},
		{"event": "oauth_register", "outcome": "rejected", "reason": "redirect", "client_name": name},
		{"event": "oauth_redirect_dropped", "client_name": name, "redirect_uri": "http://localhost:8787"},
		{"event": "oauth_redirect_dropped", "client_name": name, "redirect_uri": "http://example.test"},
		{"event": "oauth_register", "outcome": "rejected", "reason": "auth_method", "client_name": name, "redirect_uri": logged},
		{"event": "oauth_register", "outcome": "rejected", "reason": "grant_types", "client_name": name, "redirect_uri": logged},
		{"event": "oauth_register", "outcome": "accepted", "client_id": id, "client_name": name, "redirect_uri": logged},
		{"event": "oauth_redirect_dropped", "client_id": id, "client_name": name, "redirect_uri": "http://localhost:8787"},
		{"event": "oauth_token_refused", "reason": "invalid_grant", "client_id": id, "client_name": name},
		{"event": "oauth_register", "outcome": "accepted", "client_id": other.ID, "client_name": "Other.test", "redirect_uri": logged},
		{"event": "oauth_token_refused", "reason": "invalid_request"},
		{"event": "oauth_authorize", "outcome": "rejected", "reason": "request", "client_id": other.ID, "client_name": "Other.test", "redirect_uri": logged},
		{"event": "oauth_token_refused", "reason": "invalid_request", "client_id": other.ID, "client_name": "Other.test"},
		{"event": "oauth_authorize", "outcome": "rejected", "reason": "redirect", "client_id": id, "client_name": name, "redirect_uri": logged},
		{"event": "oauth_authorize", "outcome": "rejected", "reason": "request", "client_id": id, "client_name": name, "redirect_uri": logged},
		{"event": "oauth_authorize", "outcome": "accepted", "client_id": id, "client_name": name, "redirect_uri": logged},
		{"event": "oauth_approve", "client_id": id, "client_name": name, "redirect_uri": logged},
		{"event": "oauth_authorize", "outcome": "rejected", "reason": "client", "client_id": id, "client_name": name, "redirect_uri": logged},
		{"event": "oauth_token_refused", "reason": "invalid_grant", "client_id": id, "client_name": name, "redirect_uri": logged},
		{"event": "oauth_token_refused", "reason": "invalid_grant", "client_id": id, "client_name": name, "redirect_uri": logged},
		{"event": "oauth_token_refused", "reason": "invalid_grant", "redirect_uri": logged},
		{"event": "oauth_token_refused", "reason": "invalid_scope", "client_id": id, "client_name": name, "redirect_uri": logged},
		{"event": "oauth_exchange", "client_id": id, "client_name": name, "redirect_uri": logged},
		{"event": "oauth_refresh", "client_id": id, "client_name": name},
		{"event": "oauth_token_refused", "reason": "invalid_scope", "client_id": id},
		{"event": "oauth_token_refused", "reason": "invalid_grant", "client_id": id, "client_name": name},
		{"event": "oauth_token_refused", "reason": "invalid_request", "client_id": id, "client_name": name},
		{"event": "oauth_token_refused", "reason": "invalid_request", "client_id": id, "client_name": name},
		{"event": "oauth_token_refused", "reason": "invalid_request", "client_id": id, "client_name": name},
		{"event": "oauth_token_refused", "reason": "too_large", "client_id": id, "client_name": name},
		{"event": "oauth_token_refused", "reason": "invalid_request"},
		{"event": "oauth_pairing_window"},
		{"event": "oauth_register", "outcome": "accepted", "client_id": public, "redirect_uri": "http://127.0.0.1"},
		{"event": "oauth_authorize", "outcome": "accepted", "client_id": public, "redirect_uri": "http://127.0.0.1"},
		{"event": "oauth_approve", "client_id": public, "redirect_uri": "http://127.0.0.1"},
		{"event": "oauth_exchange", "client_id": public, "redirect_uri": "http://127.0.0.1"},
		{"event": "oauth_token_refused", "reason": "invalid_grant"},
		{"event": "oauth_token_refused", "reason": "invalid_scope", "client_id": public},
		{"event": "oauth_unpair", "client_id": id, "client_name": name},
	}
	for i, d := range tailnet {
		if i < 2 {
			want = append(want, map[string]any{"event": "oauth_pairing_window"})
		}
		decision := "oauth_approve"
		if i%2 == 1 {
			decision = "oauth_deny"
		}
		for _, event := range []map[string]any{
			{"event": "oauth_register", "outcome": "accepted", "redirect_uri": "http://127.0.0.1"},
			{"event": "oauth_authorize", "outcome": "accepted", "redirect_uri": "http://127.0.0.1:9876"},
			{"event": decision, "redirect_uri": "http://127.0.0.1:9876"},
		} {
			event["client_id"], event["client_name"] = d.Client, d.Name
			want = append(want, event)
		}
	}
	var got []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(log.String(), "\n"), "\n") {
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("audit line is not JSON: %q", line)
		}
		got = append(got, event)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("audit lines:\n%s\nwant %v", log.String(), want)
	}
}
