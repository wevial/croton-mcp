//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"golang.org/x/oauth2"
)

const agentPath = "/owner/agent-upload"

// Use real private TLS, synthetic peer identity and the owner terminal socket.
func storyAgentServer(t *testing.T) (*uploadFixture, *owneroauth.Authority, string) {
	t.Helper()
	f := draftFixture(t)
	x := &uploadFixture{forwardFixture: f, cli: t.TempDir()}
	for name, data := range map[string]string{"tailscale": uploadTailscale, "status": uploadStatus, "whois": ownerWhois} {
		x.write(t, name, data)
	}
	x.private = httptest.NewUnstartedServer(nil)
	t.Cleanup(x.private.Close)
	x.origin = "https://" + x.private.Listener.Addr().String()
	x.settings = owneroauth.Defaults()
	x.settings.SetWrites(bridge.WritesConfig{})
	x.settings.Tailnet = owneroauth.Tailnet{Origin: x.origin, CLI: filepath.Join(x.cli, "tailscale"), TailnetID: "Towner.test", Owner: 7}
	dir := ownerStateDir(t)
	a, err := owneroauth.Open(dir, "https://issuer.test", x.settings)
	requireForwardSetup(t, err)
	t.Cleanup(func() { _ = a.Close() })
	x.uploads = NewDraftUploads(f.store.adapter, a.UploadRoutes(false))
	x.private.Config.Handler = a.PrivateHandler(x.uploads)
	x.private.StartTLS()
	return x, a, dir
}

func storyAgentGrant(t *testing.T, x *uploadFixture, a *owneroauth.Authority, dir string) string {
	const origin = "https://issuer.test"
	const scope = "draft.upload"
	resource := x.origin + agentPath
	t.Helper()
	const redirect, verifier = "http://127.0.0.1:49152/callback", "synthetic.test-verifier-0123456789abcdef0123456789abcdef"
	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	serve := func(method, path, contentType, body string, cookies []*http.Cookie, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		if path == "/owner/signin" || path == "/owner/finish" {
			r.Header.Set("Origin", origin)
		}
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s returned HTTP %d", method, path, w.Code)
		}
		return w
	}
	field := func(w *httptest.ResponseRecorder, pattern string) string {
		t.Helper()
		match := regexp.MustCompile(pattern).FindStringSubmatch(w.Body.String())
		if match == nil {
			t.Fatalf("response lacks %s", pattern)
		}
		return match[1]
	}
	const form = "application/x-www-form-urlencoded"

	if err := owneroauth.Terminal(t.Context(), dir, "pair", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}

	const registration = `{"application_type":"native","redirect_uris":["` + redirect + `"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"]}`
	resp, err := x.private.Client().Post(x.origin+"/register", "application/json", strings.NewReader(registration))
	requireForwardSetup(t, err)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("private upload registration: HTTP %d, want 201", resp.StatusCode)
	}
	registered := httptest.NewRecorder()
	_, err = io.Copy(registered, resp.Body)
	requireForwardSetup(t, err)
	client := field(registered, `"client_id":"([^"]+)"`)
	query := url.Values{
		"client_id": {client}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {scope},
		"code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}, "resource": {resource},
	}
	authorized := serve("GET", "/authorize?"+query.Encode(), "", "", nil, http.StatusOK)
	cookies := authorized.Result().Cookies()
	request := url.Values{"request": {field(authorized, `name="request" value="([^"]+)"`)}}
	signin := serve("POST", "/owner/signin", form, request.Encode(), cookies, http.StatusOK)
	code := field(signin, `<strong>([^<]+)</strong>`)
	request.Set("owner", field(signin, `name="owner" value="([^"]+)"`))
	if err := owneroauth.Terminal(t.Context(), dir, "approve", struct {
		io.Reader
		io.Writer
	}{strings.NewReader(code + "\n"), io.Discard}); err != nil {
		t.Fatal(err)
	}
	callback, err := url.Parse(serve("POST", "/owner/finish", form, request.Encode(), cookies, http.StatusSeeOther).Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	exchange := url.Values{
		"grant_type": {"authorization_code"}, "code": {callback.Query().Get("code")}, "client_id": {client},
		"redirect_uri": {redirect}, "resource": {resource}, "code_verifier": {verifier},
	}

	issued := serve("POST", "/token", form, exchange.Encode(), nil, 200)
	access := field(issued, `"access_token":"([^"]+)"`)
	refresh := field(issued, `"refresh_token":"([^"]+)"`)
	renew := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {client}, "resource": {resource}}
	rotated := serve("POST", "/token", form, renew.Encode(), nil, 200)
	next := field(rotated, `"access_token":"([^"]+)"`)
	if next == access || field(rotated, `"refresh_token":"([^"]+)"`) == refresh || field(rotated, `"scope":"([^"]+)"`) != scope || field(rotated, `"expires_in":([0-9]+)`) != "600" {
		t.Fatal("expected rotated ten-minute upload grant")
	}
	for _, token := range []string{access, next} {
		if _, ok := a.Access(token); ok {
			t.Fatal("upload token accepted for mail")
		}
	}
	return next
}

func TestStoryUploadGrant(t *testing.T) {
	x, a, dir := storyAgentServer(t)
	storyAgentGrant(t, x, a, dir)
}
