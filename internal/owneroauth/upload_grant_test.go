//go:build linux || darwin

package owneroauth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
)

const (
	uploadCallback = "http://127.0.0.1:49152/callback"
	uploadPeer     = "100.64.0.2:41641"
	phoneWhois     = `{"Node":{"StableID":"nodePhone.test","User":7},"UserProfile":{"ID":7}}`
	strangerWhois  = `{"Node":{"StableID":"nodeGuest.test","User":8},"UserProfile":{"ID":8}}`
)

func uploadRegistration(redirect, extra string) string {
	return `{"application_type":"native","client_name":"Mac.test","redirect_uris":["` + redirect + `"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"]` + extra + `}`
}

// newUploadFixture serves the private listener with mail writes on.
func newUploadFixture(t *testing.T) *tailnetFixture {
	t.Helper()
	settings := Defaults()
	settings.SetWrites(bridge.WritesConfig{})
	return newTailnetFixture(t, settings)
}

func (f *tailnetFixture) uploadResource() string { return f.private + "/owner/agent-upload" }

// uploadAccess reports whether token is a live upload bearer from the paired device.
func (f *tailnetFixture) uploadAccess(t *testing.T, token string) bool {
	_, ok := f.a.uploadBearer(t.Context(), token, uploadPeer)
	return ok
}

// registerUpload posts body to the private registration endpoint from the
// device the whois fixture names, and returns the status and client ID.
func (f *tailnetFixture) registerUpload(t *testing.T, body string, headers http.Header) (int, string) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), "POST", f.private+"/register", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	for name, values := range headers {
		r.Header[name] = values
	}
	resp, err := f.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		ID string `json:"client_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out.ID
}

func (f *tailnetFixture) uploadQuery(client string) url.Values {
	q := authorizationQuery(client, uploadCallback)
	q.Set("resource", f.uploadResource())
	q.Set("scope", ScopeUpload)
	return q
}

// approveUpload opens a terminal window, registers from the owner's laptop
// and approves the upload request in the terminal. It returns the code and the
// request.
func (f *tailnetFixture) approveUpload(t *testing.T) (string, *authorization) {
	t.Helper()
	f.a.start()
	status, client := f.registerUpload(t, uploadRegistration(uploadCallback, ""), nil)
	if status != http.StatusCreated {
		t.Fatalf("private registration returned %d", status)
	}
	req, err := f.a.authorize(f.uploadQuery(client))
	if err != nil {
		t.Fatal(err)
	}
	details, owner, err := f.a.signin(req.browser, req.requestID)
	if err != nil {
		t.Fatal(err)
	}
	if details.Device != "nodeLaptop.test" || details.Account == "" || details.Scopes != ScopeUpload || details.Resource != f.uploadResource() {
		t.Fatal("the terminal review lacks the device, account, destination or scope")
	}
	if err := f.a.approve(t.Context(), req.requestID, details.Code, nil, true); err == nil {
		t.Fatal("tailnet browser approved an upload grant")
	}
	if err := f.a.approve(t.Context(), "", details.Code, []string{details.Listing}, false); err != nil {
		t.Fatal(err)
	}
	callback, err := f.a.finish(owner, req.browser)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(callback)
	if err != nil || u.Query().Get("iss") != issuer {
		t.Fatal("invalid callback")
	}
	return u.Query().Get("code"), req
}

func (f *tailnetFixture) uploadExchange(code string, req *authorization) url.Values {
	form := codeForm(code, req)
	form.Set("resource", f.uploadResource())
	return form
}

// pairUpload pairs one upload client and returns its ID and first pair.
func (f *tailnetFixture) pairUpload(t *testing.T) (string, tokenPair) {
	t.Helper()
	code, req := f.approveUpload(t)
	pair := IssuedPair(t, PostToken(f.a, f.uploadExchange(code, req)))
	if pair.Scope != ScopeUpload {
		t.Fatalf("issued %q", pair.Scope)
	}
	return req.Client, pair
}

func (f *tailnetFixture) uploadRefresh(client, token string) url.Values {
	form := refreshForm(client, token)
	form.Set("resource", f.uploadResource())
	return form
}

// requireUploadEnded requires both the bearer and its renewal to fail.
func (f *tailnetFixture) requireUploadEnded(t *testing.T, client string, pair tokenPair) {
	t.Helper()
	if f.uploadAccess(t, pair.Access) {
		t.Fatal("ended upload bearer still accepted")
	}
	requireGrantDenial(t, PostToken(f.a, f.uploadRefresh(client, pair.Refresh)))
}

func TestUploadGrant(t *testing.T) {
	t.Run("Isolation", func(t *testing.T) {
		f := newUploadFixture(t)

		// Neither discovery document nor the challenge offers draft.upload.
		for _, path := range []string{AuthorizationMetadataPath(""), ResourceMetadataPath("")} {
			if body := publicRequest(f.a, "GET", path, nil, nil, nil).Body.String(); strings.Contains(body, ScopeUpload) {
				t.Fatalf("%s advertises the upload scope", path)
			}
		}

		// Registration needs the owner's own device, a terminal window,
		// the private origin and the upload client's exact shape.
		if status, _ := f.registerUpload(t, uploadRegistration(uploadCallback, ""), nil); status != http.StatusForbidden {
			t.Fatalf("registration without a window returned %d", status)
		}
		f.a.start()
		f.write(t, "whois", strangerWhois)
		if status, _ := f.registerUpload(t, uploadRegistration(uploadCallback, ""), nil); status != http.StatusForbidden {
			t.Fatalf("foreign peer registration returned %d", status)
		}
		f.write(t, "whois", tailnetWhois)
		if status, _ := f.registerUpload(t, uploadRegistration(uploadCallback, ""), http.Header{"Origin": {"https://site.test"}}); status != http.StatusForbidden {
			t.Fatalf("cross-origin registration returned %d", status)
		}
		for _, body := range []string{
			uploadRegistration(uploadCallback, `,"scope":"draft.upload mail.read"`),
			uploadRegistration("https://client.test/callback", ""),
			uploadRegistration("http://127.0.0.1/callback", ""),
			strings.Replace(uploadRegistration(uploadCallback, ""), `"native"`, `"web"`, 1),
			strings.Replace(uploadRegistration(uploadCallback, ""), `,"refresh_token"`, "", 1),
		} {
			if status, _ := f.registerUpload(t, body, nil); status != http.StatusBadRequest {
				t.Fatalf("malformed upload registration returned %d", status)
			}
		}

		// A public registration cannot ask for draft.upload, at registration
		// or at authorization, for either resource.
		for _, scope := range []string{ScopeUpload, "mail.read draft.upload"} {
			r := httptest.NewRequest("POST", issuer+"/register", strings.NewReader(uploadRegistration(nativeRedirect, `,"scope":"`+scope+`"`)))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			f.a.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("public registration for %q returned %d", scope, w.Code)
			}
		}
		status, mail := publicRegister(f.a)
		if status != http.StatusCreated {
			t.Fatalf("public registration returned %d", status)
		}
		private := f.uploadQuery(mail)
		private.Set("redirect_uri", nativeRedirect)
		for _, q := range []url.Values{private, authorizationQuery(mail, nativeRedirect)} {
			q.Set("scope", ScopeUpload)
			if _, err := f.a.authorize(q); err == nil {
				t.Fatal("a public client was authorized for draft.upload")
			}
		}
		mixed := authorizationQuery(mail, nativeRedirect)
		mixed.Set("scope", "mail.read draft.upload")
		if _, err := f.a.authorize(mixed); err == nil {
			t.Fatal("a public client mixed draft.upload into a mail grant")
		}

		// An upload client asks for draft.upload alone, for its exact
		// callback and the private resource.
		status, client := f.registerUpload(t, uploadRegistration(uploadCallback, ""), nil)
		if status != http.StatusCreated {
			t.Fatalf("private registration returned %d", status)
		}
		for _, edit := range []func(url.Values){
			func(q url.Values) { q.Set("scope", "draft.upload mail.read") },
			func(q url.Values) { q.Set("scope", ScopeRead) },
			func(q url.Values) { q.Del("scope") },
			func(q url.Values) { q.Set("resource", issuer+"/mcp") },
			func(q url.Values) { q.Set("redirect_uri", "http://127.0.0.1:49153/callback") },
		} {
			q := f.uploadQuery(client)
			edit(q)
			if _, err := f.a.authorize(q); err == nil {
				t.Fatal("authorized a widened or misdirected upload request")
			}
		}

		// The code needs its verifier and the private audience.
		code, req := f.approveUpload(t)
		for _, edit := range []func(url.Values){
			func(form url.Values) { form.Set("code_verifier", strings.Repeat("v", 43)) },
			func(form url.Values) { form.Set("resource", issuer+"/mcp") },
			func(form url.Values) { form.Set("scope", "draft.upload mail.read") },
		} {
			form := f.uploadExchange(code, req)
			edit(form)
			if w := PostToken(f.a, form); w.Code == http.StatusOK {
				t.Fatal("exchanged an upload code with a wrong verifier, audience or scope")
			}
		}
		pair := IssuedPair(t, PostToken(f.a, f.uploadExchange(code, req)))

		// The bearer opens nothing but uploads from the device that paired.
		if _, ok := f.a.Access(pair.Access); ok {
			t.Fatal("upload bearer accepted for mail")
		}
		if f.a.DispatchWrite(ScopeOrganize, pair.Access, func() {}) {
			t.Fatal("upload bearer dispatched a mail write")
		}
		if !f.uploadAccess(t, pair.Access) {
			t.Fatal("upload bearer refused from its own device")
		}
		f.write(t, "whois", phoneWhois)
		if f.uploadAccess(t, pair.Access) {
			t.Fatal("upload bearer accepted from another device")
		}
		f.write(t, "whois", tailnetWhois)

		// Renewal keeps draft.upload alone, for the private audience.
		for _, edit := range []func(url.Values){
			func(form url.Values) { form.Set("scope", "draft.upload mail.read") },
			func(form url.Values) { form.Set("scope", ScopeRead) },
			func(form url.Values) { form.Set("resource", issuer+"/mcp") },
			func(form url.Values) { form.Set("audience", issuer+"/mcp") },
		} {
			form := f.uploadRefresh(req.Client, pair.Refresh)
			edit(form)
			if w := PostToken(f.a, form); w.Code == http.StatusOK {
				t.Fatal("renewed an upload grant with a mail scope or audience")
			}
		}
		next := IssuedPair(t, PostToken(f.a, f.uploadRefresh(req.Client, pair.Refresh)))
		if next.Scope != ScopeUpload || !f.uploadAccess(t, next.Access) {
			t.Fatal("refusals consumed the upload grant")
		}
	})

	t.Run("Lifetime", func(t *testing.T) {
		// Upload access lasts ten minutes even when mail access lasts longer.
		long := Defaults()
		long.SetWrites(bridge.WritesConfig{})
		long.AccessLifetime = time.Hour
		f := newTailnetFixture(t, long)
		client, pair := f.pairUpload(t)
		pair = IssuedPair(t, PostToken(f.a, f.uploadRefresh(client, pair.Refresh)))
		f.offset.Store(int64(uploadAccessLifetime))
		if f.uploadAccess(t, pair.Access) {
			t.Fatal("upload access outlived ten minutes")
		}

		f = newUploadFixture(t)

		// Reusing a rotated refresh token ends the whole grant.
		client, first := f.pairUpload(t)
		second := IssuedPair(t, PostToken(f.a, f.uploadRefresh(client, first.Refresh)))
		if f.uploadAccess(t, first.Access) || !f.uploadAccess(t, second.Access) {
			t.Fatal("rotation kept the old bearer or lost the new one")
		}
		requireGrantDenial(t, PostToken(f.a, f.uploadRefresh(client, first.Refresh)))
		f.requireUploadEnded(t, client, second)

		// The server owner unpairs it with the ordinary owner command.
		stop, err := f.a.ListenOwner(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Dir(f.a.db.Path())
		client, pair = f.pairUpload(t)
		var listed strings.Builder
		if err := Admin(t.Context(), dir, "clients", "", &listed); err != nil || !strings.Contains(listed.String(), client) {
			t.Fatal("the owner's client list omits the upload client")
		}
		if err := Admin(t.Context(), dir, "unpair", client, io.Discard); err != nil {
			t.Fatal(err)
		}
		stop()
		f.requireUploadEnded(t, client, pair)

		// Rotation never carries the grant past 30 days from approval.
		client, pair = f.pairUpload(t)
		approved := time.Duration(f.offset.Load())
		for _, at := range []time.Duration{10 * 24 * time.Hour, 20 * 24 * time.Hour, uploadGrantLifetime - 5*time.Minute} {
			f.offset.Store(int64(approved + at))
			w := PostToken(f.a, f.uploadRefresh(client, pair.Refresh))
			if err := json.Unmarshal(w.Body.Bytes(), &pair); err != nil || w.Code != http.StatusOK || pair.Scope != ScopeUpload {
				t.Fatalf("rotation after %v returned %d", at, w.Code)
			}
			if !f.uploadAccess(t, pair.Access) {
				t.Fatalf("rotation after %v issued a refused bearer", at)
			}
		}
		if pair.ExpiresIn > int64(5*time.Minute/time.Second) {
			t.Fatalf("access outlives its grant by %ds", pair.ExpiresIn)
		}
		f.offset.Store(int64(approved + uploadGrantLifetime))
		f.requireUploadEnded(t, client, pair)
	})
}
