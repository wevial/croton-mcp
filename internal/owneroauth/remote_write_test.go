//go:build linux || darwin

package owneroauth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestRemoteWriteGrant(t *testing.T) {
	settings := Defaults()
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	checkMetadata := func(path string, scopes ...string) {
		t.Helper()
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, issuer+path, nil))
		var meta struct {
			Scopes []string `json:"scopes_supported"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &meta) != nil || !slices.Equal(meta.Scopes, scopes) {
			t.Fatalf("unexpected scopes at %s: %v", path, meta.Scopes)
		}
	}
	checkMetadata(AuthorizationMetadataPath(""), ScopeRead)
	checkMetadata(ResourceMetadataPath(""), ScopeRead)
	startWindow(t, a)
	id := registerClient(t, a, registration{Redirects: []string{nativeRedirect}})
	query := authorizationQuery(id, nativeRedirect)
	query.Set("scope", ScopeSeen)
	requireInvalidScope := func(w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"error":"invalid_scope"}` {
			t.Fatalf("expected invalid_scope (HTTP %d)", w.Code)
		}
	}
	authorize := func(q url.Values) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, issuer+"/authorize?"+q.Encode(), nil))
		return w
	}
	requireInvalidScope(authorize(query))

	settings.RemoteWrites = true
	a = reopenTest(t, a, dir, settings)
	checkMetadata(AuthorizationMetadataPath(""), ScopeRead, ScopeSeen)
	checkMetadata(ResourceMetadataPath(""), ScopeRead)
	link := startWindow(t, a)
	owner, err := a.claim(link.Fragment)
	if err != nil {
		t.Fatal(err)
	}
	id = registerClient(t, a, registration{Redirects: []string{nativeRedirect}, Grants: []string{"authorization_code", "refresh_token"}})
	query = authorizationQuery(id, nativeRedirect)
	for _, invalid := range []string{"mail.move", "mail.read mail.send", "mail.read\tmail.seen", ""} {
		query.Set("scope", invalid)
		requireInvalidScope(authorize(query))
	}
	query.Set("scope", "mail.read mail.seen")
	req, err := a.authorize(query)
	if err != nil {
		t.Fatal(err)
	}
	details, err := a.signin(owner, req.browser, req.requestID)
	if err != nil {
		t.Fatal(err)
	}
	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	display := bytes.NewBufferString(details.Code + "\n")
	err = Terminal(t.Context(), dir, "approve", display)
	stop()
	if err != nil || !strings.Contains(display.String(), "Requested scopes: mail.read mail.seen\n") {
		t.Fatal("terminal approval did not show the requested scopes", err)
	}

	code := collectGrant(t, a, owner, req)
	form := codeForm(code, req)
	form.Set("resource", req.Resource+"/")
	requireGrantDenial(t, PostToken(a, form))
	form.Set("resource", req.Resource)
	form.Set("scope", "mail.move")
	requireInvalidScope(PostToken(a, form))
	form.Del("scope")
	pair := IssuedPair(t, PostToken(a, form))
	checkAccess := func(want string) {
		t.Helper()
		access, ok := a.Access(pair.Access)
		if !ok || access.Client != id || strings.Join(access.Scopes, " ") != want || pair.Scope != want {
			t.Fatalf("issued scopes = %q, stored = %v, want %s", pair.Scope, access.Scopes, want)
		}
	}
	checkAccess("mail.read mail.seen")
	form = refreshForm(id, pair.Refresh)
	form.Set("resource", req.Resource+"/")
	requireGrantDenial(t, PostToken(a, form))
	form.Del("resource")
	pair = IssuedPair(t, PostToken(a, form))
	checkAccess("mail.read mail.seen")

	form = refreshForm(id, pair.Refresh)
	form.Set("scope", ScopeRead)
	old := pair.Access
	pair = IssuedPair(t, PostToken(a, form))
	if _, ok := a.Access(old); ok {
		t.Fatal("old write bearer survived rotation")
	}
	checkAccess(ScopeRead)
	a = reopenTest(t, a, dir, settings)
	form = refreshForm(id, pair.Refresh)
	form.Set("scope", ScopeSeen)
	requireInvalidScope(PostToken(a, form))
	form.Del("scope")
	pair = IssuedPair(t, PostToken(a, form))
	checkAccess(ScopeRead)

	// A code from a default grant cannot be upgraded at exchange, even
	// when the new scope is supported by the server.
	readCode, readReq := approvedGrant(t, a, "authorization_code", "refresh_token")
	readForm := codeForm(readCode, readReq)
	readForm.Set("scope", ScopeSeen)
	requireInvalidScope(PostToken(a, readForm))
	readForm.Set("scope", ScopeRead)
	if issued := IssuedPair(t, PostToken(a, readForm)); issued.Scope != ScopeRead {
		t.Fatal("code exchange did not preserve the default read grant")
	}

	// Seed pre-scope JSON as persisted by the previous release.
	err = a.db.Update(func(tx *bolt.Tx) error {
		legacy := map[string]any{"Client": id, "Resource": req.Resource, "Expires": time.Now().Add(time.Hour)}
		if err := put(tx, "access", "legacy.test", legacy); err != nil {
			return err
		}
		legacy["Refresh"] = digest(pair.Refresh)
		legacy["Access"] = digest(pair.Access)
		return putRecord(tx.Bucket([]byte("families")).Bucket(digest(id)), []byte("current"), legacy)
	})
	if err != nil {
		t.Fatal(err)
	}
	if bearer, ok := a.Access("legacy.test"); !ok || !bearer.Scopes.ExactOne(ScopeRead) {
		t.Fatal("legacy access did not remain read-only")
	}
	form = refreshForm(id, pair.Refresh)
	form.Set("scope", ScopeSeen)
	requireInvalidScope(PostToken(a, form))
	form.Del("scope")
	pair = IssuedPair(t, PostToken(a, form))
	checkAccess(ScopeRead)
}
