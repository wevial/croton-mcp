//go:build linux || darwin

package owneroauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, issuer+path, nil))
		return w
	}
	checkMetadata := func(path string, scopes ...string) {
		t.Helper()
		w := get(path)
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
	requireInvalidScope(get("/authorize?" + query.Encode()))

	settings.RemoteWrites = true
	a = reopenTest(t, a, dir, settings)
	checkMetadata(AuthorizationMetadataPath(""), ScopeRead, ScopeSeen)
	checkMetadata(ResourceMetadataPath(""), ScopeRead)
	owner, err := a.claim(startWindow(t, a).Fragment)
	if err != nil {
		t.Fatal(err)
	}
	id = registerClient(t, a, registration{Redirects: []string{nativeRedirect}, Grants: []string{"authorization_code", "refresh_token"}})
	query = authorizationQuery(id, nativeRedirect)
	for _, invalid := range []string{"mail.move", "mail.read mail.send", "mail.read\tmail.seen", ""} {
		query.Set("scope", invalid)
		requireInvalidScope(get("/authorize?" + query.Encode()))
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

		sent := false
		admitted := a.DispatchSeen(pair.Access, func() { sent = true })
		if sent != slices.Contains(strings.Fields(want), ScopeSeen) || admitted != sent {
			t.Fatal("STORE dispatch disagrees with the issued scopes")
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

	checkReadOnlyRefresh := func() {
		t.Helper()
		form := refreshForm(id, pair.Refresh)
		form.Set("scope", ScopeSeen)
		requireInvalidScope(PostToken(a, form))
		form.Del("scope")
		pair = IssuedPair(t, PostToken(a, form))
		checkAccess(ScopeRead)
	}
	a = reopenTest(t, a, dir, settings)
	checkReadOnlyRefresh()

	// Even with Seen enabled, exchanging a default grant cannot add it.
	readCode, readReq := approvedGrant(t, a, "authorization_code", "refresh_token")
	readForm := codeForm(readCode, readReq)
	readForm.Set("scope", ScopeSeen)
	requireInvalidScope(PostToken(a, readForm))
	readForm.Set("scope", ScopeRead)
	if issued := IssuedPair(t, PostToken(a, readForm)); issued.Scope != ScopeRead {
		t.Fatal("code exchange did not preserve the default read grant")
	}

	// Legacy access and refresh records lack a Scopes field.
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
	checkReadOnlyRefresh()

	t.Run("UnpairDuringDispatch", testUnpairDuringDispatch)
}

func testUnpairDuringDispatch(t *testing.T) {
	settings := Defaults()
	settings.RemoteWrites = true
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	client := secret()
	const token = "seen.test"
	err := a.db.Update(func(tx *bolt.Tx) error {
		return put(tx, "access", token, access{
			BearerAccess: BearerAccess{Client: client, Scopes: []string{ScopeSeen}},
			Resource:     issuer + "/mcp", Expires: time.Now().Add(time.Hour),
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	var conn net.Conn
	admitted := a.DispatchSeen(token, func() {
		// The bearer has passed its final check. Hold submission here while
		// the owner requests unpair on the live socket.
		conn, err = sendOwnerRequest(t.Context(), dir, "unpair "+client)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })

		if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		var first [1]byte
		if n, err := conn.Read(first[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("unpair did not wait for Seen submission", err)
		}
	})
	if !admitted {
		t.Fatal("valid Seen dispatch refused")
	}

	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var out reply
	if err := json.NewDecoder(conn).Decode(&out); err != nil || !out.OK {
		t.Fatal("unpair did not succeed after Seen submission", err)
	}

	if a.DispatchSeen(token, func() { t.Fatal("revoked bearer reached submission") }) {
		t.Fatal("dispatch admitted after unpair")
	}
}
