//go:build linux || darwin

package owneroauth

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/bridge"
)

const readDraft = ScopeRead + " " + ScopeDraft

// A client that names mail.draft pairs only at the terminal, which says what
// the scope allows. Nothing a client discovers mentions it.
func TestDraftPair(t *testing.T) {
	settings := Defaults()
	settings.SetWrites(bridge.WritesConfig{})
	settings.RemoteForward = true
	f := newTailnetFixture(t, settings)

	for _, path := range []string{AuthorizationMetadataPath(""), ResourceMetadataPath("")} {
		w := publicRequest(f.a, "GET", path, nil, nil, nil)
		var meta struct {
			Scopes []string `json:"scopes_supported"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &meta) != nil || !slices.Equal(meta.Scopes, []string{ScopeRead, ScopeOrganize, ScopeSend}) {
			t.Fatalf("metadata at %s lists %v (HTTP %d)", path, meta.Scopes, w.Code)
		}
	}
	if challenge := Challenge(issuer, ""); strings.Contains(challenge, "scope") || strings.Contains(challenge, ScopeDraft) {
		t.Fatalf("challenge %q names a scope", challenge)
	}

	// Without a terminal window, the tailnet lane refuses the scope.
	_, id := publicRegister(f.a)
	query := authorizationQuery(id, nativeRedirect)
	query.Set("scope", readDraft)
	if w := publicRequest(f.a, "GET", "/authorize?"+query.Encode(), nil, nil, nil); w.Code != http.StatusForbidden {
		t.Fatalf("unattended mail.draft request returned %d", w.Code)
	}

	p := f.signIn(t, readDraft)
	if strings.Contains(p.approvePage, "/owner/approve") {
		t.Fatal("offered tailnet approval for mail.draft")
	}
	f.approve(t, p, "approve", http.StatusForbidden)
	f.finish(t, p, p.finishForm(), p.cookies, http.StatusForbidden)

	stop, err := f.a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	display := new(bytes.Buffer)
	if err := Terminal(t.Context(), filepath.Dir(f.a.db.Path()), "approve", struct {
		io.Reader
		io.Writer
	}{strings.NewReader(p.comparison + "\n"), display}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Requested scopes: mail.read mail.draft\n", "create drafts", "list your sender addresses"} {
		if !strings.Contains(display.String(), want) {
			t.Fatalf("terminal approval does not show %q", want)
		}
	}
	callback := f.finish(t, p, p.finishForm(), p.cookies, http.StatusSeeOther)
	w := PostToken(f.a, url.Values{
		"grant_type": {"authorization_code"}, "code": {callback.Query().Get("code")}, "client_id": {p.clientID},
		"redirect_uri": {p.redirect}, "resource": {issuer + "/mcp"}, "code_verifier": {verifier},
	})
	var pair tokenPair
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &pair) != nil {
		t.Fatalf("token exchange returned %d", w.Code)
	}
	requireScope(t, f.a, pair, readDraft)

	// An omitted scope never brings mail.draft, nor does a request for the
	// other groups, whose approval says nothing about it.
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	for scope, want := range map[string]string{"": ScopeRead, "mail.read mail.organize mail.send": "mail.read mail.organize mail.send"} {
		a.start()
		query := authorizationQuery(registerClient(t, a, registration{Redirects: []string{nativeRedirect}}), nativeRedirect)
		if scope != "" {
			query.Set("scope", scope)
		}
		if req, err := a.authorize(query); err != nil || strings.Join(req.Scopes, " ") != want {
			t.Fatalf("scope %q: %v, want %q", scope, err, want)
		}
	}
	if _, _, display := terminalPair(t, a, dir, ScopeOrganize); strings.Contains(display, ScopeDraft) {
		t.Fatal("an organize approval names mail.draft")
	}

	// With writes off, the owner cannot be asked for it.
	settings.SetWrites(bridge.WritesConfig{Enabled: new(false)})
	a = reopenTest(t, a, dir, settings)
	a.start()
	query = authorizationQuery(registerClient(t, a, registration{Redirects: []string{nativeRedirect}}), nativeRedirect)
	query.Set("scope", readDraft)
	if w := publicRequest(a, "GET", "/authorize?"+query.Encode(), nil, nil, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("mail.draft request with writes off returned %d", w.Code)
	}
}

// A mail.draft grant keeps or loses rights across refresh and restart, and
// never gains any.
func TestDraftGrant(t *testing.T) {
	on, off := Defaults(), Defaults()
	on.SetWrites(bridge.WritesConfig{})
	on.RemoteForward = true
	off.SetWrites(bridge.WritesConfig{Enabled: new(false)})
	dir := privateDir(t)
	a := openTest(t, dir, on)
	dispatches := func(token, scope string) bool {
		t.Helper()
		sent := false
		if admitted := a.DispatchWrite(scope, token, func() { sent = true }); admitted != sent {
			t.Fatal("dispatch result differs from its submission")
		}
		return sent
	}
	requireDraftOnly := func(token string) {
		t.Helper()
		if !dispatches(token, ScopeDraft) || dispatches(token, ScopeOrganize) || dispatches(token, ScopeSend) {
			t.Fatal("the grant does not dispatch exactly mail.draft")
		}
	}

	client, pair := PairFixture(t, a, readDraft)
	requireScope(t, a, pair, readDraft)
	requireDraftOnly(pair.Access)
	pair = rotate(t, a, client, pair, readDraft)
	requireDraftOnly(pair.Access)
	for _, wider := range []string{ScopeOrganize, "mail.read mail.organize", readDraft + " mail.organize", readDraft + " mail.send"} {
		requireInvalidScope(t, a, client, pair, wider)
	}

	// mail.draft alone brings no read access.
	drafter, alone := PairFixture(t, a, ScopeDraft)
	requireScope(t, a, alone, ScopeDraft)

	// A narrowed grant stays narrow, and no other grant gains mail.draft.
	narrowed, explicit := PairFixture(t, a, readDraft)
	form := refreshForm(narrowed, explicit.Refresh)
	form.Set("scope", ScopeRead)
	explicit = IssuedPair(t, PostToken(a, form))
	requireScope(t, a, explicit, ScopeRead)
	requireInvalidScope(t, a, narrowed, explicit, readDraft)
	rotate(t, a, narrowed, explicit, ScopeRead)
	organizer, organize := PairFixture(t, a, "mail.read mail.organize")
	requireInvalidScope(t, a, organizer, organize, readDraft)
	if dispatches(organize.Access, ScopeDraft) {
		t.Fatal("an organize grant dispatched as mail.draft")
	}

	// Writes off leaves only read, and writes on restores the same grant.
	a = reopenTest(t, a, dir, off)
	if bearer, ok := a.Access(pair.Access); !ok || !bearer.Scopes.ExactOne(ScopeRead) || dispatches(pair.Access, ScopeDraft) {
		t.Fatal("mail.draft outlived writes")
	}
	if _, ok := a.Access(alone.Access); ok {
		t.Fatal("a draft-only bearer outlived writes")
	}
	requireInvalidScope(t, a, client, pair, readDraft)
	pair = rotate(t, a, client, pair, ScopeRead)
	a = reopenTest(t, a, dir, on)
	pair = rotate(t, a, client, pair, readDraft)
	requireDraftOnly(pair.Access)
	rotate(t, a, drafter, alone, ScopeDraft)

	// The per-tool mail.draft from before mail groups stays invalid.
	for _, scopes := range [][]string{{ScopeDraft}, {ScopeRead, ScopeDraft}} {
		code, client, pair := PregroupFixture(t, a, scopes)
		requireGrantDenial(t, PostToken(a, code))
		if _, ok := a.Access(pair.Access); ok || dispatches(pair.Access, ScopeDraft) {
			t.Fatalf("pre-group %v bearer still authorized", scopes)
		}
		for _, scope := range []string{"", ScopeRead, ScopeDraft} {
			form := refreshForm(client, pair.Refresh)
			if scope != "" {
				form.Set("scope", scope)
			}
			requireGrantDenial(t, PostToken(a, form))
		}
	}
}
