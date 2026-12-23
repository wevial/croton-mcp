//go:build linux || darwin

package owneroauth_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/mcpserver"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

func TestGroupedMailOAuth(t *testing.T) {
	const origin = "https://127.0.0.1:8787"

	// Both metadata documents and the bearer challenge list the enabled
	// groups. Export, Archive and Trash only make tools available within
	// mail.organize, so they never change the list.
	t.Run("Discovery", func(t *testing.T) {
		on, off := true, false
		read := []string{owneroauth.ScopeRead}
		organize := []string{owneroauth.ScopeRead, owneroauth.ScopeOrganize}
		send := []string{owneroauth.ScopeRead, owneroauth.ScopeOrganize, owneroauth.ScopeSend}
		for _, tc := range []struct {
			name      string
			writes    bridge.WritesConfig
			smtp      bool
			exportDir string
			want      []string
		}{
			{"writes off", bridge.WritesConfig{Enabled: &off}, false, "", read},
			{"writes off with SMTP and export", bridge.WritesConfig{Enabled: &off}, true, "/exports.test", read},
			{"writes omitted", bridge.WritesConfig{}, false, "", organize},
			{"writes omitted with export", bridge.WritesConfig{}, false, "/exports.test", organize},
			{"writes omitted with SMTP", bridge.WritesConfig{}, true, "", send},
			{"writes on", bridge.WritesConfig{Enabled: &on}, false, "", organize},
			{"writes on with SMTP and export", bridge.WritesConfig{Enabled: &on}, true, "/exports.test", send},
		} {
			t.Run(tc.name, func(t *testing.T) {
				settings := owneroauth.Defaults()
				settings.SetWrites(tc.writes)
				settings.RemoteForward = settings.RemoteWrites && tc.smtp
				exportDir := settings.SetExport(bridge.AttachmentsConfig{ExportDir: tc.exportDir})
				if want := map[bool]string{true: tc.exportDir}[settings.RemoteWrites]; exportDir != want {
					t.Fatalf("export directory %q, want %q", exportDir, want)
				}
				a := owneroauth.OpenFixture(t, settings)
				for _, path := range []string{owneroauth.AuthorizationMetadataPath(""), owneroauth.ResourceMetadataPath("")} {
					w := httptest.NewRecorder()
					a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, origin+path, nil))
					var meta struct {
						Scopes []string `json:"scopes_supported"`
					}
					if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &meta) != nil || !slices.Equal(meta.Scopes, tc.want) {
						t.Fatalf("metadata at %s lists %v (HTTP %d), want %v", path, meta.Scopes, w.Code, tc.want)
					}
				}

				handler, err := mcpserver.NewHTTP(origin, settings, false, nil, nil, nil, "", nil, nil, time.Second, bridge.Bounds{}, a.Access, a)
				if err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, origin+"/mcp", strings.NewReader("{}")))
				want := `Bearer resource_metadata="` + origin + owneroauth.ResourceMetadataPath("") + `", scope="` + strings.Join(tc.want, " ") + `"`
				if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != want {
					t.Fatalf("challenge %q (HTTP %d), want %q", w.Header().Get("WWW-Authenticate"), w.Code, want)
				}
			})
		}
	})

	// Per-tool write grants from before mail groups never map to a group by
	// name, mail.send included: their codes, bearers and refresh families end
	// and their clients pair once more. Read-only credentials carry on.
	t.Run("Cutover", func(t *testing.T) {
		settings := owneroauth.Defaults()
		settings.SetWrites(bridge.WritesConfig{})
		settings.RemoteForward = true
		a := owneroauth.OpenFixture(t, settings)
		refreshForm := func(client, token, scope string) url.Values {
			form := url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {token}}
			if scope != "" {
				form.Set("scope", scope)
			}
			return form
		}
		requireError := func(w *httptest.ResponseRecorder, code string) {
			t.Helper()
			if w.Code != http.StatusBadRequest || strings.TrimSpace(w.Body.String()) != `{"error":"`+code+`"}` {
				t.Fatalf("expected %s, got HTTP %d %s", code, w.Code, w.Body.String())
			}
		}
		requireScopes := func(token, want string) {
			t.Helper()
			if bearer, ok := a.Access(token); !ok || strings.Join(bearer.Scopes, " ") != want {
				t.Fatalf("bearer has %v (valid %v), want %q", bearer.Scopes, ok, want)
			}
		}

		for _, scopes := range [][]string{
			{owneroauth.ScopeSend},
			{owneroauth.ScopeRead, owneroauth.ScopeSend},
			{owneroauth.ScopeRead, "mail.seen", "mail.move"},
			{"mail.draft", "mail.attachment_export"},
		} {
			code, client, pair := owneroauth.PregroupFixture(t, a, scopes)
			requireError(owneroauth.PostToken(a, code), "invalid_grant")
			if _, ok := a.Access(pair.Access); ok {
				t.Fatalf("pre-group %v bearer still authorized", scopes)
			}
			for _, scope := range []string{"", owneroauth.ScopeRead, owneroauth.ScopeSend} {
				requireError(owneroauth.PostToken(a, refreshForm(client, pair.Refresh, scope)), "invalid_grant")
			}
		}

		// One fresh pairing restores every approved group.
		client, pair := owneroauth.PairFixture(t, a, "mail.read mail.organize mail.send")
		requireScopes(pair.Access, "mail.read mail.organize mail.send")
		pair = owneroauth.IssuedPair(t, owneroauth.PostToken(a, refreshForm(client, pair.Refresh, "")))
		requireScopes(pair.Access, "mail.read mail.organize mail.send")
		if !a.DispatchWrite(owneroauth.ScopeSend, pair.Access, func() {}) {
			t.Fatal("a fresh mail.send grant did not dispatch")
		}

		// A read-only credential, with or without a Scopes field, carries on
		// and regains nothing.
		for _, scopes := range [][]string{nil, {owneroauth.ScopeRead}} {
			code, client, pair := owneroauth.PregroupFixture(t, a, scopes)
			if issued := owneroauth.IssuedPair(t, owneroauth.PostToken(a, code)); issued.Scope != owneroauth.ScopeRead {
				t.Fatalf("pre-group read code issued %q", issued.Scope)
			}
			requireScopes(pair.Access, owneroauth.ScopeRead)
			for _, write := range []string{owneroauth.ScopeOrganize, owneroauth.ScopeSend, "mail.read mail.organize"} {
				requireError(owneroauth.PostToken(a, refreshForm(client, pair.Refresh, write)), "invalid_scope")
			}
			next := owneroauth.IssuedPair(t, owneroauth.PostToken(a, refreshForm(client, pair.Refresh, "")))
			requireScopes(next.Access, owneroauth.ScopeRead)

			// A replay revokes the family for good.
			requireError(owneroauth.PostToken(a, refreshForm(client, pair.Refresh, "")), "invalid_grant")
			requireError(owneroauth.PostToken(a, refreshForm(client, next.Refresh, "")), "invalid_grant")
			if _, ok := a.Access(next.Access); ok {
				t.Fatal("revoked pre-group bearer still authorized")
			}
		}

		// A narrowed group grant stays narrow, and an approved group does not
		// bring a group it never named.
		narrowed, pair := owneroauth.PairFixture(t, a, "mail.read mail.organize")
		pair = owneroauth.IssuedPair(t, owneroauth.PostToken(a, refreshForm(narrowed, pair.Refresh, owneroauth.ScopeRead)))
		requireError(owneroauth.PostToken(a, refreshForm(narrowed, pair.Refresh, owneroauth.ScopeOrganize)), "invalid_scope")
		pair = owneroauth.IssuedPair(t, owneroauth.PostToken(a, refreshForm(narrowed, pair.Refresh, "")))
		requireScopes(pair.Access, owneroauth.ScopeRead)
		organizer, pair := owneroauth.PairFixture(t, a, "mail.read mail.organize")
		requireError(owneroauth.PostToken(a, refreshForm(organizer, pair.Refresh, "mail.read mail.organize mail.send")), "invalid_scope")
		if a.DispatchWrite(owneroauth.ScopeSend, pair.Access, func() { t.Fatal("an organize grant dispatched a send") }) {
			t.Fatal("an organize grant admitted mail.send")
		}
	})
}

// TestPinnedRead pairs a client pinned to mail.read that treats every
// challenge scope as mandatory and stops at one outside its pin.
func TestPinnedRead(t *testing.T) {
	const origin = "https://127.0.0.1:8787"
	settings := owneroauth.Defaults()
	settings.SetWrites(bridge.WritesConfig{})
	a := owneroauth.OpenFixture(t, settings)
	handler, err := mcpserver.NewHTTP(origin, settings, false, nil, nil, nil, "", nil, nil, time.Second, bridge.Bounds{}, a.Access, a)
	if err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, origin+"/mcp", nil))
	challenge := w.Header().Get("WWW-Authenticate")
	if w.Code != http.StatusUnauthorized || !strings.HasPrefix(challenge, "Bearer ") {
		t.Fatalf("challenge %q (HTTP %d)", challenge, w.Code)
	}
	_, scope, _ := strings.Cut(challenge, `scope="`)
	scope, _, _ = strings.Cut(scope, `"`)
	for _, demanded := range strings.Fields(scope) {
		if demanded != owneroauth.ScopeRead {
			t.Fatalf("client pinned to mail.read stopped before registration: challenge demands %s", demanded)
		}
	}

	_, pair := owneroauth.PairFixture(t, a, owneroauth.ScopeRead)
	if bearer, ok := a.Access(pair.Access); !ok || !slices.Equal(bearer.Scopes, []string{owneroauth.ScopeRead}) {
		t.Fatalf("bearer has %v (valid %v), want only mail.read", bearer.Scopes, ok)
	}
}
