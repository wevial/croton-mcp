//go:build linux || darwin

package owneroauth_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/mcpserver"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// TestAdvertisedScopes serves under a base path, which NewHTTP takes from the
// same settings as the authority: both metadata documents at their prefixed
// paths and the challenge on the prefixed MCP path list the same groups.
func TestAdvertisedScopes(t *testing.T) {
	const origin, base = "https://127.0.0.1:8787", "/croton"
	on, off := true, false
	for _, tc := range []struct {
		name   string
		writes bridge.WritesConfig
		want   []string
	}{
		{"writes off", bridge.WritesConfig{Enabled: &off}, []string{owneroauth.ScopeRead}},
		{"writes omitted", bridge.WritesConfig{}, []string{owneroauth.ScopeRead, owneroauth.ScopeOrganize, owneroauth.ScopeSend}},
		{"writes on", bridge.WritesConfig{Enabled: &on}, []string{owneroauth.ScopeRead, owneroauth.ScopeOrganize, owneroauth.ScopeSend}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := owneroauth.Defaults()
			settings.BasePath = base
			settings.SetWrites(tc.writes)
			settings.RemoteForward = settings.RemoteWrites // SMTP configured
			a := owneroauth.OpenFixture(t, settings)
			for _, path := range []string{owneroauth.AuthorizationMetadataPath(base), owneroauth.ResourceMetadataPath(base)} {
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
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, origin+base+"/mcp", strings.NewReader("{}")))
			want := `Bearer resource_metadata="` + origin + owneroauth.ResourceMetadataPath(base) + `", scope="` + strings.Join(tc.want, " ") + `"`
			if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != want {
				t.Fatalf("challenge %q (HTTP %d), want %q", w.Header().Get("WWW-Authenticate"), w.Code, want)
			}
		})
	}
}
