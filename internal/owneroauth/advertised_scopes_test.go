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

func TestAdvertisedScopes(t *testing.T) {
	const origin = "https://127.0.0.1:8787"
	on, off := true, false
	for _, tc := range []struct {
		name   string
		writes bridge.WritesConfig
	}{
		{"writes off", bridge.WritesConfig{Enabled: &off}},
		{"writes omitted", bridge.WritesConfig{}},
		{"writes on", bridge.WritesConfig{Enabled: &on}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := owneroauth.Defaults()
			settings.SetWrites(tc.writes)
			settings.RemoteForward = settings.RemoteWrites // SMTP configured
			a := owneroauth.OpenFixture(t, settings)
			scopes := func(path string) []string {
				t.Helper()
				w := httptest.NewRecorder()
				a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, origin+path, nil))
				var meta struct {
					Scopes []string `json:"scopes_supported"`
				}
				if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &meta) != nil {
					t.Fatalf("metadata at %s returned HTTP %d", path, w.Code)
				}
				return meta.Scopes
			}

			server := scopes(owneroauth.AuthorizationMetadataPath(""))
			if slices.Equal(server, []string{owneroauth.ScopeRead}) == settings.RemoteWrites {
				t.Fatalf("authorization server scopes %v with writes %v", server, settings.RemoteWrites)
			}
			if resource := scopes(owneroauth.ResourceMetadataPath("")); !slices.Equal(resource, server) {
				t.Fatalf("protected resource scopes %v, want %v", resource, server)
			}

			handler, err := mcpserver.NewHTTP(origin, "", settings.Scopes(), false, nil, nil, nil, "", nil, time.Second, a.Access, a)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, origin+"/mcp", strings.NewReader("{}")))
			want := `Bearer resource_metadata="` + origin + owneroauth.ResourceMetadataPath("") + `", scope="` + strings.Join(server, " ") + `"`
			if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != want {
				t.Fatalf("challenge %q (HTTP %d), want %q", w.Header().Get("WWW-Authenticate"), w.Code, want)
			}
		})
	}
}
