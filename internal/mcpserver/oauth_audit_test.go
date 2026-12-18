package mcpserver

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// An HTTP tool call's audit line names the caller admitted at HTTP, with an
// empty name for one that registered none, including on a write refused
// after its bearer lapsed. A registration, authorization or token request
// refused by the public rate limit writes its OAuth event. With audit off,
// none is written.
func TestOAuthAudit(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		var log auditLog
		log.auditor = NewAuditor(bridge.AuditConfig{Enabled: enabled}, &log)
		var expired atomic.Bool
		var checks atomic.Int32
		access := func(token string) (owneroauth.BearerAccess, bool) {
			switch token {
			case "named.test":
				return owneroauth.BearerAccess{Client: "named-id.test", Name: "Client \"name\".test", Scopes: []string{owneroauth.ScopeRead}}, true
			case "unnamed.test":
				// Once expired, the bearer passes HTTP admission and lapses before dispatch.
				if expired.Load() && checks.Add(1) > 1 {
					return owneroauth.BearerAccess{}, false
				}
				return owneroauth.BearerAccess{Client: "unnamed-id.test", Scopes: []string{owneroauth.ScopeRead}}, true
			}
			return owneroauth.BearerAccess{}, false
		}
		endpoint := seenEndpoint(t, &fakeMail{}, false, log.auditor, access)
		named := seenClient(t, endpoint, "named.test", "2026-07-28")
		unnamed := seenClient(t, endpoint, "unnamed.test", "2026-07-28")

		callTool(t, named, "list_folders", map[string]any{})
		requireToolError(t, callTool(t, named, "mark_read", map[string]any{}), errAccessDenied)
		callTool(t, unnamed, "list_folders", map[string]any{})
		expired.Store(true)
		requireToolError(t, callTool(t, unnamed, "mark_read", map[string]any{}), errAccessDenied)

		const origin = "https://proxy.test"
		oauth := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
		public, err := NewHTTP(origin, owneroauth.Settings{}, true, nil, nil, nil, "", nil, log.auditor, time.Second, publicReads, access, oauth)
		if err != nil {
			t.Fatal(err)
		}
		limited := func(method, path string, want int) {
			t.Helper()
			w := httptest.NewRecorder()
			public.ServeHTTP(w, httptest.NewRequest(method, origin+path, nil))
			if w.Code != want {
				t.Fatalf("%s %s returned HTTP %d, want %d", method, path, w.Code, want)
			}
		}
		// Unauthenticated requests share one bucket of 30 a minute.
		for range 30 {
			limited("GET", "/.well-known/oauth-authorization-server", http.StatusNoContent)
		}
		limited("POST", "/register", http.StatusTooManyRequests)
		limited("GET", "/authorize?client_id=limited.test", http.StatusTooManyRequests)
		limited("POST", "/token", http.StatusTooManyRequests)
		limited("GET", "/.well-known/oauth-authorization-server", http.StatusTooManyRequests)

		want := `{"event":"tool_call","tool":"list_folders","outcome":"ok","client_id":"named-id.test","client_name":"Client \"name\".test"}
{"event":"tool_call","tool":"mark_read","outcome":"error","code":"access_denied","client_id":"named-id.test","client_name":"Client \"name\".test"}
{"event":"tool_call","tool":"list_folders","outcome":"ok","client_id":"unnamed-id.test","client_name":""}
{"event":"tool_call","tool":"mark_read","outcome":"error","code":"access_denied","client_id":"unnamed-id.test","client_name":""}
{"event":"oauth_register","outcome":"rejected","reason":"rate_limit"}
{"event":"oauth_authorize","outcome":"rejected","reason":"rate_limit"}
{"event":"oauth_token_refused","reason":"rate_limit"}
`
		if !enabled {
			want = ""
		}
		if log.String() != want {
			t.Fatalf("audit (enabled %t) = %s", enabled, log.String())
		}
	}
}
