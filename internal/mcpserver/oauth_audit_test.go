package mcpserver

import (
	"sync/atomic"
	"testing"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// An HTTP tool call's audit line names the caller admitted at HTTP, with an
// empty name for one that registered none, including on a write refused
// after its bearer lapsed. With audit off, none is written.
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

		want := `{"event":"tool_call","tool":"list_folders","outcome":"ok","client_id":"named-id.test","client_name":"Client \"name\".test"}
{"event":"tool_call","tool":"mark_read","outcome":"error","code":"access_denied","client_id":"named-id.test","client_name":"Client \"name\".test"}
{"event":"tool_call","tool":"list_folders","outcome":"ok","client_id":"unnamed-id.test","client_name":""}
{"event":"tool_call","tool":"mark_read","outcome":"error","code":"access_denied","client_id":"unnamed-id.test","client_name":""}
`
		if !enabled {
			want = ""
		}
		if log.String() != want {
			t.Fatalf("audit (enabled %t) = %s", enabled, log.String())
		}
	}
}
