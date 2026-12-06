package mcpserver

import (
	"testing"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// An HTTP tool call's audit line names the caller the bearer belongs to,
// including on a write refused at admission. With audit off, none is written.
func TestOAuthAudit(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		var log auditLog
		log.auditor = NewAuditor(bridge.AuditConfig{Enabled: enabled}, &log)
		access := func(token string) (owneroauth.BearerAccess, bool) {
			return owneroauth.BearerAccess{Client: "client-id.test", Name: "Client \"name\".test", Scopes: []string{owneroauth.ScopeRead}}, token == "named.test"
		}
		session := seenClient(t, seenEndpoint(t, &fakeMail{}, false, log.auditor, access), "named.test", "2026-07-28")

		callTool(t, session, "list_folders", map[string]any{})
		requireToolError(t, callTool(t, session, "mark_read", map[string]any{}), errAccessDenied)

		want := `{"event":"tool_call","tool":"list_folders","outcome":"ok","client_id":"client-id.test","client_name":"Client \"name\".test"}
{"event":"tool_call","tool":"mark_read","outcome":"error","code":"access_denied","client_id":"client-id.test","client_name":"Client \"name\".test"}
`
		if !enabled {
			want = ""
		}
		if log.String() != want {
			t.Fatalf("audit (enabled %t) = %s", enabled, log.String())
		}
	}
}
