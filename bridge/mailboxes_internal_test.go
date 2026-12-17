package bridge

import (
	"context"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/internal/testkit"
)

// A retained session Bridge already closed is replaced before the LIST, so
// the first mailbox write after an idle drop still applies after one LIST.
func TestMailboxManagementReopensClosedSession(t *testing.T) {
	server, adapter := startTLSHeaderAdapter(t, testkit.ImplicitTLS, testkit.Options{Stateful: &testkit.StatefulOptions{ManageMailboxes: true, Mailboxes: []testkit.MailboxSeed{
		{Name: "INBOX"},
		{Name: "Folders", Attributes: []string{`\Noselect`}},
	}}})
	ctx := context.Background()
	if _, err := adapter.ListFolders(ctx); err != nil {
		t.Fatal(err)
	}
	closed := adapter.workers[0].connectionClosed
	_ = adapter.workers[0].session.Abort()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("the retained session did not close")
	}

	mark := len(server.Commands())
	if result, err := adapter.CreateMailbox(ctx, "Folders/New"); err != nil || result.Outcome != OutcomeApplied {
		t.Fatalf("CreateMailbox = %+v, %v", result, err)
	}
	lists := 0
	for _, command := range server.Commands()[mark:] {
		if command.Name == "LIST" {
			lists++
		}
	}
	if lists != 1 {
		t.Fatalf("CreateMailbox sent %d LISTs", lists)
	}
}
