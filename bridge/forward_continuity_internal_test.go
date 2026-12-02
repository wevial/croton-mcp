package bridge

import (
	"context"
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

func TestForwardSelectionContinuity(t *testing.T) {
	options := testkit.Options{
		Messages:       []string{"From: Sender <sender@croton.test>\r\nDate: Tue, 01 Dec 2026 10:00:00 +0000\r\nSubject: forward me\r\n\r\nfirst\r\n"},
		BodyStructures: []*testkit.BodyPart{{Kind: testkit.BodyPartText, Type: "text", Subtype: "plain", Size: 7, Lines: 1}},
	}

	t.Run("ChangedLogin", func(t *testing.T) {
		server, adapter := startTLSHeaderAdapter(t, testkit.ImplicitTLS, options)
		ctx := context.Background()

		// Login A authenticates and issues the selection.
		if _, err := adapter.ReadForwardSource(ctx, headerTestID(t, adapter, 9001, 101), true); err != nil {
			t.Fatalf("login A ReadForwardSource: %v", err)
		}
		selection := headerTestID(t, adapter, 9001, 101)

		// The connection closes and the adapter reconnects as login B with
		// the same mailbox, UIDVALIDITY and UID.
		adapter.invalidate(adapter.session)
		helper := adapter.config.IMAP.CredentialCommand
		helper[len(helper)-1] = "other-login"

		before := len(server.Commands())
		source, err := adapter.ReadForwardSource(ctx, selection, true)
		if adapter.login != "other-user" {
			t.Fatalf("adapter reconnected as %q, want login B", adapter.login)
		}
		if CodeOf(err) != CodeStaleMessageID || source != (ForwardSource{}) {
			t.Fatalf("login A selection under login B = %+v, %v, want %s", source, err, CodeStaleMessageID)
		}
		for _, command := range server.Commands()[before:] {
			if command.Name == "EXAMINE" || command.Name == "UID" {
				t.Fatalf("login A selection reached %q under login B", command.Raw)
			}
		}

		if _, err := adapter.ReadForwardSource(ctx, headerTestID(t, adapter, 9001, 101), true); err != nil {
			t.Fatalf("login B selection: %v", err)
		}
	})
}
