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

	t.Run("ValidControls", func(t *testing.T) {
		_, adapter := startTLSHeaderAdapter(t, testkit.ImplicitTLS, options)
		_, other := startTLSHeaderAdapter(t, testkit.ImplicitTLS, options)
		ctx := context.Background()

		if _, err := adapter.ReadForwardSource(ctx, headerTestID(t, adapter, 9001, 101), true); err != nil {
			t.Fatalf("first ReadForwardSource: %v", err)
		}
		selection := headerTestID(t, adapter, 9001, 101)

		// The connection closes and the adapter reconnects as the same login.
		adapter.invalidate(adapter.session)
		source, err := adapter.ReadForwardSource(ctx, selection, true)
		if err != nil || source.Login != "fixture-user" || source.Subject != "forward me" {
			t.Fatalf("same-login selection = %+v, %v, want the source", source, err)
		}

		refusals := map[string]string{
			"StaleUIDValidity": headerTestID(t, adapter, 9000, 101),
			"OtherAdapter":     headerTestID(t, other, 9001, 101),
		}
		for name, identifier := range refusals {
			source, err := adapter.ReadForwardSource(ctx, identifier, true)
			if CodeOf(err) != CodeStaleMessageID || source != (ForwardSource{}) {
				t.Fatalf("%s selection = %+v, %v, want %s", name, source, err, CodeStaleMessageID)
			}
		}
	})

	t.Run("ChangedLoginOnRetry", func(t *testing.T) {
		server, adapter := startTLSHeaderAdapter(t, testkit.ImplicitTLS, options)
		ctx := context.Background()

		if _, err := adapter.ReadForwardSource(ctx, headerTestID(t, adapter, 9001, 101), true); err != nil {
			t.Fatalf("login A ReadForwardSource: %v", err)
		}
		selection := headerTestID(t, adapter, 9001, 101)

		// Login A's connection drops under the retained session, so the first
		// attempt fails and the automatic retry reconnects as login B.
		_ = adapter.session.Abort()
		helper := adapter.config.IMAP.CredentialCommand
		helper[len(helper)-1] = "other-login"

		before := server.Commands()
		source, err := adapter.ReadForwardSource(ctx, selection, true)
		if adapter.login != "other-user" {
			t.Fatalf("adapter reconnected as %q, want login B", adapter.login)
		}
		if CodeOf(err) != CodeStaleMessageID || source != (ForwardSource{}) {
			t.Fatalf("login A selection on retry under login B = %+v, %v, want %s", source, err, CodeStaleMessageID)
		}
		retried := false
		for _, command := range server.Commands()[len(before):] {
			if command.ConnectionID == before[0].ConnectionID {
				t.Fatalf("first attempt reached login A's closed connection: %q", command.Raw)
			}
			retried = retried || command.Name == "LOGIN"
			if command.Name == "EXAMINE" || command.Name == "UID" {
				t.Fatalf("login A selection reached %q on login B's retry", command.Raw)
			}
		}
		if !retried {
			t.Fatal("ReadForwardSource did not retry on a new connection")
		}
	})
}
