package bridge

import (
	"context"
	"reflect"
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

func TestForwardSelectionContinuity(t *testing.T) {
	options := testkit.Options{
		Messages:       []string{"From: Sender <sender@croton.test>\r\nDate: Tue, 01 Dec 2026 10:00:00 +0000\r\nSubject: forward me\r\n\r\nfirst\r\n"},
		BodyStructures: []*testkit.BodyPart{{Kind: testkit.BodyPartText, Type: "text", Subtype: "plain", Size: 7, Lines: 1}},
	}
	ctx := context.Background()

	t.Run("ValidControls", func(t *testing.T) {
		_, adapter := startTLSHeaderAdapter(t, testkit.ImplicitTLS, options)
		_, other := startTLSHeaderAdapter(t, testkit.ImplicitTLS, options)

		if _, err := adapter.ReadForwardSource(ctx, headerTestID(t, adapter, 9001, 101), true, nil, nil); err != nil {
			t.Fatalf("first ReadForwardSource: %v", err)
		}
		selection := headerTestID(t, adapter, 9001, 101)

		// The connection closes and the adapter reconnects as the same login.
		adapter.invalidate(adapter.workers[0].session)
		source, err := adapter.ReadForwardSource(ctx, selection, true, nil, nil)
		if err != nil || source.Login != "fixture-user" || source.Subject != "forward me" {
			t.Fatalf("same-login selection = %+v, %v, want the source", source, err)
		}

		refusals := map[string]string{
			"StaleUIDValidity": headerTestID(t, adapter, 9000, 101),
			"OtherAdapter":     headerTestID(t, other, 9001, 101),
		}
		for name, identifier := range refusals {
			source, err := adapter.ReadForwardSource(ctx, identifier, true, nil, nil)
			if CodeOf(err) != CodeStaleMessageID || !reflect.DeepEqual(source, ForwardSource{}) {
				t.Fatalf("%s selection = %+v, %v, want %s", name, source, err, CodeStaleMessageID)
			}
		}
	})

	t.Run("ChangedLoginOnRetry", func(t *testing.T) {
		server, adapter := startTLSHeaderAdapter(t, testkit.ImplicitTLS, options)

		if _, err := adapter.ReadForwardSource(ctx, headerTestID(t, adapter, 9001, 101), true, nil, nil); err != nil {
			t.Fatalf("login A ReadForwardSource: %v", err)
		}
		selection := headerTestID(t, adapter, 9001, 101)

		// Login A's connection drops under the retained session, so the first
		// attempt fails and the automatic retry reconnects as login B.
		_ = adapter.workers[0].session.Abort()
		helper := adapter.config.IMAP.CredentialCommand
		helper[len(helper)-1] = "other-login"

		before := len(server.Commands())
		source, err := adapter.ReadForwardSource(ctx, selection, true, nil, nil)
		if adapter.workers[0].login != "other-user" {
			t.Fatalf("adapter reconnected as %q, want login B", adapter.workers[0].login)
		}
		if CodeOf(err) != CodeStaleMessageID || !reflect.DeepEqual(source, ForwardSource{}) {
			t.Fatalf("login A selection on retry under login B = %+v, %v, want %s", source, err, CodeStaleMessageID)
		}
		for _, command := range server.Commands()[before:] {
			if command.Name == "EXAMINE" || command.Name == "UID" {
				t.Fatalf("login A selection reached %q on login B's retry", command.Raw)
			}
		}
	})
}
