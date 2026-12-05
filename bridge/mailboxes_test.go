package bridge_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/testkit"
)

func TestMailboxManagement(t *testing.T) {
	message := []testkit.MessageSeed{{UID: 1, Body: "Subject: synthetic\r\n\r\nsynthetic\r\n"}}
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &testkit.StatefulOptions{ManageMailboxes: true, Mailboxes: []testkit.MailboxSeed{
		{Name: "INBOX", Messages: message},
		{Name: "Folders", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Full", Messages: message},
		{Name: "Folders/Parent"},
		{Name: "Folders/Parent/Child"},
		{Name: "Labels", Attributes: []string{`\Noselect`}},
		{Name: "Labels/Full", Messages: message},
	}}})
	if err != nil {
		t.Fatalf("start fake server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	adapter, err := bridge.NewAdapter(fakeServerConfig(t, server.Addr(), bridge.TLSModeImplicit, bridge.TLSConfig{SPKISHA256: server.SPKISHA256()}))
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	t.Cleanup(func() { _ = adapter.Close() })
	ctx := context.Background()

	names := func() []string {
		var listed []string
		for _, mailbox := range server.Snapshot() {
			listed = append(listed, mailbox.Name)
		}
		return slices.Sorted(slices.Values(listed))
	}
	// call runs one adapter call and returns its result, the CREATE, RENAME and
	// DELETE lines it sent, untagged, and its error, failing on any other write.
	call := func(label string, run func() (bridge.TriageResult, error)) (bridge.TriageResult, []string, error) {
		t.Helper()
		mark := len(server.Commands())
		result, err := run()
		var writes []string
		for _, recorded := range server.Commands()[mark:] {
			switch command := testkit.ParseTranscriptCommand(recorded); command.Verb {
			case "CREATE", "RENAME", "DELETE":
				_, sent, _ := strings.Cut(command.Raw, " ")
				writes = append(writes, sent)
			case "CAPABILITY", "LOGIN", "LIST", "STATUS", "NOOP":
			default:
				t.Fatalf("%s sent %s", label, command.Verb)
			}
		}
		return result, writes, err
	}
	// requireApplied requires one applied call that sent exactly write and
	// changed the listed names from removed to added.
	requireApplied := func(label, write string, added, removed []string, run func() (bridge.TriageResult, error)) {
		t.Helper()
		before := names()
		result, writes, err := call(label, run)
		if err != nil || result.Outcome != bridge.OutcomeApplied {
			t.Fatalf("%s = %+v, %v", label, result, err)
		}
		if !slices.Equal(writes, []string{write}) {
			t.Fatalf("%s sent %q, want %q", label, writes, write)
		}
		want := slices.DeleteFunc(slices.Concat(before, added), func(name string) bool { return slices.Contains(removed, name) })
		if got := names(); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
			t.Fatalf("%s left %q, want %q", label, got, want)
		}
	}

	t.Run("OneCommand", func(t *testing.T) {
		requireApplied("create folder", `CREATE "Folders/New"`, []string{"Folders/New"}, nil,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Folders/New") })
		requireApplied("create nested folder", `CREATE "Folders/New/Inner"`, []string{"Folders/New/Inner"}, nil,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Folders/New/Inner") })
		requireApplied("create label", `CREATE "Labels/Tag"`, []string{"Labels/Tag"}, nil,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Labels/Tag") })
		requireApplied("rename folder", `RENAME "Folders/New" "Folders/Renamed"`, []string{"Folders/Renamed", "Folders/Renamed/Inner"}, []string{"Folders/New", "Folders/New/Inner"},
			func() (bridge.TriageResult, error) {
				return adapter.RenameMailbox(ctx, "Folders/New", "Folders/Renamed")
			})
		requireApplied("rename nested folder", `RENAME "Folders/Renamed/Inner" "Folders/Parent/Inner"`, []string{"Folders/Parent/Inner"}, []string{"Folders/Renamed/Inner"},
			func() (bridge.TriageResult, error) {
				return adapter.RenameMailbox(ctx, "Folders/Renamed/Inner", "Folders/Parent/Inner")
			})
		requireApplied("rename label", `RENAME "Labels/Tag" "Labels/Tagged"`, []string{"Labels/Tagged"}, []string{"Labels/Tag"},
			func() (bridge.TriageResult, error) { return adapter.RenameMailbox(ctx, "Labels/Tag", "Labels/Tagged") })
		requireApplied("delete nested folder", `DELETE "Folders/Parent/Inner"`, nil, []string{"Folders/Parent/Inner"},
			func() (bridge.TriageResult, error) { return adapter.DeleteMailbox(ctx, "Folders/Parent/Inner") })
		requireApplied("delete folder", `DELETE "Folders/Renamed"`, nil, []string{"Folders/Renamed"},
			func() (bridge.TriageResult, error) { return adapter.DeleteMailbox(ctx, "Folders/Renamed") })
		requireApplied("delete label", `DELETE "Labels/Tagged"`, nil, []string{"Labels/Tagged"},
			func() (bridge.TriageResult, error) { return adapter.DeleteMailbox(ctx, "Labels/Tagged") })

		// Bridge creates a missing parent folder with the one write, a
		// percent sign is no wildcard, and a change of case only is no
		// conflict with the mailbox itself.
		requireApplied("create below a missing parent", `CREATE "Folders/Absent/Inner"`, []string{"Folders/Absent", "Folders/Absent/Inner"}, nil,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Folders/Absent/Inner") })
		requireApplied("rename below a missing parent", `RENAME "Folders/Absent/Inner" "Folders/Gone/Inner"`, []string{"Folders/Gone", "Folders/Gone/Inner"}, []string{"Folders/Absent/Inner"},
			func() (bridge.TriageResult, error) {
				return adapter.RenameMailbox(ctx, "Folders/Absent/Inner", "Folders/Gone/Inner")
			})
		requireApplied("create label with a percent sign", `CREATE "Labels/100% Done"`, []string{"Labels/100% Done"}, nil,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Labels/100% Done") })
		requireApplied("rename label case only", `RENAME "Labels/100% Done" "Labels/100% done"`, []string{"Labels/100% done"}, []string{"Labels/100% Done"},
			func() (bridge.TriageResult, error) {
				return adapter.RenameMailbox(ctx, "Labels/100% Done", "Labels/100% done")
			})
	})

	// A sent write is reported, never replayed: a whole NO is refused, a
	// connection lost before the reply is unknown, and one lost after a whole
	// OK is applied. A denied dispatch sends nothing.
	t.Run("Sent", func(t *testing.T) {
		requireSent := func(label string, fault testkit.MutationFault, outcome, code, write string, run func() (bridge.TriageResult, error)) {
			t.Helper()
			if _, err := server.InjectFault(fault); err != nil {
				t.Fatal(err)
			}
			result, writes, err := call(label, run)
			if err != nil || result != (bridge.TriageResult{Outcome: outcome, Code: code}) {
				t.Fatalf("%s = %+v, %v, want %s:%s", label, result, err, outcome, code)
			}
			if !slices.Equal(writes, []string{write}) {
				t.Fatalf("%s sent %q, want %q", label, writes, write)
			}
		}
		requireSent("refused create", testkit.MutationFault{Command: "CREATE", Refuse: true}, bridge.OutcomeRefused, bridge.CodeIMAPCommand, `CREATE "Folders/Refused"`,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Folders/Refused") })
		requireSent("lost create", testkit.MutationFault{Command: "CREATE"}, bridge.OutcomeUnknown, bridge.CodeBridgeUnreachable, `CREATE "Folders/Lost"`,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Folders/Lost") })
		requireSent("lost after OK", testkit.MutationFault{Command: "NOOP"}, bridge.OutcomeApplied, "", `DELETE "Folders/Lost"`,
			func() (bridge.TriageResult, error) { return adapter.DeleteMailbox(ctx, "Folders/Lost") })
		if slices.Contains(names(), "Folders/Refused") || slices.Contains(names(), "Folders/Lost") {
			t.Fatal("namespace does not match the reported outcomes")
		}

		deny := bridge.WithWriteDispatch(ctx, func(func()) bool { return false })
		if _, writes, err := call("denied create", func() (bridge.TriageResult, error) { return adapter.CreateMailbox(deny, "Folders/Denied") }); bridge.CodeOf(err) != bridge.CodeAccessDenied || writes != nil {
			t.Fatalf("denied create = %v and sent %q", err, writes)
		}
	})

	// A folder holding messages, or with a folder below it, is never sent a
	// DELETE. A label is deleted whatever it holds, and its messages keep
	// their folders.
	t.Run("Delete", func(t *testing.T) {
		before := server.Snapshot()
		for _, name := range []string{"Folders/Full", "Folders/Parent"} {
			if _, writes, err := call("delete "+name, func() (bridge.TriageResult, error) { return adapter.DeleteMailbox(ctx, name) }); bridge.CodeOf(err) != bridge.CodeInvalidRequest || writes != nil {
				t.Fatalf("delete %s = %v and sent %q", name, err, writes)
			}
		}
		if after := server.Snapshot(); len(after) != len(before) {
			t.Fatal("a refused delete changed the namespace")
		}
		requireApplied("delete label holding messages", `DELETE "Labels/Full"`, nil, []string{"Labels/Full"},
			func() (bridge.TriageResult, error) { return adapter.DeleteMailbox(ctx, "Labels/Full") })
		for _, name := range []string{"INBOX", "Folders/Full"} {
			if state, ok := server.MailboxSnapshot(name); !ok || len(state.Messages) != 1 {
				t.Fatalf("%s lost its message", name)
			}
		}
	})
}
