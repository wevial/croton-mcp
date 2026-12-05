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
	// Folders/Full holds only read mail, so it has messages but none unseen.
	read := []testkit.MessageSeed{{UID: 1, Flags: []string{`\Seen`}, Body: message[0].Body}}
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &testkit.StatefulOptions{ManageMailboxes: true, Mailboxes: []testkit.MailboxSeed{
		{Name: "INBOX", Messages: message},
		{Name: "Folders", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Full", Messages: read},
		{Name: "Folders/Parent"},
		{Name: "Folders/Parent/Child"},
		// Gluon lists a deleted parent this way while a folder below it is
		// listed.
		{Name: "Folders/Trips", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Trips/Old"},
		{Name: "Folders/Moved", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Moved/Old"},
		{Name: "Folders/Tours", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Tours/Old"},
		{Name: "Folders/Away", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Away/Old"},
		{Name: "Folders/Spare", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Spare/Old"},
		{Name: "Folders/Left", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Left/Old"},
		{Name: "Folders/Kept"},
		{Name: "Folders/Kept/Old"},
		{Name: "Folders/Deep", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Deep/Old", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Deep/Old/Leaf"},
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
	// call runs one adapter call and returns its result and error, failing
	// unless the CREATE, RENAME and DELETE lines it sent, untagged, each
	// followed by "NOOP" for each NOOP that came next, are want and it sent
	// no other write.
	call := func(label string, run func() (bridge.TriageResult, error), want ...string) (bridge.TriageResult, error) {
		t.Helper()
		mark := len(server.Commands())
		result, err := run()
		var writes []string
		wrote := false
		for _, recorded := range server.Commands()[mark:] {
			command := testkit.ParseTranscriptCommand(recorded)
			if command.Verb == "NOOP" && wrote {
				writes = append(writes, "NOOP")
				continue
			}
			wrote = false
			switch command.Verb {
			case "CREATE", "RENAME", "DELETE":
				_, sent, _ := strings.Cut(command.Raw, " ")
				writes = append(writes, sent)
				wrote = true
			case "CAPABILITY", "LOGIN", "LIST", "STATUS", "NOOP":
			default:
				t.Fatalf("%s sent %s", label, command.Verb)
			}
		}
		if !slices.Equal(writes, want) {
			t.Fatalf("%s sent %q, want %q", label, writes, want)
		}
		return result, err
	}
	// requireApplied requires one applied call that sent exactly write and
	// changed the listed names from removed to added.
	requireApplied := func(label, write string, added, removed []string, run func() (bridge.TriageResult, error)) {
		t.Helper()
		before := names()
		result, err := call(label, run, write, "NOOP")
		if err != nil || result.Outcome != bridge.OutcomeApplied {
			t.Fatalf("%s = %+v, %v", label, result, err)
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
		// Each placeholder below stands for a different missing parent, which
		// a write below it or to its name makes a real folder, and a DELETE
		// of its last folder below removes.
		requireApplied("create below a placeholder parent", `CREATE "Folders/Trips/New"`, []string{"Folders/Trips/New"}, nil,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Folders/Trips/New") })
		requireApplied("rename below a placeholder parent", `RENAME "Folders/Trips/New" "Folders/Tours/New"`, []string{"Folders/Tours/New"}, []string{"Folders/Trips/New"},
			func() (bridge.TriageResult, error) {
				return adapter.RenameMailbox(ctx, "Folders/Trips/New", "Folders/Tours/New")
			})
		requireApplied("delete below a placeholder parent", `DELETE "Folders/Away/Old"`, nil, []string{"Folders/Away", "Folders/Away/Old"},
			func() (bridge.TriageResult, error) { return adapter.DeleteMailbox(ctx, "Folders/Away/Old") })
		requireApplied("rename the last folder below a placeholder", `RENAME "Folders/Left/Old" "Folders/Right"`, []string{"Folders/Right"}, []string{"Folders/Left", "Folders/Left/Old"},
			func() (bridge.TriageResult, error) {
				return adapter.RenameMailbox(ctx, "Folders/Left/Old", "Folders/Right")
			})
		// A folder's own subtree never conflicts with its new name, but a
		// folder moved with it may not land on a listed one.
		requireApplied("rename folder case only", `RENAME "Folders/Kept" "Folders/kept"`, []string{"Folders/kept", "Folders/kept/Old"}, []string{"Folders/Kept", "Folders/Kept/Old"},
			func() (bridge.TriageResult, error) { return adapter.RenameMailbox(ctx, "Folders/Kept", "Folders/kept") })
		if _, err := call("rename a folder below onto a listed one", func() (bridge.TriageResult, error) {
			return adapter.RenameMailbox(ctx, "Folders/kept", "Folders/Moved")
		}); bridge.CodeOf(err) != bridge.CodeInvalidRequest {
			t.Fatalf("rename a folder below onto a listed one = %v", err)
		}
		requireApplied("rename a folder below onto a placeholder", `RENAME "Folders/kept" "Folders/Deep"`, nil, []string{"Folders/kept", "Folders/kept/Old"},
			func() (bridge.TriageResult, error) { return adapter.RenameMailbox(ctx, "Folders/kept", "Folders/Deep") })
		// Labels share names with top-level folders only.
		requireApplied("create nested folder named as a label", `CREATE "Folders/Parent/full"`, []string{"Folders/Parent/full"}, nil,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Folders/Parent/full") })
		requireApplied("create a placeholder", `CREATE "Folders/Spare"`, nil, nil,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Folders/Spare") })
		requireApplied("rename to a placeholder", `RENAME "Folders/Parent/full" "Folders/Moved"`, nil, []string{"Folders/Parent/full"},
			func() (bridge.TriageResult, error) {
				return adapter.RenameMailbox(ctx, "Folders/Parent/full", "Folders/Moved")
			})
		for _, name := range []string{"Folders/Trips", "Folders/Tours", "Folders/Spare", "Folders/Moved", "Folders/Deep", "Folders/Deep/Old"} {
			if state, ok := server.MailboxSnapshot(name); !ok || len(state.Attributes) != 0 {
				t.Fatalf("%s = %+v, want a selectable folder", name, state)
			}
		}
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
		requireSent := func(label string, fault testkit.MutationFault, outcome, code string, run func() (bridge.TriageResult, error), sent ...string) {
			t.Helper()
			// Log in first, so the fault cannot match the login's NOOP.
			if _, err := adapter.ListFolders(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := server.InjectFault(fault); err != nil {
				t.Fatal(err)
			}
			result, err := call(label, run, sent...)
			if err != nil || result != (bridge.TriageResult{Outcome: outcome, Code: code}) {
				t.Fatalf("%s = %+v, %v, want %s:%s", label, result, err, outcome, code)
			}
		}
		requireSent("refused create", testkit.MutationFault{Command: "CREATE", Refuse: true}, bridge.OutcomeRefused, bridge.CodeIMAPCommand,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Folders/Refused") }, `CREATE "Folders/Refused"`, "NOOP")
		requireSent("lost create", testkit.MutationFault{Command: "CREATE"}, bridge.OutcomeUnknown, bridge.CodeBridgeUnreachable,
			func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Folders/Lost") }, `CREATE "Folders/Lost"`)
		requireSent("lost after OK", testkit.MutationFault{Command: "NOOP"}, bridge.OutcomeApplied, "",
			func() (bridge.TriageResult, error) { return adapter.DeleteMailbox(ctx, "Folders/Lost") }, `DELETE "Folders/Lost"`, "NOOP")
		if slices.Contains(names(), "Folders/Refused") || slices.Contains(names(), "Folders/Lost") {
			t.Fatal("namespace does not match the reported outcomes")
		}

		deny := bridge.WithWriteDispatch(ctx, func(func()) bool { return false })
		if _, err := call("denied create", func() (bridge.TriageResult, error) { return adapter.CreateMailbox(deny, "Folders/Denied") }); bridge.CodeOf(err) != bridge.CodeAccessDenied {
			t.Fatalf("denied create = %v", err)
		}

		// A LIST cut short is never repeated, so no refusal follows a
		// second LIST.
		if _, err := server.InjectFault(testkit.MutationFault{Command: "LIST", Truncate: true}); err != nil {
			t.Fatal(err)
		}
		mark := len(server.Commands())
		if _, err := call("cut listing", func() (bridge.TriageResult, error) { return adapter.CreateMailbox(ctx, "Folders/Parent") }); bridge.CodeOf(err) != bridge.CodeBridgeUnreachable {
			t.Fatalf("cut listing = %v", err)
		}
		lists := 0
		for _, recorded := range server.Commands()[mark:] {
			if testkit.ParseTranscriptCommand(recorded).Verb == "LIST" {
				lists++
			}
		}
		if lists != 1 {
			t.Fatalf("cut listing sent %d LISTs", lists)
		}
	})

	// A name of 513 bytes, even in fewer characters, is refused before any
	// IMAP command, and one of 512 bytes is looked up.
	t.Run("Bytes", func(t *testing.T) {
		for _, name := range []string{"Folders/" + strings.Repeat("a", 505), "Folders/" + strings.Repeat("é", 252) + "a"} {
			mark := len(server.Commands())
			if _, err := adapter.DeleteMailbox(ctx, name); bridge.CodeOf(err) != bridge.CodeInvalidRequest || len(server.Commands()) != mark {
				t.Fatalf("%d-byte name = %v after %d commands", len(name), err, len(server.Commands())-mark)
			}
		}
		if _, err := adapter.DeleteMailbox(ctx, "Folders/"+strings.Repeat("a", 504)); bridge.CodeOf(err) != bridge.CodeMailboxNotFound {
			t.Fatalf("512-byte name = %v", err)
		}
	})

	// A folder holding messages, or with a folder below it, is never sent a
	// DELETE. A label is deleted whatever it holds, and its messages keep
	// their folders. The roots stay nonselectable throughout.
	t.Run("Delete", func(t *testing.T) {
		before := server.Snapshot()
		for _, name := range []string{"Folders/Full", "Folders/Parent"} {
			if _, err := call("delete "+name, func() (bridge.TriageResult, error) { return adapter.DeleteMailbox(ctx, name) }); bridge.CodeOf(err) != bridge.CodeInvalidRequest {
				t.Fatalf("delete %s = %v", name, err)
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
		for _, name := range []string{"Folders", "Labels"} {
			if state, ok := server.MailboxSnapshot(name); !ok || !slices.Equal(state.Attributes, []string{`\Noselect`}) {
				t.Fatalf("root %s = %+v", name, state)
			}
		}
	})
}
