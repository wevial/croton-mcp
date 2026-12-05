package mcpserver

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// mailboxTools is sorted, as the SDK lists tools.
var mailboxTools = []string{createMailboxTool, deleteMailboxTool, renameMailboxTool}

// mailboxSeeds is a Proton-style namespace with system mailboxes, the two
// nonselectable roots, a folder and a label, a Folders/ entry and a Labels/
// entry that each carry a system role, a placeholder for a missing parent,
// a folder holding a folder named as the one below that placeholder, and
// nonselectable Folders/ entries that are no placeholder: one carries a role,
// the other has no folder below it.
func mailboxSeeds() *testkit.StatefulOptions {
	return &testkit.StatefulOptions{ManageMailboxes: true, Mailboxes: []testkit.MailboxSeed{
		{Name: "INBOX"},
		{Name: "Sent", Attributes: []string{`\Sent`}},
		{Name: "Folders", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Work"},
		{Name: "Folders/Outbox", Attributes: []string{`\Sent`}},
		{Name: "Folders/Gone", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Gone/Old"},
		{Name: "Folders/Kept"},
		{Name: "Folders/Kept/Old"},
		{Name: "Folders/Hidden", Attributes: []string{`\Noselect`, `\Sent`}},
		{Name: "Folders/Hidden/Old"},
		{Name: "Folders/Lone", Attributes: []string{`\Noselect`}},
		{Name: "Labels", Attributes: []string{`\Noselect`}},
		{Name: "Labels/Travel"},
		{Name: "Labels/Spam", Attributes: []string{`\Junk`}},
	}}
}

// mailboxWrites returns the CREATE, RENAME and DELETE lines sent after mark,
// untagged, and the verb of every command sent after mark.
func mailboxWrites(server *testkit.Server, mark int) ([]string, []string) {
	var writes, verbs []string
	for _, recorded := range server.Commands()[mark:] {
		command := testkit.ParseTranscriptCommand(recorded)
		verbs = append(verbs, command.Verb)
		switch command.Verb {
		case "CREATE", "RENAME", "DELETE":
			_, sent, _ := strings.Cut(command.Raw, " ")
			writes = append(writes, sent)
		}
	}
	return writes, verbs
}

func requireMailboxOutcome(t *testing.T, result *mcp.CallToolResult, want string) {
	t.Helper()
	var got mailboxResult
	decodeResult(t, result, &got)
	if got != (mailboxResult{Outcome: want}) {
		t.Fatalf("result = %+v, want %s", got, want)
	}
}

// requireToolCalls requires the audit to hold exactly one tool_call line for
// each want, in order, written "tool:outcome" or "tool:outcome:code".
func requireToolCalls(t *testing.T, audit *auditLog, want ...string) {
	t.Helper()
	var got []string
	for _, line := range auditLines(t, audit) {
		if line["event"] != "tool_call" {
			continue
		}
		entry := line["tool"].(string) + ":" + line["outcome"].(string)
		if code, ok := line["code"].(string); ok && code != "" {
			entry += ":" + code
		}
		got = append(got, entry)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}
	audit.Reset()
}

func TestMailboxManagement(t *testing.T) {
	// The tools are listed and dispatched only for mail.organize, as
	// closed-world writes, and every call writes one audit line.
	t.Run("Access", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: mailboxSeeds()})
		var audit auditLog
		listed := func(session *mcp.ClientSession) []string {
			t.Helper()
			list, err := session.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, tool := range list.Tools {
				if slices.Contains(mailboxTools, tool.Name) {
					names = append(names, tool.Name)
				}
			}
			return names
		}

		sends := bridge.WriteGroups{bridge.WriteGroupSend}
		session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true, WriteGroups: &sends, Audit: audit.Auditor()})
		if names := listed(session); names != nil {
			t.Fatalf("mail.send lists %v", names)
		}
		requireUnknownWriters(t, session, mailboxTools...)
		reader := seenClient(t, seenEndpoint(t, adapter, true, audit.auditor, authorizeGroupToken), "reader.test", "2026-07-28")
		if names := listed(reader); names != nil {
			t.Fatalf("mail.read lists %v", names)
		}
		requireRefused(t, reader, mailboxTools...)
		if len(server.Commands()) != 0 {
			t.Fatal("an ungranted call reached Bridge")
		}
		requireToolCalls(t, &audit, createMailboxTool+":error:access_denied", deleteMailboxTool+":error:access_denied", renameMailboxTool+":error:access_denied")

		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		stdio := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true, WriteGroups: &organize, Audit: audit.auditor})
		remote := seenClient(t, seenEndpoint(t, adapter, true, audit.auditor, authorizeGroupToken), "organize.test", "2026-07-28")
		for _, session := range []*mcp.ClientSession{stdio, remote} {
			if names := listed(session); !slices.Equal(names, mailboxTools) {
				t.Fatalf("mail.organize lists %v", names)
			}
			for _, name := range mailboxTools {
				hints := listedTool(t, session, name).Annotations
				if hints.ReadOnlyHint || hints.IdempotentHint || hints.DestructiveHint == nil || *hints.DestructiveHint != (name != createMailboxTool) || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
					t.Fatalf("%s hints = %+v", name, hints)
				}
			}
		}
		requireMailboxOutcome(t, callTool(t, stdio, createMailboxTool, map[string]any{"name": "Folders/Stdio"}), "applied")
		requireMailboxOutcome(t, callTool(t, remote, renameMailboxTool, map[string]any{"name": "Folders/Stdio", "newName": "Folders/Remote"}), "applied")
		requireMailboxOutcome(t, callTool(t, remote, deleteMailboxTool, map[string]any{"name": "Folders/Remote"}), "applied")
		requireToolError(t, callTool(t, stdio, deleteMailboxTool, map[string]any{"name": "INBOX"}), errInvalidArgument)
		requireToolCalls(t, &audit, createMailboxTool+":ok", renameMailboxTool+":ok", deleteMailboxTool+":ok", deleteMailboxTool+":error:invalid_argument")
		if writes, _ := mailboxWrites(server, 0); !slices.Equal(writes, []string{`CREATE "Folders/Stdio"`, `RENAME "Folders/Stdio" "Folders/Remote"`, `DELETE "Folders/Remote"`}) {
			t.Fatalf("writes = %q", writes)
		}
	})

	// Refusals fail with invalid_argument before any CREATE, RENAME or
	// DELETE: those the names alone show before any IMAP command, the rest
	// after one read-only LIST.
	t.Run("Refusals", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: mailboxSeeds()})
		session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
		before := server.Snapshot()
		long := "Folders/" + strings.Repeat("a", 505)
		// 513 bytes, but only 261 characters.
		wide := "Folders/" + strings.Repeat("é", 252) + "a"
		create := func(name string) map[string]any { return map[string]any{"name": name} }
		rename := func(name, newName string) map[string]any { return map[string]any{"name": name, "newName": newName} }
		for _, tc := range []struct {
			label   string
			tool    string
			args    map[string]any
			listing bool
		}{
			{"create system", createMailboxTool, create("Sent"), false},
			{"create INBOX", createMailboxTool, create("INBOX"), false},
			{"create folders root", createMailboxTool, create("Folders"), false},
			{"create labels root", createMailboxTool, create("Labels/"), false},
			{"create nested label", createMailboxTool, create("Labels/Travel/Europe"), false},
			{"create empty part", createMailboxTool, create("Folders/Work//Inner"), false},
			{"create blank part", createMailboxTool, create("Folders/Work/ "), false},
			{"create over 512 bytes", createMailboxTool, create(long), false},
			{"create over 512 bytes in fewer characters", createMailboxTool, create(wide), false},
			{"create cased argument", createMailboxTool, map[string]any{"Name": "Folders/New"}, false},
			{"create existing", createMailboxTool, create("Folders/Work"), true},
			{"create existing in another case", createMailboxTool, create("Labels/travel"), true},
			{"create existing with spaces", createMailboxTool, create("Labels/ travel "), true},
			{"create below a missing folder named as a label", createMailboxTool, create("Folders/Travel/Receipts"), true},
			{"create label named as a folder", createMailboxTool, create("Labels/Work"), true},
			{"create below a role folder", createMailboxTool, create("Folders/Outbox/Inner"), true},
			{"rename system", renameMailboxTool, rename("Sent", "Folders/Sent"), false},
			{"rename root", renameMailboxTool, rename("Labels", "Labels/Root"), false},
			{"rename to root", renameMailboxTool, rename("Folders/Work", "Folders"), false},
			{"rename folder to label", renameMailboxTool, rename("Folders/Work", "Labels/Work"), false},
			{"rename label to folder", renameMailboxTool, rename("Labels/Travel", "Folders/Travel"), false},
			{"rename to nested label", renameMailboxTool, rename("Labels/Travel", "Labels/Travel/Europe"), false},
			{"rename folder below itself", renameMailboxTool, rename("Folders/Work", "Folders/Work/Inner"), false},
			{"rename to over 512 bytes", renameMailboxTool, rename("Folders/Work", long), false},
			{"rename to over 512 bytes in fewer characters", renameMailboxTool, rename("Folders/Work", wide), false},
			{"rename to existing", renameMailboxTool, rename("Labels/Travel", "Labels/Spam"), true},
			{"rename to itself", renameMailboxTool, rename("Folders/Work", "Folders/Work"), true},
			{"rename to itself with spaces", renameMailboxTool, rename("Folders/Work", "Folders/ work "), true},
			{"rename folder to a label's name", renameMailboxTool, rename("Folders/Work", "Folders/Travel"), true},
			{"rename role folder", renameMailboxTool, rename("Folders/Outbox", "Folders/Sent"), true},
			{"delete INBOX", deleteMailboxTool, create("INBOX"), false},
			{"delete system", deleteMailboxTool, create("Sent"), false},
			{"delete folders root", deleteMailboxTool, create("Folders"), false},
			{"delete labels root", deleteMailboxTool, create("Labels"), false},
			{"delete over 512 bytes", deleteMailboxTool, create(long), false},
			{"delete role folder", deleteMailboxTool, create("Folders/Outbox"), true},
			// A placeholder for a missing parent is no mailbox to rename or
			// delete, and one carrying a role is no placeholder.
			{"rename placeholder", renameMailboxTool, rename("Folders/Gone", "Folders/Back"), true},
			{"rename a folder below onto a listed one", renameMailboxTool, rename("Folders/Kept", "Folders/Gone"), true},
			{"delete placeholder", deleteMailboxTool, create("Folders/Gone"), true},
			{"create over a role placeholder", createMailboxTool, create("Folders/hidden"), true},
			{"create over a childless placeholder", createMailboxTool, create("Folders/lone"), true},
			{"delete role label", deleteMailboxTool, create("Labels/Spam"), true},
		} {
			mark := len(server.Commands())
			requireToolError(t, callTool(t, session, tc.tool, tc.args), errInvalidArgument)
			_, verbs := mailboxWrites(server, mark)
			// A fresh session logs in with CAPABILITY, LOGIN and a barrier NOOP.
			checks := slices.DeleteFunc(slices.Clone(verbs), func(verb string) bool { return verb == "CAPABILITY" || verb == "LOGIN" || verb == "NOOP" })
			if tc.listing && !slices.Equal(checks, []string{"LIST"}) || !tc.listing && verbs != nil {
				t.Fatalf("%s sent %q", tc.label, verbs)
			}
		}
		// encoding/json would repair these into a name holding U+FFFD, which
		// a listed name could hold.
		for _, definition := range mailboxToolDefinitions() {
			for _, malformed := range []string{`\ud800`, "\xff"} {
				arguments := fmt.Sprintf(`{"name":"Labels/Budget %s"}`, malformed)
				if definition.name == renameMailboxTool {
					arguments = fmt.Sprintf(`{"name":"Labels/Budget %s","newName":"Labels/Other"}`, malformed)
				}
				mark := len(server.Commands())
				if _, code := definition.run(t.Context(), Options{mailboxes: adapter}, json.RawMessage(arguments)); code != errInvalidArgument {
					t.Fatalf("%s with %q = %q", definition.name, malformed, code)
				}
				if _, verbs := mailboxWrites(server, mark); verbs != nil {
					t.Fatalf("%s with %q sent %q", definition.name, malformed, verbs)
				}
			}
		}
		requireState(t, server, before)
		// A U+FFFD the client sent is a name character like any other, and a
		// name of exactly 512 bytes is within the limit.
		for _, name := range []string{"Labels/Budget \uFFFD", "Folders/" + strings.Repeat("a", 504)} {
			mark := len(server.Commands())
			requireToolError(t, callTool(t, session, deleteMailboxTool, create(name)), errNotFound)
			if _, verbs := mailboxWrites(server, mark); !slices.Contains(verbs, "LIST") {
				t.Fatalf("%q sent %q", name, verbs)
			}
		}
	})
}
