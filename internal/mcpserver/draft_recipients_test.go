package mcpserver

import (
	"net/mail"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
)

// draftRecipientClient connects a stdio client under mail.organize to the
// edit fixture, which serves one plain draft addressed to forwardTo.
func draftRecipientClient(t *testing.T) (*forwardFixture, string, *mcp.ClientSession) {
	t.Helper()
	f, id := editDraftFixture(t, true)
	organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
	return f, id, connectTestClient(t, Options{Mail: f.store.adapter, Forward: NewForwardPreviews(f.store.adapter), Writes: true, WriteGroups: &organize})
}

// mailboxes returns n distinct short mailboxes, a@example.test first.
func mailboxes(n int) []string {
	list := make([]string, 0, n)
	for letter := range n {
		list = append(list, string(rune('a'+letter))+"@example.test")
	}
	return list
}

// longMailboxes returns n distinct valid mailboxes of 254 octets each.
func longMailboxes(t *testing.T, n int) []string {
	t.Helper()
	domain := strings.Repeat("x", 63) + "." + strings.Repeat("y", 63) + "." + strings.Repeat("z", 56) + ".test"
	var long []string
	for letter := range n {
		long = append(long, strings.Repeat(string(rune('a'+letter)), 64)+"@"+domain)
	}
	if len(long[0]) != bridge.MaxForwardAddressBytes || !bridge.ValidForwardRecipients(long) {
		t.Fatal("expected valid mailboxes at the address limit")
	}
	return long
}

// requireDraftTo requires literal to hold, within 998 octets a line, one To
// field naming exactly to in order, or none when to is nil, one Cc field
// naming exactly cc in order, or none when cc is empty, and no Bcc.
func requireDraftTo(t *testing.T, literal string, to []string, cc ...string) {
	t.Helper()
	for line := range strings.SplitSeq(literal, "\r\n") {
		if len(line) > 998 {
			t.Fatalf("draft line of %d octets", len(line))
		}
	}
	msg, err := mail.ReadMessage(strings.NewReader(literal))
	requireForwardSetup(t, err)
	if len(msg.Header["Bcc"]) != 0 {
		t.Fatal("draft carried Bcc")
	}
	for _, field := range []struct {
		name string
		want []string
	}{{"To", to}, {"Cc", cc}} {
		if len(field.want) == 0 {
			if _, ok := msg.Header[field.name]; ok {
				t.Fatalf("draft carried an unrequested %s", field.name)
			}
			continue
		}
		list, err := msg.Header.AddressList(field.name)
		got := make([]string, 0, len(list))
		for _, address := range list {
			got = append(got, address.Address)
		}
		if err != nil || len(msg.Header[field.name]) != 1 || !slices.Equal(got, field.want) {
			t.Fatalf("draft %s = %q, want %q", field.name, got, field.want)
		}
	}
}

func TestDraftRecipientValidation(t *testing.T) {
	t.Run("Wire", func(t *testing.T) {
		f, id, session := draftRecipientClient(t)

		// Ten distinct mailboxes of 254 octets each, the most one draft holds.
		long := longMailboxes(t, 10)
		for _, tc := range []struct {
			to   any
			want []string
		}{
			{nil, nil},
			{forwardTo, []string{forwardTo}},
			{[]string{forwardTo}, []string{forwardTo}},
			{long, long},
		} {
			create, edit := draftArgs("Hello", "Text"), editDraftArgs(id, "Hello", "Text")
			if tc.to != nil {
				create["to"], edit["to"] = tc.to, tc.to
			}
			requireRemoteOutcome(t, callTool(t, session, createDraftTool, create), "accepted")
			literal, _ := f.requireOneAppend(t)
			requireDraftTo(t, literal, tc.want)

			requireEdit(t, callTool(t, session, editDraftTool, edit), "accepted", bridge.OutcomeApplied, "")
			literals, _ := f.requireEditWire(t, 1, f.editMoved()...)
			requireDraftTo(t, literals[0], tc.want)
		}
	})

	t.Run("Invalid", func(t *testing.T) {
		f, id, session := draftRecipientClient(t)
		for _, tc := range []struct {
			to   any
			want string
		}{
			{[]string{}, errInvalidArgument},
			{nil, errInvalidArgument},
			{"a@example.test, b@example.test", errInvalidArgument},
			{"a@example.test,b@example.test", errInvalidArgument},
			{[]string{"a@example.test", "Bee <b@example.test>"}, errInvalidArgument},
			{[]string{"a@example.test", ""}, errInvalidArgument},
			{[]any{"a@example.test", 1}, errInvalidArgument},
			{[]any{[]string{"a@example.test"}}, errInvalidArgument},
			{[]string{"a@example.test", "a@EXAMPLE.test"}, errInvalidArgument},
			{mailboxes(11), errBoundsExceeded},
		} {
			create, edit := draftArgs("Hello", "Text"), editDraftArgs(id, "Hello", "Text")
			create["to"], edit["to"] = tc.to, tc.to
			requireToolError(t, callTool(t, session, createDraftTool, create), tc.want)
			requireToolError(t, callTool(t, session, editDraftTool, edit), tc.want)
			f.requireNoBridge(t, "an invalid To")
		}
	})

	t.Run("Replace", func(t *testing.T) {
		f, id, session := draftRecipientClient(t)
		const rest = "Subject: Old\r\nMessage-ID: <multi@client.test>\r\n" + plainMIME + "\r\n"
		pair := []string{"c@example.test", "d@example.test"}
		for _, to := range []string{
			"To: a@example.test, Bee <b@example.test>\r\n",
			"To: a@example.test,\r\n b@example.test\r\n",
			"To: a@example.test\r\nTo: b@example.test\r\n",
		} {
			// An edit without To would drop the original's recipients, so it
			// is refused once the original is read, before any write.
			f.setRaw("From: owner@bridge.test\r\n"+to+rest, plainStructure("Old text"), "Old text")
			f.takeLog()
			requireToolError(t, callTool(t, session, editDraftTool, editDraftArgs(id, "New", "New text")), errInvalidArgument)
			if lines := f.requireNoEditWrite(t); !slices.Equal(lines, f.editReads()[:7]) {
				t.Fatalf("a multi-To original without To reached %q", lines)
			}

			// An explicit pair saves just that pair.
			args := editDraftArgs(id, "New", "New text")
			args["to"] = pair
			requireEdit(t, callTool(t, session, editDraftTool, args), "accepted", bridge.OutcomeApplied, "")
			literals, _ := f.requireEditWire(t, 1, f.editMoved()...)
			requireDraftTo(t, literals[0], pair)
			if strings.Contains(literals[0], "a@example.test") || strings.Contains(literals[0], "b@example.test") {
				t.Fatal("the replacement kept the original's recipients")
			}
		}
	})
}
