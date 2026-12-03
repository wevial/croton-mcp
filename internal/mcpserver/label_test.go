package mcpserver

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// labelSeeds is triageSeeds with Proton-style label views beside lookalikes:
// an empty Labels/Work, Labels/R&D ("&" escaped as "&-" on the wire) and
// Labels/100%, Labels/Travel already holding INBOX 101, a Labels/Dup that LIST
// shows twice, a nonselectable Labels root and label, Labels/ entries carrying
// \Junk and \Important, an ordinary Folders/Work, a \Sent Folders/Outbox, an
// \Important Folders/Priority, an \All view and a message in the \Trash
// mailbox. Every message carries the Proton ID header Bridge sets, except
// INBOX 110, which has none, and INBOX 109, which has two. INBOX 101 carries
// every persistent flag Bridge keeps when it resets a message's flags from
// Proton on a label sync, \Answered included, and INBOX 102 to 108 are
// \Recent. Folders/Local holds one message for each flag that reset would
// change: a keyword, \Draft and a lone forwarded flag.
func labelSeeds() *testkit.StatefulOptions {
	seeds := triageSeeds()
	for index := range seeds.Mailboxes {
		if seeds.Mailboxes[index].Name == "Corbeille" {
			seeds.Mailboxes[index].Messages = []testkit.MessageSeed{{UID: 301, Body: "X-Pm-Internal-Id: synthetic-301==\r\nSubject: trashed\r\n\r\nsynthetic\r\n"}}
		}
	}
	inbox := seeds.Mailboxes[0].Messages
	for index := range inbox[:8] {
		inbox[index].Body = fmt.Sprintf("X-Pm-Internal-Id: synthetic-%d==\r\n", inbox[index].UID) + inbox[index].Body
	}
	inbox[8].Body = "X-Pm-Internal-Id: synthetic-109a==\r\nX-Pm-Internal-Id: synthetic-109b==\r\n" + inbox[8].Body
	for index := range inbox[1:8] {
		inbox[index+1].Flags = append(inbox[index+1].Flags, `\Recent`)
	}
	inbox[0].Flags = append(inbox[0].Flags, `\Seen`, `\Answered`, `\Deleted`, "$Forwarded", "Forwarded")
	local := testkit.MailboxSeed{Name: "Folders/Local", UIDValidity: 9017}
	for index, flag := range []string{"$Synthetic", `\Draft`, "$Forwarded"} {
		uid := uint32(index + 1)
		local.Messages = append(local.Messages, testkit.MessageSeed{UID: uid, Flags: []string{`\Seen`, flag}, Body: fmt.Sprintf("X-Pm-Internal-Id: synthetic-local-%d==\r\nSubject: local\r\n\r\nsynthetic\r\n", uid)})
	}
	inbox101 := inbox[0]
	inbox101.UID = 1
	seeds.Mailboxes[1].Messages[0].Body = "X-Pm-Internal-Id: synthetic-501==\r\n" + seeds.Mailboxes[1].Messages[0].Body
	seeds.Mailboxes = append(seeds.Mailboxes,
		testkit.MailboxSeed{Name: "Labels", Attributes: []string{`\Noselect`}},
		testkit.MailboxSeed{Name: "Labels/Work", UIDValidity: 9001},
		testkit.MailboxSeed{Name: "Labels/R&-D", UIDValidity: 9002},
		testkit.MailboxSeed{Name: "Labels/100%", UIDValidity: 9008},
		testkit.MailboxSeed{Name: "Labels/Dup", UIDValidity: 9009, ListedTwice: true},
		testkit.MailboxSeed{Name: "Labels/Travel", UIDValidity: 9003, Messages: []testkit.MessageSeed{inbox101}},
		testkit.MailboxSeed{Name: "Labels/Old", Attributes: []string{`\Noselect`}},
		testkit.MailboxSeed{Name: "Labels/Spam", UIDValidity: 9004, Attributes: []string{`\Junk`}},
		testkit.MailboxSeed{Name: "Labels/Priority", UIDValidity: 9018, Attributes: []string{`\Important`}},
		testkit.MailboxSeed{Name: "Folders/Work", UIDValidity: 9005, Messages: []testkit.MessageSeed{{UID: 601, Body: "Subject: work\r\n\r\nsynthetic\r\n"}}},
		testkit.MailboxSeed{Name: "Folders/Outbox", UIDValidity: 9006, Attributes: []string{`\Sent`}, Messages: []testkit.MessageSeed{{UID: 701, Body: "X-Pm-Internal-Id: synthetic-701==\r\nSubject: sent\r\n\r\nsynthetic\r\n"}}},
		testkit.MailboxSeed{Name: "Folders/Priority", UIDValidity: 9019, Attributes: []string{`\Important`}, Messages: []testkit.MessageSeed{{UID: 901, Body: "X-Pm-Internal-Id: synthetic-priority==\r\nSubject: priority\r\n\r\nsynthetic\r\n"}}},
		testkit.MailboxSeed{Name: "All Mail", UIDValidity: 9007, Attributes: []string{`\All`}, Messages: []testkit.MessageSeed{{UID: 801, Body: "X-Pm-Internal-Id: synthetic-801==\r\nSubject: all\r\n\r\nsynthetic\r\n"}}},
		local,
	)
	return seeds
}

// labelIDs returns the opaque message IDs search_mail would issue for mailbox.
func labelIDs(t *testing.T, adapter *bridge.Adapter, mailbox string) map[uint32]string {
	t.Helper()
	page, err := adapter.SearchMailPage(t.Context(), bridge.SearchQuery{Mailbox: mailbox})
	if err != nil {
		t.Fatal(err)
	}
	ids := make(map[uint32]string, len(page.Messages))
	for _, message := range page.Messages {
		ids[message.UID] = message.ID
	}
	return ids
}

func labelArgs(id, label string) map[string]any {
	return map[string]any{"messageId": id, "label": label}
}

func requireLabelOutcome(t *testing.T, result *mcp.CallToolResult, want string) {
	t.Helper()
	var got labelResult
	decodeResult(t, result, &got)
	outcome, code, _ := strings.Cut(want, ":")
	if got != (labelResult{Outcome: outcome, Code: code}) {
		t.Fatalf("result = %+v, want %s", got, want)
	}
}

// requireCopies checks every command after the first skip: only reads,
// exactly the wanted UID COPY lines and one read-write SELECT for each, so
// never a MOVE, STORE or EXPUNGE, and no SELECT, which clears \Recent, for a
// call that sends no COPY.
func requireCopies(t *testing.T, server *testkit.Server, skip int, want ...string) {
	t.Helper()
	reads := []string{"CAPABILITY", "LOGIN", "EXAMINE", "LIST", "STATUS", "UID SEARCH", "UID FETCH", "NOOP"}
	var copies []string
	selects := 0
	for _, recorded := range server.Commands()[skip:] {
		command := testkit.ParseTranscriptCommand(recorded)
		switch {
		case !command.TLS:
			t.Fatalf("plaintext command at sequence %d", command.Sequence)
		case command.Verb == "UID COPY":
			_, sent, _ := strings.Cut(command.Raw, " ")
			copies = append(copies, sent)
		case command.Verb == "SELECT":
			selects++
		case !slices.Contains(reads, command.Verb):
			t.Fatalf("unexpected %s at sequence %d", command.Verb, command.Sequence)
		}
	}
	if !slices.Equal(copies, want) {
		t.Fatalf("COPY sequence = %v, want %v", copies, want)
	}
	if selects != len(copies) {
		t.Fatalf("sent %d read-write SELECTs for %d COPYs", selects, len(copies))
	}
}

// wantLabeled is before with a copy of each source UID, flags included,
// appended to label. The source keeps every message, UID and flag, including
// after the fixture resets its flags as Bridge's label sync does, except
// \Recent, which the read-write SELECT that Bridge requires for COPY clears.
func wantLabeled(before []testkit.MailboxState, from, label string, uids ...uint32) []testkit.MailboxState {
	want := withoutRecent(before, from)
	source := slices.IndexFunc(want, func(mailbox testkit.MailboxState) bool { return mailbox.Name == from })
	target := slices.IndexFunc(want, func(mailbox testkit.MailboxState) bool { return mailbox.Name == label })
	for _, uid := range uids {
		index := slices.IndexFunc(want[source].Messages, func(message testkit.MessageState) bool { return message.UID == uid })
		message := want[source].Messages[index]
		message.UID = want[target].UIDNext
		want[target].UIDNext++
		want[target].Messages = append(want[target].Messages, message)
	}
	return want
}

// withoutRecent is before with \Recent cleared in mailbox, as a read-write
// SELECT of it does on Bridge.
func withoutRecent(before []testkit.MailboxState, mailbox string) []testkit.MailboxState {
	want := cloneStates(before)
	for _, state := range want {
		if state.Name != mailbox {
			continue
		}
		for index := range state.Messages {
			state.Messages[index].Flags = slices.DeleteFunc(state.Messages[index].Flags, func(flag string) bool { return flag == `\Recent` })
		}
	}
	return want
}

// requireLabelHints checks that name, when listed, is marked as a
// non-idempotent, closed-world write that is destructive or additive.
func requireLabelHints(t *testing.T, session *mcp.ClientSession, name string, destructive bool) {
	t.Helper()
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range list.Tools {
		if tool.Name != name {
			continue
		}
		hints := tool.Annotations
		if hints.ReadOnlyHint || hints.DestructiveHint == nil || *hints.DestructiveHint != destructive || hints.IdempotentHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("%s hints = %+v", tool.Name, hints)
		}
	}
}

var labelTokens = map[string]owneroauth.BearerAccess{
	"clientless.test": {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeLabelApply}},
	"reader.test":     {Client: "r", Scopes: []string{owneroauth.ScopeRead}},
	"others.test":     {Client: "o", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeMove, owneroauth.ScopeArchive, owneroauth.ScopeTrash, owneroauth.ScopeRestore, owneroauth.ScopeSeen, owneroauth.ScopeStar, owneroauth.ScopeSpam, owneroauth.ScopeLabelRemove}},
	"label.test":      {Client: "x", Scopes: []string{owneroauth.ScopeLabelApply}},
	"labelread.test":  {Client: "y", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeLabelApply}},
}

func authorizeLabelToken(token string) (owneroauth.BearerAccess, bool) {
	grant, ok := labelTokens[token]
	return grant, ok
}

var nonLabelTriage = slices.DeleteFunc(slices.Clone(triageTools), func(name string) bool { return name == applyLabelTool })

func TestApplyMailLabel(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		// Framed stdio lists apply_label only when the loaded owner
		// configuration has writes on and grants mail.label_apply.
		for _, tc := range []struct {
			name, writes string
			want         []string
		}{
			{"writes off with mail.label_apply", `{"enabled":false,"scopes":["mail.label_apply"]}`, nil},
			{"read-only", `{"scopes":[]}`, nil},
			{"every other scope", `{"scopes":["mail.seen","mail.star","mail.move","mail.archive","mail.trash","mail.restore","mail.spam","mail.label_remove"]}`, nonLabelTriage},
			{"mail.label_apply", `{"scopes":["mail.label_apply"]}`, []string{applyLabelTool}},
			{"every scope", `{}`, triageTools},
		} {
			t.Run(tc.name, func(t *testing.T) {
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: labelSeeds()})
				session := connectFramedStdio(t, adapter, tc.writes)
				requireCatalog(t, session, slices.Concat(readTools, tc.want)...)
				requireLabelHints(t, session, applyLabelTool, false)
				if !slices.Contains(tc.want, applyLabelTool) {
					requireUnknownWriters(t, session, applyLabelTool)
					if len(server.Commands()) != 0 {
						t.Fatal("an unlisted apply_label reached Bridge")
					}
					return
				}

				before := server.Snapshot()
				id := labelIDs(t, adapter, "INBOX")[101]
				requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Work")), "applied")
				requireCopies(t, server, 0, `UID COPY 101 "Labels/Work"`)
				requireState(t, server, wantLabeled(before, "INBOX", "Labels/Work", 101))
			})
		}

		// HTTP lists and dispatches it only for an identified client's exact
		// mail.label_apply grant, and only with writes on. No other grant,
		// alone or together, reaches it.
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: labelSeeds()})
		before := server.Snapshot()
		ids := labelIDs(t, adapter, "INBOX")
		mark := len(server.Commands())
		disabled := seenEndpoint(t, adapter, false, nil, authorizeLabelToken)
		endpoint := seenEndpoint(t, adapter, true, nil, authorizeLabelToken)
		for _, tc := range []struct {
			writes         bool
			token, version string
			want           []string
		}{
			{false, "label.test", "2026-07-28", nil},
			{false, "labelread.test", "2025-11-25", readTools},
			{true, "clientless.test", "2026-07-28", readTools},
			{true, "reader.test", "2026-07-28", readTools},
			{true, "others.test", "2025-11-25", slices.Concat(readTools, nonLabelTriage)},
			{true, "label.test", "2025-11-25", []string{applyLabelTool}},
			{true, "labelread.test", "2026-07-28", slices.Concat(readTools, []string{applyLabelTool})},
		} {
			target := disabled
			if tc.writes {
				target = endpoint
			}
			session := seenClient(t, target, tc.token, tc.version)
			requireCatalog(t, session, tc.want...)
			requireLabelHints(t, session, applyLabelTool, false)
			if !slices.Contains(tc.want, applyLabelTool) {
				requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(ids[101], "Labels/Work")), errAccessDenied)
			}
		}
		if len(server.Commands()) != mark {
			t.Fatal("an unauthorized apply_label reached Bridge")
		}
		session := seenClient(t, endpoint, "label.test", "2026-07-28")
		requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(ids[102], "Labels/Work")), "applied")
		requireCopies(t, server, mark, `UID COPY 102 "Labels/Work"`)
		requireState(t, server, wantLabeled(before, "INBOX", "Labels/Work", 102))

		// A bearer revoked during the read-only checks is refused before the
		// read-write SELECT the COPY needs, so even \Recent is unchanged.
		var armed, revoked atomic.Bool
		access := func(token string) (owneroauth.BearerAccess, bool) {
			if revoked.Load() {
				return owneroauth.BearerAccess{}, false
			}
			return authorizeLabelToken(token)
		}
		seeds := labelSeeds()
		seeds.BeforeUIDSearch = func() { revoked.Store(armed.Load()) }
		server, adapter = startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
		before = server.Snapshot()
		ids = labelIDs(t, adapter, "INBOX")
		armed.Store(true)
		session = seenClient(t, seenEndpoint(t, adapter, true, nil, access), "label.test", "2026-07-28")
		requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(ids[101], "Labels/Work")), errAccessDenied)
		requireCopies(t, server, 0)
		requireState(t, server, before)
	})

	t.Run("Wire", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: labelSeeds()})
		session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeLabelToken), "label.test", "2026-07-28")
		inbox := labelIDs(t, adapter, "INBOX")
		existing := labelIDs(t, adapter, "Folders/Existing")
		sources := []string{
			labelIDs(t, adapter, "Labels/Travel")[1],
			labelIDs(t, adapter, "Corbeille")[301],
			labelIDs(t, adapter, "Folders/Outbox")[701],
			labelIDs(t, adapter, "Folders/Priority")[901],
			labelIDs(t, adapter, "All Mail")[801],
		}
		_, other := startIntegrationAdapter(t, testkit.Options{Stateful: labelSeeds()})
		foreign := labelIDs(t, other, "INBOX")[101]
		before := server.Snapshot()
		mark := len(server.Commands())

		// Malformed requests fail before Bridge, and only an ID this adapter
		// issued selects a message.
		for _, args := range []map[string]any{
			{"messageId": inbox[101]},
			labelArgs(inbox[101], ""),
			labelArgs("", "Labels/Work"),
			labelArgs(inbox[101], "Labels/\tWork"),
			{"messageId": inbox[101], "label": "Labels/Work", "mailbox": "INBOX"},
			{"messageID": inbox[101], "label": "Labels/Work"},
			{"messageId": inbox[101], "Label": "Labels/Work"},
		} {
			requireToolError(t, callTool(t, session, applyLabelTool, args), errInvalidArgument)
		}
		requireToolError(t, callTool(t, session, applyLabelTool, labelArgs("m", "Labels/Work")), errStaleID)
		requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(foreign, "Labels/Work")), errStaleID)

		// The source must be INBOX or an ordinary Folders/ folder: a label
		// view, a system or \Important role and an aggregate view are refused.
		for _, id := range sources {
			requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Work")), errUnsupported)
		}
		// The label must be one exact, selectable, role-free Labels/ entry. A
		// missing or bare name, one LIST shows twice, a folder lookalike, the
		// hierarchy root, a nonselectable or role-carrying label, a case
		// variant and a wire-encoded name are refused.
		for _, label := range []string{"Labels/Missing", "Work", "Labels/Dup", "Folders/Work", "Folders/Existing", "INBOX", "Labels", "Labels/", "Labels/Old", "Labels/Spam", "Labels/Priority", "labels/Work", "Labels/R&-D"} {
			requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(inbox[101], label)), errUnsupported)
		}
		// Bridge would remove a label the message already carries before
		// adding it back, so that label is reported as already applied with
		// no COPY. A message whose Proton ID is missing or repeated is
		// refused, as membership cannot be checked.
		requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(inbox[101], "Labels/Travel")), "already_labelled")
		for _, uid := range []uint32{109, 110} {
			requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(inbox[uid], "Labels/Work")), errUnsupported)
		}
		// Once the label syncs, Bridge resets the message's flags to those it
		// rebuilds from Proton, so a message with a flag that reset would
		// clear or add is refused before the read-write SELECT.
		for _, id := range labelIDs(t, adapter, "Folders/Local") {
			requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Work")), errUnsupported)
		}
		requireCopies(t, server, mark)
		requireState(t, server, before)

		// One UID COPY to the verified label each: INBOX 101 keeps its UID,
		// persistent flags, \Answered included, and Labels/Travel copy after
		// the fixture's label sync, and Folders/Existing keeps 501.
		requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(inbox[101], "Labels/Work")), "applied")
		want := wantLabeled(before, "INBOX", "Labels/Work", 101)
		requireState(t, server, want)
		requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(existing[501], "Labels/R&D")), "applied")
		want = wantLabeled(want, "Folders/Existing", "Labels/R&-D", 501)
		requireState(t, server, want)
		// LIST wildcards in an exact label name are literal characters.
		requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(inbox[103], "Labels/100%")), "applied")
		want = wantLabeled(want, "INBOX", "Labels/100%", 103)
		requireState(t, server, want)
		// Once applied, the same label is not sent again.
		requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(inbox[101], "Labels/Work")), "already_labelled")
		requireState(t, server, want)
		requireCopies(t, server, mark,
			`UID COPY 101 "Labels/Work"`,
			`UID COPY 501 "Labels/R&-D"`,
			`UID COPY 103 "Labels/100%"`,
		)

		// A UID gone from its source and a replaced generation are stale
		// selections, refused before any write.
		if _, err := adapter.Move(t.Context(), "INBOX", 7001, []uint32{104}, "Folders/Existing"); err != nil {
			t.Fatal(err)
		}
		want = wantMovedFrom(withoutRecent(want, "INBOX"), "INBOX", "Folders/Existing", 104)
		mark = len(server.Commands())
		requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(inbox[104], "Labels/Work")), errStaleID)
		if err := server.ReplaceUIDValidity("INBOX", 7099); err != nil {
			t.Fatal(err)
		}
		want[0].UIDValidity = 7099
		requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(inbox[102], "Labels/Work")), errStaleID)
		requireCopies(t, server, mark)
		requireState(t, server, want)

		// A source replaced during the label scan is found stale by a
		// read-only recheck, before the read-write SELECT that would clear
		// its \Recent flags. A label view replaced under the same name, as
		// when another mailbox takes it, leaves the named label unchecked, so
		// it is reported unknown with no COPY: with no SELECT when replaced
		// during the scan, the second UID SEARCH, and after the SELECT when
		// replaced during the source's last UID check, the fourth.
		for _, tc := range []struct {
			name, replaced, want string
			search               int32
		}{
			{"SourceChangedDuringScan", "INBOX", errStaleID, 2},
			{"LabelChangedDuringScan", "Labels/Travel", "label_state_unknown", 2},
			{"LabelChangedBeforeCopy", "Labels/Travel", "label_state_unknown", 4},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var armed atomic.Bool
				var searches atomic.Int32
				var server *testkit.Server
				seeds := labelSeeds()
				seeds.BeforeUIDSearch = func() {
					if armed.Load() && searches.Add(1) == tc.search {
						if err := server.ReplaceUIDValidity(tc.replaced, 9099); err != nil {
							t.Error(err)
						}
					}
				}
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
				session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeLabelToken), "label.test", "2026-07-28")
				id := labelIDs(t, adapter, "INBOX")[102]
				want := server.Snapshot()
				replaced := slices.IndexFunc(want, func(mailbox testkit.MailboxState) bool { return mailbox.Name == tc.replaced })
				want[replaced].UIDValidity = 9099
				mark := len(server.Commands())
				armed.Store(true)

				result := callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Travel"))
				if tc.want == errStaleID {
					requireToolError(t, result, errStaleID)
				} else {
					requireLabelOutcome(t, result, tc.want)
				}
				if tc.search < 4 {
					requireCopies(t, server, mark)
					requireState(t, server, want)
					return
				}
				// The SELECT was sent, so only \Recent in INBOX changed.
				selects := 0
				for _, recorded := range server.Commands()[mark:] {
					switch testkit.ParseTranscriptCommand(recorded).Verb {
					case "SELECT":
						selects++
					case "UID COPY", "UID MOVE", "UID STORE", "UID EXPUNGE", "EXPUNGE":
						t.Fatalf("write after a replaced label: %v", recorded)
					}
				}
				if selects != 1 {
					t.Fatalf("sent %d read-write SELECTs, want 1", selects)
				}
				requireState(t, server, withoutRecent(want, "INBOX"))
			})
		}

		// A keyword another client stores during the label scan is read by
		// the flag check after it, before the read-write SELECT.
		t.Run("KeywordStoredDuringScan", func(t *testing.T) {
			var armed atomic.Bool
			var searches atomic.Int32
			var server *testkit.Server
			var want []testkit.MailboxState
			seeds := labelSeeds()
			seeds.BeforeUIDSearch = func() {
				if armed.Load() && searches.Add(1) == 2 {
					if err := server.SetMessageFlag("INBOX", 102, "$Synthetic", true); err != nil {
						t.Error(err)
					}
					want = server.Snapshot()
				}
			}
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeLabelToken), "label.test", "2026-07-28")
			id := labelIDs(t, adapter, "INBOX")[102]
			mark := len(server.Commands())
			armed.Store(true)

			requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Travel")), errUnsupported)
			requireCopies(t, server, mark)
			requireState(t, server, want)
		})

		// Moving the last message out of a folder leaves its ID stale, though
		// Bridge answers NO to a UID SEARCH in the emptied folder. An empty
		// label needs no search.
		t.Run("Emptied", func(t *testing.T) {
			seeds := labelSeeds()
			seeds.RefuseEmptyUIDSearch = true
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeLabelToken), "label.test", "2026-07-28")
			id := labelIDs(t, adapter, "Folders/Existing")[501]
			if _, err := adapter.Move(t.Context(), "Folders/Existing", 7002, []uint32{501}, "Folders/Work"); err != nil {
				t.Fatal(err)
			}
			before := server.Snapshot()
			mark := len(server.Commands())

			requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Work")), errStaleID)
			requireCopies(t, server, mark)
			requireState(t, server, before)
		})

		// The folder empties after it is examined, before a UID search that
		// Bridge then answers NO: with an empty label, the first is the
		// initial UID check and the second the read-only recheck.
		for _, search := range []int32{1, 2} {
			t.Run(fmt.Sprintf("EmptiedBeforeUIDCheck%d", search), func(t *testing.T) {
				var armed atomic.Bool
				var searches atomic.Int32
				var server *testkit.Server
				var want []testkit.MailboxState
				seeds := labelSeeds()
				seeds.RefuseEmptyUIDSearch = true
				seeds.BeforeUIDSearch = func() {
					if armed.Load() && searches.Add(1) == search {
						if err := server.RemoveMessage("Folders/Existing", 501); err != nil {
							t.Error(err)
						}
						want = server.Snapshot()
					}
				}
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
				session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeLabelToken), "label.test", "2026-07-28")
				id := labelIDs(t, adapter, "Folders/Existing")[501]
				mark := len(server.Commands())
				armed.Store(true)

				requireToolError(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Work")), errStaleID)
				requireCopies(t, server, mark)
				requireState(t, server, want)
			})
		}

		// Another mailbox takes the label's name after the last STATUS, so
		// Bridge copies into it and its COPYUID names another generation than
		// the one checked: the result is unknown, not applied, and the COPY is
		// not replayed.
		t.Run("LabelReplacedAtCopy", func(t *testing.T) {
			var server *testkit.Server
			seeds := labelSeeds()
			seeds.BeforeUIDCopy = func() {
				if err := server.ReplaceUIDValidity("Labels/Work", 9099); err != nil {
					t.Error(err)
				}
			}
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeLabelToken), "label.test", "2026-07-28")
			id := labelIDs(t, adapter, "INBOX")[102]
			want := server.Snapshot()
			want[slices.IndexFunc(want, func(mailbox testkit.MailboxState) bool { return mailbox.Name == "Labels/Work" })].UIDValidity = 9099
			mark := len(server.Commands())

			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Work")), "unknown:unavailable")
			requireCopies(t, server, mark, `UID COPY 102 "Labels/Work"`)
			requireState(t, server, wantLabeled(want, "INBOX", "Labels/Work", 102))
		})

		// A label over 250 messages is checked without a HEADER search, which
		// makes Bridge read every literal: only its messages of the source's
		// exact size have their header read. Labels/Big holds 251 others and
		// one same-size decoy with another Proton ID, so INBOX 101 is applied
		// and then reported already labelled. Labels/Crowded holds more
		// same-size decoys than the bound, so after reading the first 50 its
		// state is reported unknown with no COPY. Labels/Held is Crowded with
		// its 50th message the INBOX 101 literal, so the message is reported
		// already labelled. Labels/Oversized holds one message of the
		// Folders/Large source's size whose header is over the header bound,
		// so that source's state there is reported unknown with no COPY.
		t.Run("Bounded", func(t *testing.T) {
			seeds := labelSeeds()
			body := seeds.Mailboxes[0].Messages[0].Body
			big := testkit.MailboxSeed{Name: "Labels/Big", UIDValidity: 9010}
			for uid := uint32(1); uid <= 251; uid++ {
				big.Messages = append(big.Messages, testkit.MessageSeed{UID: uid, Body: fmt.Sprintf("X-Pm-Internal-Id: big-%d==\r\n\r\nsynthetic\r\n", uid)})
			}
			big.Messages = append(big.Messages, testkit.MessageSeed{UID: 252, Body: strings.Replace(body, "synthetic-101==", "synthetic-901==", 1)})
			crowded := testkit.MailboxSeed{Name: "Labels/Crowded", UIDValidity: 9011}
			for uid := uint32(1); uid <= 51; uid++ {
				crowded.Messages = append(crowded.Messages, testkit.MessageSeed{UID: uid, Body: strings.Replace(body, "synthetic-101==", fmt.Sprintf("synthetic-9%02d==", uid), 1)})
			}
			held := testkit.MailboxSeed{Name: "Labels/Held", UIDValidity: 9012, Messages: slices.Clone(crowded.Messages)}
			held.Messages[49].Body = body
			large := "X-Pm-Internal-Id: synthetic-large==\r\n\r\n" + strings.Repeat("x", 20<<10)
			oversized := "X-Pm-Internal-Id: synthetic-950==\r\nX-Pad: \r\n\r\n"
			oversized = strings.Replace(oversized, "X-Pad: ", "X-Pad: "+strings.Repeat("p", len(large)-len(oversized)), 1)
			seeds.Mailboxes = append(seeds.Mailboxes, big, crowded, held,
				testkit.MailboxSeed{Name: "Folders/Large", UIDValidity: 9013, Messages: []testkit.MessageSeed{{UID: 1, Body: large}}},
				testkit.MailboxSeed{Name: "Labels/Oversized", UIDValidity: 9014, Messages: []testkit.MessageSeed{{UID: 1, Body: oversized}}},
			)
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeLabelToken), "label.test", "2026-07-28")
			id := labelIDs(t, adapter, "INBOX")[101]
			largeID := labelIDs(t, adapter, "Folders/Large")[1]
			before := server.Snapshot()
			mark := len(server.Commands())
			// labelFetches counts the UID FETCH lines sent while label was
			// open since mark, and fails on any HEADER search.
			labelFetches := func(label string) (count int) {
				open := ""
				for _, recorded := range server.Commands()[mark:] {
					command := testkit.ParseTranscriptCommand(recorded)
					switch command.Verb {
					case "SELECT", "EXAMINE":
						open = command.Raw
					case "UID SEARCH":
						if strings.Contains(strings.ToUpper(command.Raw), "HEADER") {
							t.Fatalf("searched a label by header: %s", command.Raw)
						}
					case "UID FETCH":
						if strings.Contains(open, label) {
							count++
						}
					}
				}
				return count
			}

			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Crowded")), "label_state_unknown")
			requireCopies(t, server, mark)
			requireState(t, server, before)
			if fetched := labelFetches("Labels/Crowded"); fetched != 50 {
				t.Fatalf("read %d headers in a label over the bound, want 50", fetched)
			}

			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Held")), "already_labelled")
			requireCopies(t, server, mark)
			requireState(t, server, before)

			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Big")), "applied")
			want := wantLabeled(before, "INBOX", "Labels/Big", 101)
			requireState(t, server, want)
			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Big")), "already_labelled")
			requireState(t, server, want)
			requireCopies(t, server, mark, `UID COPY 101 "Labels/Big"`)
			if fetched := labelFetches("Labels/Big"); fetched != 3 {
				t.Fatalf("read %d label headers, want the decoy once and decoy and copy once", fetched)
			}

			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(largeID, "Labels/Oversized")), "label_state_unknown")
			requireCopies(t, server, mark, `UID COPY 101 "Labels/Big"`)
			requireState(t, server, want)
		})

		// The check reads no more headers than the configured
		// bounds.maxSearchResults. With a bound of 2, Labels/Triple holds
		// three same-size decoys of Folders/Existing 501, so after reading the
		// first two headers its state is reported unknown with no COPY, while
		// Labels/Single holds one and 501 is applied there. A same-size
		// message without a Proton ID cannot be ruled out, so Labels/Blank,
		// holding one before a decoy, and Labels/Lone, holding only one, are
		// reported unknown with no COPY. It does not end the scan, so
		// Labels/Masked, holding one before 501's own literal, is reported
		// already labelled.
		t.Run("ConfiguredBound", func(t *testing.T) {
			seeds := labelSeeds()
			body := seeds.Mailboxes[1].Messages[0].Body
			decoy := func(uid uint32) testkit.MessageSeed {
				return testkit.MessageSeed{UID: uid, Body: strings.Replace(body, "synthetic-501==", fmt.Sprintf("synthetic-9%02d==", uid), 1)}
			}
			blank := testkit.MessageSeed{UID: 1, Body: strings.Replace(body, "X-Pm-Internal-Id:", "X-Pm-Internal-Xx:", 1)}
			seeds.Mailboxes = append(seeds.Mailboxes,
				testkit.MailboxSeed{Name: "Labels/Triple", UIDValidity: 9015, Messages: []testkit.MessageSeed{decoy(1), decoy(2), decoy(3)}},
				testkit.MailboxSeed{Name: "Labels/Single", UIDValidity: 9016, Messages: []testkit.MessageSeed{decoy(1)}},
				testkit.MailboxSeed{Name: "Labels/Blank", UIDValidity: 9020, Messages: []testkit.MessageSeed{blank, decoy(2)}},
				testkit.MailboxSeed{Name: "Labels/Lone", UIDValidity: 9021, Messages: []testkit.MessageSeed{blank}},
				testkit.MailboxSeed{Name: "Labels/Masked", UIDValidity: 9022, Messages: []testkit.MessageSeed{blank, {UID: 2, Body: body}}},
			)
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds}, bridge.BoundsPatch{MaxSearchResults: bridge.Int(2)})
			session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeLabelToken), "label.test", "2026-07-28")
			id := labelIDs(t, adapter, "Folders/Existing")[501]
			before := server.Snapshot()

			for _, tc := range []struct {
				label, want string
				fetched     int
			}{
				{"Labels/Triple", "label_state_unknown", 2},
				{"Labels/Blank", "label_state_unknown", 2},
				{"Labels/Lone", "label_state_unknown", 1},
				{"Labels/Masked", "already_labelled", 2},
			} {
				mark := len(server.Commands())
				requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(id, tc.label)), tc.want)
				requireCopies(t, server, mark)
				requireState(t, server, before)
				open, fetched := "", 0
				for _, recorded := range server.Commands()[mark:] {
					command := testkit.ParseTranscriptCommand(recorded)
					switch {
					case command.Verb == "EXAMINE":
						open = command.Raw
					case command.Verb == "UID FETCH" && strings.Contains(open, tc.label):
						fetched++
					}
				}
				if fetched != tc.fetched {
					t.Fatalf("read %d %s headers with a search bound of 2, want %d", fetched, tc.label, tc.fetched)
				}
			}

			mark := len(server.Commands())
			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Single")), "applied")
			requireCopies(t, server, mark, `UID COPY 501 "Labels/Single"`)
			requireState(t, server, wantLabeled(before, "Folders/Existing", "Labels/Single", 501))
		})
	})

	t.Run("Unknown", func(t *testing.T) {
		// Bridge applies the COPY and drops the connection before replying.
		t.Run("Dropped", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: labelSeeds()})
			session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
			ids := labelIDs(t, adapter, "INBOX")
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID COPY", UIDs: "103"})
			if err != nil {
				t.Fatal(err)
			}

			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(ids[103], "Labels/Work")), "unknown:unavailable")
			waitFor(t, fault.Finished(), "lost COPY reply")
			want := wantLabeled(before, "INBOX", "Labels/Work", 103)
			requireState(t, server, want)

			// The next call opens a fresh session and never replays 103.
			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(ids[105], "Labels/Work")), "applied")
			requireState(t, server, wantLabeled(want, "INBOX", "Labels/Work", 105))
			requireCopies(t, server, 0, `UID COPY 103 "Labels/Work"`, `UID COPY 105 "Labels/Work"`)
		})

		// Bridge applies the COPY and sends a matching tagged OK with its
		// COPYUID, but the connection ends after the line's carriage return,
		// before its line feed, so the reply is incomplete.
		t.Run("Truncated", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: labelSeeds()})
			session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
			ids := labelIDs(t, adapter, "INBOX")
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID COPY", UIDs: "103", Truncate: true})
			if err != nil {
				t.Fatal(err)
			}

			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(ids[103], "Labels/Work")), "unknown:unavailable")
			waitFor(t, fault.Finished(), "truncated COPY reply")
			want := wantLabeled(before, "INBOX", "Labels/Work", 103)
			requireState(t, server, want)

			// The next call opens a fresh session and never replays 103.
			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(ids[105], "Labels/Work")), "applied")
			requireState(t, server, wantLabeled(want, "INBOX", "Labels/Work", 105))
			requireCopies(t, server, 0, `UID COPY 103 "Labels/Work"`, `UID COPY 105 "Labels/Work"`)
		})

		// Bridge applies the label through Proton and still answers NO.
		t.Run("RefusedAfterApply", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: labelSeeds()})
			session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
			ids := labelIDs(t, adapter, "INBOX")
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID COPY", UIDs: "106", No: true})
			if err != nil {
				t.Fatal(err)
			}

			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(ids[106], "Labels/Work")), "unknown:unavailable")
			waitFor(t, fault.Finished(), "NO after COPY")
			want := wantLabeled(before, "INBOX", "Labels/Work", 106)
			requireState(t, server, want)

			// The session is discarded: the next call logs in again and
			// never replays 106.
			logins := func() (count int) {
				for _, recorded := range server.Commands() {
					if testkit.ParseTranscriptCommand(recorded).Verb == "LOGIN" {
						count++
					}
				}
				return count
			}
			first := logins()
			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(ids[107], "Labels/Work")), "applied")
			if logins() != first+1 {
				t.Fatal("the session that answered NO was reused")
			}
			requireState(t, server, wantLabeled(want, "INBOX", "Labels/Work", 107))
			requireCopies(t, server, 0, `UID COPY 106 "Labels/Work"`, `UID COPY 107 "Labels/Work"`)
		})

		// Another client moves the message out after the last UID check, so
		// Bridge answers the COPY with an OK and no COPYUID, having copied
		// nothing.
		t.Run("NothingCopied", func(t *testing.T) {
			var server *testkit.Server
			var want []testkit.MailboxState
			seeds := labelSeeds()
			seeds.BeforeUIDCopy = func() {
				if err := server.RemoveMessage("INBOX", 105); err != nil {
					t.Error(err)
				}
				want = server.Snapshot()
			}
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
			id := labelIDs(t, adapter, "INBOX")[105]

			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(id, "Labels/Work")), "unknown:unavailable")
			requireCopies(t, server, 0, `UID COPY 105 "Labels/Work"`)
			requireState(t, server, want)
		})

		// Bridge applies the COPY and holds its reply past the request deadline.
		t.Run("HeldOpen", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: labelSeeds()})
			ids := labelIDs(t, adapter, "INBOX")
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID COPY", UIDs: "104", Hold: true})
			if err != nil {
				t.Fatal(err)
			}
			session := seenClient(t, timedEndpoint(t, adapter, true, nil, nil, authorizeLabelToken, 3*time.Second), "label.test", "2026-07-28")

			requireLabelOutcome(t, callTool(t, session, applyLabelTool, labelArgs(ids[104], "Labels/Work")), "unknown:timed_out")
			waitFor(t, fault.Finished(), "held COPY connection closed")
			requireCopies(t, server, 0, `UID COPY 104 "Labels/Work"`)
			requireState(t, server, wantLabeled(before, "INBOX", "Labels/Work", 104))
		})
	})
}

// unlabelSeeds is labelSeeds on a server that advertises UIDPLUS, with label
// views whose UIDs collide with INBOX's. Labels/Clash holds INBOX 102's
// message at UID 102, beside an unrelated message already marked \Deleted at
// UID 101 and a \Recent one at UID 103. Labels/Kept holds INBOX 102's
// message at UID 102 too, as its other label. Labels/Tagged holds a message
// with a keyword Bridge's flag reset would clear, and the \Junk Labels/Spam
// holds one message.
func unlabelSeeds() *testkit.StatefulOptions {
	seeds := labelSeeds()
	seeds.UIDPlus = true
	inbox := seeds.Mailboxes[0].Messages
	for index := range seeds.Mailboxes {
		if seeds.Mailboxes[index].Name == "Labels/Spam" {
			seeds.Mailboxes[index].Messages = []testkit.MessageSeed{{UID: 1, Body: inbox[4].Body}}
		}
	}
	seeds.Mailboxes = append(seeds.Mailboxes,
		testkit.MailboxSeed{Name: "Labels/Clash", UIDValidity: 9030, Messages: []testkit.MessageSeed{
			{UID: 101, Flags: []string{`\Seen`, `\Deleted`}, Body: inbox[2].Body},
			{UID: 102, Flags: []string{`\Flagged`, `\Seen`}, Body: inbox[1].Body},
			{UID: 103, Flags: []string{`\Flagged`, `\Recent`}, Body: inbox[3].Body},
		}},
		testkit.MailboxSeed{Name: "Labels/Kept", UIDValidity: 9031, Messages: []testkit.MessageSeed{{UID: 102, Flags: []string{`\Flagged`, `\Seen`}, Body: inbox[1].Body}}},
		testkit.MailboxSeed{Name: "Labels/Tagged", UIDValidity: 9032, Messages: []testkit.MessageSeed{{UID: 1, Flags: []string{`\Seen`, "$Synthetic"}, Body: inbox[5].Body}}},
	)
	return seeds
}

func unlabelArgs(id string) map[string]any {
	return map[string]any{"messageId": id}
}

// requireUnlabelWire checks every command after the first skip: only reads,
// plus exactly the wanted read-write SELECT, UID STORE and UID EXPUNGE lines,
// so never a MOVE, COPY, plain EXPUNGE or any other STORE. Each STORE directly
// follows the LIST that last checked the view's role.
func requireUnlabelWire(t *testing.T, server *testkit.Server, skip int, want ...string) {
	t.Helper()
	reads := []string{"CAPABILITY", "LOGIN", "EXAMINE", "LIST", "STATUS", "UID SEARCH", "UID FETCH", "NOOP"}
	var writes []string
	previous := ""
	for _, recorded := range server.Commands()[skip:] {
		command := testkit.ParseTranscriptCommand(recorded)
		if command.Verb == "UID STORE" && previous != "LIST" {
			t.Fatalf("UID STORE at sequence %d follows %s, not the role-checking LIST", command.Sequence, previous)
		}
		previous = command.Verb
		switch {
		case !command.TLS:
			t.Fatalf("plaintext command at sequence %d", command.Sequence)
		case command.Verb == "SELECT" || command.Verb == "UID STORE" || command.Verb == "UID EXPUNGE":
			_, sent, _ := strings.Cut(command.Raw, " ")
			writes = append(writes, sent)
		case !slices.Contains(reads, command.Verb):
			t.Fatalf("unexpected %s at sequence %d", command.Verb, command.Sequence)
		}
	}
	if !slices.Equal(writes, want) {
		t.Fatalf("write sequence = %q, want %q", writes, want)
	}
}

// unlabelWrites is the wire sequence of one removal of uid from label.
func unlabelWrites(label string, uid uint32) []string {
	return []string{
		fmt.Sprintf("SELECT %q", label),
		fmt.Sprintf(`UID STORE %d +FLAGS.SILENT (\Deleted)`, uid),
		fmt.Sprintf("UID EXPUNGE %d", uid),
	}
}

// wantUnlabeled is before with \Recent cleared in label and uid gone from it
// alone. Every folder, every other label view and every other message of
// label, \Deleted or not, keep their UIDs and flags.
func wantUnlabeled(before []testkit.MailboxState, label string, uid uint32) []testkit.MailboxState {
	want := withoutRecent(before, label)
	view := slices.IndexFunc(want, func(mailbox testkit.MailboxState) bool { return mailbox.Name == label })
	want[view].Messages = slices.DeleteFunc(want[view].Messages, func(message testkit.MessageState) bool { return message.UID == uid })
	return want
}

var unlabelTokens = map[string]owneroauth.BearerAccess{
	"clientless.test":  {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeLabelRemove}},
	"reader.test":      {Client: "r", Scopes: []string{owneroauth.ScopeRead}},
	"others.test":      {Client: "o", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeMove, owneroauth.ScopeArchive, owneroauth.ScopeTrash, owneroauth.ScopeRestore, owneroauth.ScopeSeen, owneroauth.ScopeStar, owneroauth.ScopeSpam, owneroauth.ScopeLabelApply}},
	"unlabel.test":     {Client: "x", Scopes: []string{owneroauth.ScopeLabelRemove}},
	"unlabelread.test": {Client: "y", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeLabelRemove}},
}

func authorizeUnlabelToken(token string) (owneroauth.BearerAccess, bool) {
	grant, ok := unlabelTokens[token]
	return grant, ok
}

// unlabelEndpoint is an HTTP endpoint whose write dispatch admits only the
// first allow submissions of an authorized bearer, each sent once a non-nil
// hold returns for its 1-based count.
func unlabelEndpoint(t *testing.T, adapter *bridge.Adapter, allow int32, hold func(int32)) *httptest.Server {
	t.Helper()
	var dispatches atomic.Int32
	server := httptest.NewUnstartedServer(nil)
	handler, err := NewHTTP("http://"+server.Listener.Addr().String(), "", nil, false, adapter, func(scope, token string, send func()) bool {
		if grant, ok := authorizeUnlabelToken(token); !ok || grant.Client == "" || !grant.Scopes.Has(scope) {
			return false
		}
		count := dispatches.Add(1)
		if count > allow {
			return false
		}
		if hold != nil {
			hold(count)
		}
		send()
		return true
	}, nil, "", nil, 10*time.Second, authorizeUnlabelToken, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.Start()
	t.Cleanup(server.Close)
	return server
}

var nonUnlabelTriage = slices.DeleteFunc(slices.Clone(triageTools), func(name string) bool { return name == removeLabelTool })

func TestRemoveMailLabel(t *testing.T) {
	t.Run("Refuse", func(t *testing.T) {
		// Framed stdio lists remove_label only when the loaded owner
		// configuration has writes on and grants mail.label_remove.
		for _, tc := range []struct {
			name, writes string
			want         []string
		}{
			{"writes off with mail.label_remove", `{"enabled":false,"scopes":["mail.label_remove"]}`, nil},
			{"read-only", `{"scopes":[]}`, nil},
			{"every other scope", `{"scopes":["mail.seen","mail.star","mail.move","mail.archive","mail.trash","mail.restore","mail.spam","mail.label_apply"]}`, nonUnlabelTriage},
			{"mail.label_remove", `{"scopes":["mail.label_remove"]}`, []string{removeLabelTool}},
			{"every scope", `{}`, triageTools},
		} {
			t.Run(tc.name, func(t *testing.T) {
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: unlabelSeeds()})
				session := connectFramedStdio(t, adapter, tc.writes)
				requireCatalog(t, session, slices.Concat(readTools, tc.want)...)
				requireLabelHints(t, session, removeLabelTool, true)
				if !slices.Contains(tc.want, removeLabelTool) {
					requireUnknownWriters(t, session, removeLabelTool)
					if len(server.Commands()) != 0 {
						t.Fatal("an unlisted remove_label reached Bridge")
					}
					return
				}

				id := labelIDs(t, adapter, "Labels/Clash")[102]
				before := server.Snapshot()
				mark := len(server.Commands())
				requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(id)), "applied")
				requireUnlabelWire(t, server, mark, unlabelWrites("Labels/Clash", 102)...)
				requireState(t, server, wantUnlabeled(before, "Labels/Clash", 102))
			})
		}

		// HTTP lists and dispatches it only for an identified client's exact
		// mail.label_remove grant, and only with writes on. No other grant,
		// mail.label_apply included, reaches it.
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: unlabelSeeds()})
		clash := labelIDs(t, adapter, "Labels/Clash")
		before := server.Snapshot()
		mark := len(server.Commands())
		disabled := seenEndpoint(t, adapter, false, nil, authorizeUnlabelToken)
		endpoint := seenEndpoint(t, adapter, true, nil, authorizeUnlabelToken)
		for _, tc := range []struct {
			writes         bool
			token, version string
			want           []string
		}{
			{false, "unlabel.test", "2026-07-28", nil},
			{false, "unlabelread.test", "2025-11-25", readTools},
			{true, "clientless.test", "2026-07-28", readTools},
			{true, "reader.test", "2026-07-28", readTools},
			{true, "others.test", "2025-11-25", slices.Concat(readTools, nonUnlabelTriage)},
			{true, "unlabel.test", "2025-11-25", []string{removeLabelTool}},
			{true, "unlabelread.test", "2026-07-28", slices.Concat(readTools, []string{removeLabelTool})},
		} {
			target := disabled
			if tc.writes {
				target = endpoint
			}
			session := seenClient(t, target, tc.token, tc.version)
			requireCatalog(t, session, tc.want...)
			requireLabelHints(t, session, removeLabelTool, true)
			if !slices.Contains(tc.want, removeLabelTool) {
				requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs(clash[102])), errAccessDenied)
			}
		}
		if len(server.Commands()) != mark {
			t.Fatal("an unauthorized remove_label reached Bridge")
		}
		session := seenClient(t, endpoint, "unlabel.test", "2026-07-28")
		_, other := startIntegrationAdapter(t, testkit.Options{Stateful: unlabelSeeds()})
		foreign := labelIDs(t, other, "Labels/Clash")[102]
		sources := []string{
			labelIDs(t, adapter, "INBOX")[102],
			labelIDs(t, adapter, "Folders/Existing")[501],
			labelIDs(t, adapter, "Corbeille")[301],
			labelIDs(t, adapter, "Folders/Outbox")[701],
			labelIDs(t, adapter, "All Mail")[801],
			labelIDs(t, adapter, "Labels/Spam")[1],
		}
		tagged := labelIDs(t, adapter, "Labels/Tagged")[1]
		kept := labelIDs(t, adapter, "Labels/Kept")[102]
		mark = len(server.Commands())

		// Malformed requests fail before Bridge, and the caller can name no
		// mailbox, label or UID.
		for _, args := range []map[string]any{
			{},
			unlabelArgs(""),
			{"messageId": clash[102], "mailbox": "Labels/Clash"},
			{"messageId": clash[102], "label": "Labels/Clash"},
			{"messageId": clash[102], "uid": 102},
			{"messageID": clash[102]},
		} {
			requireToolError(t, callTool(t, session, removeLabelTool, args), errInvalidArgument)
		}
		// Only an ID this adapter issued, for its account, selects a message.
		requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs("m")), errStaleID)
		requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs(foreign)), errStaleID)
		// The ID must come from an exact, role-free Labels/ view: one from
		// INBOX, an ordinary folder, Trash, a \Sent folder, the \All view or a
		// \Junk label is refused, so no folder UID is ever marked.
		for _, id := range sources {
			requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs(id)), errUnsupported)
		}
		// Bridge resets the message's flags when the removal syncs, so one
		// with a keyword it would clear is refused.
		requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs(tagged)), errUnsupported)
		// A UID gone from the view and a replaced generation are stale.
		if err := server.RemoveMessage("Labels/Clash", 103); err != nil {
			t.Fatal(err)
		}
		requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs(clash[103])), errStaleID)
		if err := server.ReplaceUIDValidity("Labels/Kept", 9099); err != nil {
			t.Fatal(err)
		}
		requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs(kept)), errStaleID)
		// A view that carries a system role at the call is refused.
		if err := server.SetMailboxAttributes("Labels/Clash", `\Trash`); err != nil {
			t.Fatal(err)
		}
		requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs(clash[102])), errUnsupported)
		if err := server.SetMailboxAttributes("Labels/Clash"); err != nil {
			t.Fatal(err)
		}
		requireUnlabelWire(t, server, mark)
		want := wantUnlabeled(before, "Labels/Clash", 103)
		want[slices.IndexFunc(want, func(mailbox testkit.MailboxState) bool { return mailbox.Name == "Labels/Kept" })].UIDValidity = 9099
		requireState(t, server, want)

		// The verified selection permits the marked call.
		requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(clash[102])), "applied")
		requireUnlabelWire(t, server, mark, unlabelWrites("Labels/Clash", 102)...)
		requireState(t, server, wantUnlabeled(want, "Labels/Clash", 102))

		// Without an explicit UIDPLUS, a UID EXPUNGE could not be relied on
		// to name the one UID, so the call is refused before the read-write
		// SELECT, even when IMAP4rev2 implies UID EXPUNGE.
		for _, rev2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("MissingUIDPlus/IMAP4rev2=%v", rev2), func(t *testing.T) {
				seeds := unlabelSeeds()
				seeds.UIDPlus = false
				seeds.IMAP4rev2 = rev2
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
				session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
				id := labelIDs(t, adapter, "Labels/Clash")[102]
				before := server.Snapshot()
				mark := len(server.Commands())

				requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs(id)), errUnsupported)
				requireUnlabelWire(t, server, mark)
				requireState(t, server, before)
			})
		}

		// The view's label role is checked again after the read-write SELECT,
		// by the LIST that is the last command before the STORE, which follows
		// as soon as that LIST's own reply is whole, with no round trip in
		// between: a view that gains the Trash or Drafts role, from which
		// Bridge deletes mail permanently, as late as Bridge can still show it
		// there gets no STORE. The second LIST is that final one.
		for _, role := range []string{`\Trash`, `\Drafts`} {
			t.Run("RoleDriftAtFinalList"+role, func(t *testing.T) {
				var armed atomic.Bool
				var lists atomic.Int32
				var server *testkit.Server
				var want []testkit.MailboxState
				seeds := unlabelSeeds()
				seeds.BeforeList = func() {
					if armed.Load() && lists.Add(1) == 2 {
						if err := server.SetMailboxAttributes("Labels/Clash", role); err != nil {
							t.Error(err)
						}
						want = withoutRecent(server.Snapshot(), "Labels/Clash")
					}
				}
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
				session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
				id := labelIDs(t, adapter, "Labels/Clash")[102]
				mark := len(server.Commands())
				armed.Store(true)

				requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs(id)), errUnsupported)
				requireUnlabelWire(t, server, mark, `SELECT "Labels/Clash"`)
				requireState(t, server, want)
			})
		}

		// go-imap returns the final LIST before it reads its tagged line's
		// end, so one whose tagged OK is cut before its line feed, or held
		// there past the request deadline, gets no STORE.
		for _, tc := range []struct {
			name, want string
			hold       bool
		}{
			{"FinalListTruncated", errUnavailable, false},
			{"FinalListHeld", errTimedOut, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var armed atomic.Bool
				var searches atomic.Int32
				var server *testkit.Server
				var fault atomic.Pointer[testkit.FaultHandle]
				seeds := unlabelSeeds()
				seeds.BeforeUIDSearch = func() {
					if armed.Load() && searches.Add(1) == 2 {
						handle, err := server.InjectFault(testkit.MutationFault{Command: "LIST", Truncate: true, Hold: tc.hold})
						if err != nil {
							t.Error(err)
						}
						fault.Store(handle)
					}
				}
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
				session := seenClient(t, timedEndpoint(t, adapter, true, nil, nil, authorizeUnlabelToken, 3*time.Second), "unlabel.test", "2026-07-28")
				id := labelIDs(t, adapter, "Labels/Clash")[102]
				before := server.Snapshot()
				mark := len(server.Commands())
				armed.Store(true)

				requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs(id)), tc.want)
				if fault.Load() == nil {
					t.Fatal("no LIST fault was armed")
				}
				waitFor(t, fault.Load().Finished(), "faulted LIST")
				requireUnlabelWire(t, server, mark, `SELECT "Labels/Clash"`)
				requireState(t, server, withoutRecent(before, "Labels/Clash"))
			})
		}

		// A bearer revoked during the read-only checks is refused before the
		// read-write SELECT, so even \Recent is unchanged.
		t.Run("RevokedBeforeSelect", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: unlabelSeeds()})
			id := labelIDs(t, adapter, "Labels/Clash")[102]
			before := server.Snapshot()
			mark := len(server.Commands())

			requireToolError(t, callTool(t, seenClient(t, unlabelEndpoint(t, adapter, 0, nil), "unlabel.test", "2026-07-28"), removeLabelTool, unlabelArgs(id)), errAccessDenied)
			requireUnlabelWire(t, server, mark)
			requireState(t, server, before)
		})
	})

	t.Run("Wire", func(t *testing.T) {
		// Each removal is one read-write SELECT of the view, one UID STORE of
		// \Deleted alone and one UID EXPUNGE of that UID. INBOX 102 and
		// Labels/Kept 102, the same message's folder and other label at the
		// same UID number, and Labels/Clash 101, already \Deleted, are kept.
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: unlabelSeeds()})
		session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
		clash := labelIDs(t, adapter, "Labels/Clash")
		kept := labelIDs(t, adapter, "Labels/Kept")[102]
		before := server.Snapshot()
		mark := len(server.Commands())

		requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(clash[102])), "applied")
		want := wantUnlabeled(before, "Labels/Clash", 102)
		requireState(t, server, want)
		requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(clash[103])), "applied")
		want = wantUnlabeled(want, "Labels/Clash", 103)
		requireState(t, server, want)
		requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(kept)), "applied")
		want = wantUnlabeled(want, "Labels/Kept", 102)
		requireState(t, server, want)
		requireUnlabelWire(t, server, mark, slices.Concat(
			unlabelWrites("Labels/Clash", 102),
			unlabelWrites("Labels/Clash", 103),
			unlabelWrites("Labels/Kept", 102),
		)...)

		// A removed label leaves the ID stale, and nothing is sent again.
		mark = len(server.Commands())
		requireToolError(t, callTool(t, session, removeLabelTool, unlabelArgs(clash[102])), errStaleID)
		requireUnlabelWire(t, server, mark)
		requireState(t, server, want)

		// An untagged EXPUNGE names a sequence number, not a UID, so one from
		// another session is no evidence. A competing writer clears 102's
		// marker and expunges Labels/Clash 101 while the UID EXPUNGE is
		// pending: 102 is still in the view, so the result is unknown.
		t.Run("CompetingWriter", func(t *testing.T) {
			var server *testkit.Server
			seeds := unlabelSeeds()
			seeds.BeforeUIDExpunge = func() []string {
				if err := server.SetMessageFlag("Labels/Clash", 102, `\Deleted`, false); err != nil {
					t.Error(err)
				}
				if err := server.RemoveMessage("Labels/Clash", 101); err != nil {
					t.Error(err)
				}
				return []string{"* 1 EXPUNGE"}
			}
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
			id := labelIDs(t, adapter, "Labels/Clash")[102]
			before := server.Snapshot()
			mark := len(server.Commands())

			requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(id)), "unknown:unavailable")
			requireUnlabelWire(t, server, mark, unlabelWrites("Labels/Clash", 102)...)
			requireState(t, server, wantUnlabeled(before, "Labels/Clash", 101))
		})
	})

	t.Run("Uncertain", func(t *testing.T) {
		logins := func(server *testkit.Server) (count int) {
			for _, recorded := range server.Commands() {
				if testkit.ParseTranscriptCommand(recorded).Verb == "LOGIN" {
					count++
				}
			}
			return count
		}

		// A lost, cut or late reply at either boundary, a NO cut before its
		// line feed included, is unknown, ends the session and is never
		// replayed: after a lost STORE no EXPUNGE is sent. A refused STORE
		// sends no EXPUNGE. An acknowledged marker whose EXPUNGE is refused,
		// or not sent because the session ended after the STORE's whole OK,
		// even inside another response or inside the confirming NOOP's own
		// reply, is partial: the removal is unconfirmed and the marker is never
		// cleared, but a NO can follow a removal Bridge already made.
		unmarked := func(before []testkit.MailboxState) []testkit.MailboxState {
			return withoutRecent(before, "Labels/Clash")
		}
		marked := func(before []testkit.MailboxState) []testkit.MailboxState {
			want := unmarked(before)
			view := slices.IndexFunc(want, func(mailbox testkit.MailboxState) bool { return mailbox.Name == "Labels/Clash" })
			index := slices.IndexFunc(want[view].Messages, func(message testkit.MessageState) bool { return message.UID == 102 })
			want[view].Messages[index].Flags = append(slices.Clone(want[view].Messages[index].Flags), `\Deleted`)
			return want
		}
		removed := func(before []testkit.MailboxState) []testkit.MailboxState {
			return wantUnlabeled(before, "Labels/Clash", 102)
		}
		for _, tc := range []struct {
			name  string
			fault testkit.MutationFault
			want  string
			// writes is how much of the removal of Labels/Clash 102 is sent.
			writes int
			state  func([]testkit.MailboxState) []testkit.MailboxState
		}{
			{"StoreDropped", testkit.MutationFault{Command: "UID STORE", UIDs: "102"}, "unknown:unavailable", 2, marked},
			{"StoreTruncated", testkit.MutationFault{Command: "UID STORE", UIDs: "102", Truncate: true}, "unknown:unavailable", 2, marked},
			{"StoreRefused", testkit.MutationFault{Command: "UID STORE", UIDs: "102", Refuse: true}, "refused:unavailable", 2, unmarked},
			{"StoreConfirmationLost", testkit.MutationFault{Command: "NOOP"}, "partial:unavailable", 2, marked},
			{"StoreConfirmationTruncated", testkit.MutationFault{Command: "NOOP", Truncate: true}, "partial:unavailable", 2, marked},
			{"StoreConfirmationRefusalTruncated", testkit.MutationFault{Command: "NOOP", Refuse: true, Truncate: true}, "partial:unavailable", 2, marked},
			{"StoreRefusalTruncated", testkit.MutationFault{Command: "UID STORE", UIDs: "102", Refuse: true, Truncate: true}, "unknown:unavailable", 2, unmarked},
			{"ExpungeDropped", testkit.MutationFault{Command: "UID EXPUNGE", UIDs: "102"}, "unknown:unavailable", 3, removed},
			{"ExpungeTruncated", testkit.MutationFault{Command: "UID EXPUNGE", UIDs: "102", Truncate: true}, "unknown:unavailable", 3, removed},
			{"ExpungeRefused", testkit.MutationFault{Command: "UID EXPUNGE", UIDs: "102", Refuse: true}, "partial:unavailable", 3, marked},
			{"ExpungeRefusedAfterRemoval", testkit.MutationFault{Command: "UID EXPUNGE", UIDs: "102", No: true}, "partial:unavailable", 3, removed},
			{"ExpungeRefusalTruncated", testkit.MutationFault{Command: "UID EXPUNGE", UIDs: "102", Refuse: true, Truncate: true}, "unknown:unavailable", 3, marked},
		} {
			t.Run(tc.name, func(t *testing.T) {
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: unlabelSeeds()})
				session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
				clash := labelIDs(t, adapter, "Labels/Clash")
				before := server.Snapshot()
				mark := len(server.Commands())
				fault, err := server.InjectFault(tc.fault)
				if err != nil {
					t.Fatal(err)
				}

				requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(clash[102])), tc.want)
				waitFor(t, fault.Finished(), "faulted reply")
				want := tc.state(before)
				requireState(t, server, want)

				// The next call logs in again and never replays 102 or
				// clears its marker.
				first := logins(server)
				requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(clash[103])), "applied")
				if logins(server) != first+1 {
					t.Fatal("the faulted session was reused")
				}
				requireState(t, server, wantUnlabeled(want, "Labels/Clash", 103))
				requireUnlabelWire(t, server, mark, slices.Concat(unlabelWrites("Labels/Clash", 102)[:tc.writes], unlabelWrites("Labels/Clash", 103))...)
			})
		}

		// A NO to the NOOP that confirms a write's reply shows that reply was
		// whole, and never stands in for it: with the STORE's NOOP refused, or
		// both the STORE's and the EXPUNGE's, the removal is applied. One
		// whose EXPUNGE returned a whole OK before the connection ended on its
		// NOOP, even inside another response or the NOOP's own reply, is
		// unknown: no search can then show the UID left the view.
		refuse := testkit.MutationFault{Command: "NOOP", Refuse: true}
		for _, tc := range []struct {
			name, want string
			faults     []testkit.MutationFault
		}{
			{"StoreConfirmationRefused", "applied", []testkit.MutationFault{refuse}},
			{"BothConfirmationsRefused", "applied", []testkit.MutationFault{refuse, refuse}},
			{"ExpungeConfirmationLost", "unknown:unavailable", []testkit.MutationFault{refuse, {Command: "NOOP"}}},
			{"ExpungeConfirmationTruncated", "unknown:unavailable", []testkit.MutationFault{refuse, {Command: "NOOP", Truncate: true}}},
			{"ExpungeConfirmationRefusalTruncated", "unknown:unavailable", []testkit.MutationFault{refuse, {Command: "NOOP", Refuse: true, Truncate: true}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: unlabelSeeds()})
				session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
				id := labelIDs(t, adapter, "Labels/Clash")[102]
				before := server.Snapshot()
				mark := len(server.Commands())
				var faults []*testkit.FaultHandle
				for _, selector := range tc.faults {
					fault, err := server.InjectFault(selector)
					if err != nil {
						t.Fatal(err)
					}
					faults = append(faults, fault)
				}

				requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(id)), tc.want)
				for _, fault := range faults {
					waitFor(t, fault.Finished(), "faulted NOOP")
				}
				requireUnlabelWire(t, server, mark, unlabelWrites("Labels/Clash", 102)...)
				requireState(t, server, wantUnlabeled(before, "Labels/Clash", 102))
			})
		}

		// go-imap returns a UID SEARCH before it reads its tagged line's end,
		// so an empty search after the EXPUNGE whose OK the connection cut
		// before its line feed shows nothing: unknown, and never replayed.
		t.Run("VerificationTruncated", func(t *testing.T) {
			var server *testkit.Server
			var fault atomic.Pointer[testkit.FaultHandle]
			seeds := unlabelSeeds()
			seeds.BeforeUIDExpunge = func() []string {
				handle, err := server.InjectFault(testkit.MutationFault{Command: "UID SEARCH", Truncate: true})
				if err != nil {
					t.Error(err)
				}
				fault.Store(handle)
				return nil
			}
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
			id := labelIDs(t, adapter, "Labels/Clash")[102]
			before := server.Snapshot()
			mark := len(server.Commands())

			requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(id)), "unknown:unavailable")
			if fault.Load() == nil {
				t.Fatal("no search fault was armed")
			}
			waitFor(t, fault.Load().Finished(), "truncated search")
			requireUnlabelWire(t, server, mark, unlabelWrites("Labels/Clash", 102)...)
			requireState(t, server, wantUnlabeled(before, "Labels/Clash", 102))
		})

		// After the EXPUNGE's OK, Bridge answers NO to the search of a view
		// that is now empty, and the view's name holds an empty mailbox of
		// another generation, as when the label was renamed and another took
		// its name. That STATUS shows nothing about the UID: unknown.
		t.Run("VerificationOtherGeneration", func(t *testing.T) {
			var server *testkit.Server
			var want []testkit.MailboxState
			seeds := unlabelSeeds()
			seeds.RefuseEmptyUIDSearch = true
			seeds.BeforeUIDExpunge = func() []string {
				for _, uid := range []uint32{101, 102, 103} {
					if err := server.RemoveMessage("Labels/Clash", uid); err != nil {
						t.Error(err)
					}
				}
				if err := server.ReplaceUIDValidity("Labels/Clash", 9099); err != nil {
					t.Error(err)
				}
				want = server.Snapshot()
				return nil
			}
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
			id := labelIDs(t, adapter, "Labels/Clash")[102]
			mark := len(server.Commands())

			requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(id)), "unknown:unavailable")
			requireUnlabelWire(t, server, mark, unlabelWrites("Labels/Clash", 102)...)
			requireState(t, server, want)
		})

		// Bridge holds a reply past the request deadline: unknown, with no
		// EXPUNGE after a held STORE.
		for _, tc := range []struct {
			command string
			writes  int
			state   func([]testkit.MailboxState) []testkit.MailboxState
		}{
			{"UID STORE", 2, marked},
			{"UID EXPUNGE", 3, removed},
		} {
			t.Run("Held "+tc.command, func(t *testing.T) {
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: unlabelSeeds()})
				id := labelIDs(t, adapter, "Labels/Clash")[102]
				before := server.Snapshot()
				mark := len(server.Commands())
				fault, err := server.InjectFault(testkit.MutationFault{Command: tc.command, UIDs: "102", Hold: true})
				if err != nil {
					t.Fatal(err)
				}
				session := seenClient(t, timedEndpoint(t, adapter, true, nil, nil, authorizeUnlabelToken, 3*time.Second), "unlabel.test", "2026-07-28")

				requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(id)), "unknown:timed_out")
				waitFor(t, fault.Finished(), "held connection closed")
				requireUnlabelWire(t, server, mark, unlabelWrites("Labels/Clash", 102)[:tc.writes]...)
				requireState(t, server, tc.state(before))
			})
		}

		// A whole NO keeps its meaning when the NOOP confirming it is held
		// past the request deadline: a refused STORE is refused and sends no
		// EXPUNGE, and a refused EXPUNGE after an acknowledged marker is
		// partial.
		held := testkit.MutationFault{Command: "NOOP", Hold: true}
		for _, tc := range []struct {
			name, want string
			faults     []testkit.MutationFault
			writes     int
			state      func([]testkit.MailboxState) []testkit.MailboxState
		}{
			{"StoreRefusedConfirmationHeld", "refused:unavailable", []testkit.MutationFault{{Command: "UID STORE", UIDs: "102", Refuse: true}, held}, 2, unmarked},
			{"ExpungeRefusedConfirmationHeld", "partial:unavailable", []testkit.MutationFault{refuse, {Command: "UID EXPUNGE", UIDs: "102", Refuse: true}, held}, 3, marked},
		} {
			t.Run(tc.name, func(t *testing.T) {
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: unlabelSeeds()})
				id := labelIDs(t, adapter, "Labels/Clash")[102]
				before := server.Snapshot()
				mark := len(server.Commands())
				var faults []*testkit.FaultHandle
				for _, selector := range tc.faults {
					fault, err := server.InjectFault(selector)
					if err != nil {
						t.Fatal(err)
					}
					faults = append(faults, fault)
				}
				session := seenClient(t, timedEndpoint(t, adapter, true, nil, nil, authorizeUnlabelToken, 3*time.Second), "unlabel.test", "2026-07-28")

				requireLabelOutcome(t, callTool(t, session, removeLabelTool, unlabelArgs(id)), tc.want)
				for _, fault := range faults {
					waitFor(t, fault.Finished(), "faulted reply")
				}
				requireUnlabelWire(t, server, mark, unlabelWrites("Labels/Clash", 102)[:tc.writes]...)
				requireState(t, server, tc.state(before))
			})
		}

		// A bearer revoked after the acknowledged STORE sends no EXPUNGE: the
		// result is partial and the marker is left.
		t.Run("RevokedBeforeExpunge", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: unlabelSeeds()})
			id := labelIDs(t, adapter, "Labels/Clash")[102]
			before := server.Snapshot()
			mark := len(server.Commands())

			requireLabelOutcome(t, callTool(t, seenClient(t, unlabelEndpoint(t, adapter, 2, nil), "unlabel.test", "2026-07-28"), removeLabelTool, unlabelArgs(id)), "partial:access_denied")
			requireUnlabelWire(t, server, mark, unlabelWrites("Labels/Clash", 102)[:2]...)
			requireState(t, server, marked(before))
		})

		// The connection is reset after the STORE's NOOP got a whole OK, and
		// the EXPUNGE is submitted only then: it never reaches Bridge, so the
		// result is partial, not unknown, and the marker is left.
		t.Run("ExpungeNeverSent", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: unlabelSeeds()})
			id := labelIDs(t, adapter, "Labels/Clash")[102]
			before := server.Snapshot()
			mark := len(server.Commands())
			fault, err := server.InjectFault(testkit.MutationFault{Command: "NOOP", Reset: true})
			if err != nil {
				t.Fatal(err)
			}
			// The third submission, after the SELECT and the STORE, is the
			// EXPUNGE.
			hold := func(count int32) {
				if count != 3 {
					return
				}
				select {
				case <-fault.Finished():
				case <-time.After(2 * time.Second):
					t.Error("the connection was not reset before the EXPUNGE")
				}
			}

			requireLabelOutcome(t, callTool(t, seenClient(t, unlabelEndpoint(t, adapter, 3, hold), "unlabel.test", "2026-07-28"), removeLabelTool, unlabelArgs(id)), "partial:unavailable")
			requireUnlabelWire(t, server, mark, unlabelWrites("Labels/Clash", 102)[:2]...)
			requireState(t, server, marked(before))
		})
	})
}
