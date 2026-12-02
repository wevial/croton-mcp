package mcpserver

import (
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// junkWire is the localized, attribute-marked Junk mailbox Indésirables in
// modified UTF-7.
const junkWire = "Ind&AOk-sirables"

const junkMove = `"` + junkWire + `"`

// spamSeeds is triageSeeds with six messages in junkWire, an unmarked root
// mailbox named Spam and an ordinary Folders/ folder that carries a system
// role.
func spamSeeds() *testkit.StatefulOptions {
	seeds := triageSeeds()
	seeds.Mailboxes = append(seeds.Mailboxes,
		testkit.MailboxSeed{Name: junkWire, UIDValidity: 7200, Attributes: []string{`\Junk`}, Messages: spamMessages()},
		testkit.MailboxSeed{Name: "Spam", UIDValidity: 7201, Messages: spamMessages()},
		testkit.MailboxSeed{Name: "Folders/Outbox", UIDValidity: 8202, Attributes: []string{`\Sent`}, Messages: spamMessages()},
	)
	return seeds
}

func spamMessages() []testkit.MessageSeed {
	var messages []testkit.MessageSeed
	for uid := uint32(401); uid <= 406; uid++ {
		messages = append(messages, testkit.MessageSeed{UID: uid, Body: fmt.Sprintf("Subject: Junk %d\r\n\r\njunk-%d\r\n", uid, uid)})
	}
	return messages
}

func spamArgs(mailbox string, uidValidity uint32, uids ...uint32) map[string]any {
	return map[string]any{"mailbox": mailbox, "uidvalidity": uidValidity, "uids": uids}
}

func junkArgs(uids ...uint32) map[string]any {
	return spamArgs("Indésirables", 7200, uids...)
}

var spamTokens = map[string]owneroauth.BearerAccess{
	"clientless.test": {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeSpam}},
	"reader.test":     {Client: "r", Scopes: []string{owneroauth.ScopeRead}},
	"others.test":     {Client: "o", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeMove, owneroauth.ScopeArchive, owneroauth.ScopeTrash, owneroauth.ScopeRestore, owneroauth.ScopeSeen, owneroauth.ScopeStar}},
	"spam.test":       {Client: "x", Scopes: []string{owneroauth.ScopeSpam}},
	"spamread.test":   {Client: "y", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeSpam}},
}

func authorizeSpamToken(token string) (owneroauth.BearerAccess, bool) {
	grant, ok := spamTokens[token]
	return grant, ok
}

var spamTools = []string{"mark_spam", "unmark_spam"}
var nonSpamTriage = []string{"archive_mail", "mark_read", "mark_unread", "move_mail", "restore_from_trash", "star_mail", "trash_mail", "unstar_mail"}

// requireSpamHints checks that mark_spam and unmark_spam, when listed, are
// marked as destructive, non-idempotent, closed-world writes.
func requireSpamHints(t *testing.T, session *mcp.ClientSession) {
	t.Helper()
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range list.Tools {
		if !slices.Contains(spamTools, tool.Name) {
			continue
		}
		hints := tool.Annotations
		if hints.ReadOnlyHint || hints.DestructiveHint == nil || !*hints.DestructiveHint || hints.IdempotentHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("%s hints = %+v", tool.Name, hints)
		}
	}
}

func spamSession(t *testing.T, seeds *testkit.StatefulOptions) (*testkit.Server, *mcp.ClientSession) {
	t.Helper()
	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
	return server, seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeSpamToken), "spam.test", "2026-07-28")
}

func TestMailSpam(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		// Framed stdio lists both tools only when the loaded owner
		// configuration has writes on and grants mail.spam.
		for _, tc := range []struct {
			name, writes string
			want         []string
		}{
			{"writes off with mail.spam", `{"enabled":false,"scopes":["mail.spam"]}`, nil},
			{"read-only", `{"scopes":[]}`, nil},
			{"every other scope", `{"scopes":["mail.seen","mail.star","mail.move","mail.archive","mail.trash","mail.restore"]}`, nonSpamTriage},
			{"mail.spam", `{"scopes":["mail.spam"]}`, spamTools},
			{"every scope", `{}`, triageTools},
		} {
			t.Run(tc.name, func(t *testing.T) {
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: spamSeeds()})
				session := connectFramedStdio(t, adapter, tc.writes)
				requireCatalog(t, session, slices.Concat(readTools, tc.want)...)
				requireSpamHints(t, session)
				if !slices.Contains(tc.want, "mark_spam") {
					requireUnknownWriters(t, session, spamTools...)
					if len(server.Commands()) != 0 {
						t.Fatal("an unlisted spam write reached Bridge")
					}
					return
				}

				before := server.Snapshot()
				requireOutcomes(t, callTool(t, session, "mark_spam", triageArgs([]uint32{101}, "")), []uint32{101}, "applied")
				want := wantMovedFrom(before, "INBOX", junkWire, 101)
				requireOutcomes(t, callTool(t, session, "unmark_spam", junkArgs(401)), []uint32{401}, "applied")
				requireState(t, server, wantMovedFrom(want, junkWire, "INBOX", 401))
			})
		}

		// HTTP lists and dispatches them only for an identified client's
		// exact mail.spam grant, and only with writes on. No other grant,
		// alone or together, reaches either.
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: spamSeeds()})
		before := server.Snapshot()
		disabled := seenEndpoint(t, adapter, false, nil, authorizeSpamToken)
		endpoint := seenEndpoint(t, adapter, true, nil, authorizeSpamToken)
		for _, tc := range []struct {
			writes         bool
			token, version string
			want           []string
		}{
			{false, "spam.test", "2026-07-28", nil},
			{false, "spamread.test", "2025-11-25", readTools},
			{true, "clientless.test", "2026-07-28", readTools},
			{true, "reader.test", "2026-07-28", readTools},
			{true, "others.test", "2025-11-25", slices.Concat(readTools, nonSpamTriage)},
			{true, "spam.test", "2025-11-25", spamTools},
			{true, "spamread.test", "2026-07-28", slices.Concat(readTools, spamTools)},
		} {
			target := disabled
			if tc.writes {
				target = endpoint
			}
			session := seenClient(t, target, tc.token, tc.version)
			requireCatalog(t, session, tc.want...)
			requireSpamHints(t, session)
			if !slices.Contains(tc.want, "mark_spam") {
				requireToolError(t, callTool(t, session, "mark_spam", triageArgs([]uint32{101}, "")), errAccessDenied)
				requireToolError(t, callTool(t, session, "unmark_spam", junkArgs(401)), errAccessDenied)
			}
		}
		if len(server.Commands()) != 0 {
			t.Fatal("an unauthorized spam write reached Bridge")
		}
		session := seenClient(t, endpoint, "spam.test", "2026-07-28")
		requireOutcomes(t, callTool(t, session, "mark_spam", triageArgs([]uint32{102}, "")), []uint32{102}, "applied")
		want := wantMovedFrom(before, "INBOX", junkWire, 102)
		requireOutcomes(t, callTool(t, session, "unmark_spam", junkArgs(402)), []uint32{402}, "applied")
		requireState(t, server, wantMovedFrom(want, junkWire, "INBOX", 402))
	})

	t.Run("Wire", func(t *testing.T) {
		server, session := spamSession(t, spamSeeds())
		before := server.Snapshot()

		// A stale generation fails whole; neither tool takes a destination.
		requireToolError(t, callTool(t, session, "mark_spam", spamArgs("INBOX", 7099, 101)), errStaleID)
		requireToolError(t, callTool(t, session, "unmark_spam", spamArgs("Indésirables", 7099, 401)), errStaleID)
		for _, name := range spamTools {
			requireToolError(t, callTool(t, session, name, triageArgs([]uint32{101}, "Indésirables")), errInvalidArgument)
		}

		// mark_spam takes only INBOX or an ordinary Folders/ source; Junk
		// itself, other system roles and a name-only Spam are refused.
		for _, args := range []map[string]any{
			junkArgs(401, 402),
			spamArgs("Spam", 7201, 401, 402),
			spamArgs("Folders/Outbox", 8202, 401, 402),
		} {
			uids := args["uids"].([]uint32)
			requireOutcomes(t, callTool(t, session, "mark_spam", args), uids, "refused:unsupported", "refused:unsupported")
		}
		// unmark_spam takes only the \Junk holder; a mailbox only named Spam,
		// INBOX and an ordinary folder are refused.
		for _, args := range []map[string]any{
			spamArgs("Spam", 7201, 401, 402),
			spamArgs("INBOX", 7001, 101, 102),
			spamArgs("Folders/Existing", 7002, 501, 502),
		} {
			uids := args["uids"].([]uint32)
			requireOutcomes(t, callTool(t, session, "unmark_spam", args), uids, "refused:unsupported", "refused:unsupported")
		}
		requireWrites(t, server, "UID MOVE")
		requireState(t, server, before)

		uids := []uint32{103, 999, 101}
		requireOutcomes(t, callTool(t, session, "mark_spam", triageArgs(uids, "")), uids, "applied", "refused:not_found", "applied")
		want := wantMovedFrom(before, "INBOX", junkWire, 103, 101)
		requireState(t, server, want)
		requireOutcomes(t, callTool(t, session, "mark_spam", spamArgs("Folders/Existing", 7002, 501)), []uint32{501}, "applied")
		want = wantMovedFrom(want, "Folders/Existing", junkWire, 501)
		requireState(t, server, want)
		uids = []uint32{404, 403}
		requireOutcomes(t, callTool(t, session, "unmark_spam", junkArgs(uids...)), uids, "applied", "applied")
		requireState(t, server, wantMovedFrom(want, junkWire, "INBOX", uids...))
		requireWrites(t, server, "UID MOVE",
			`UID MOVE 103 `+junkMove,
			`UID MOVE 101 `+junkMove,
			`UID MOVE 501 `+junkMove,
			`UID MOVE 404 INBOX`,
			`UID MOVE 403 INBOX`,
		)

		t.Run("Role", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				source    map[string]any
				mailboxes func([]testkit.MailboxSeed) []testkit.MailboxSeed
			}{
				// An English name without the attribute is never Junk.
				{"Decoy", spamArgs("Spam", 7201, 401, 402), func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					return slices.DeleteFunc(seeds, func(mailbox testkit.MailboxSeed) bool { return mailbox.Name == junkWire })
				}},
				{"Ambiguous", junkArgs(401, 402), func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					return append(seeds, testkit.MailboxSeed{Name: "Junk", UIDValidity: 8300, Attributes: []string{`\Junk`}})
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					seeds := spamSeeds()
					seeds.Mailboxes = tc.mailboxes(seeds.Mailboxes)
					server, session := spamSession(t, seeds)
					before := server.Snapshot()

					requireOutcomes(t, callTool(t, session, "mark_spam", triageArgs([]uint32{101, 102}, "")), []uint32{101, 102}, "refused:unsupported", "refused:unsupported")
					requireOutcomes(t, callTool(t, session, "unmark_spam", tc.source), []uint32{401, 402}, "refused:unsupported", "refused:unsupported")
					requireWrites(t, server, "UID MOVE")
					requireState(t, server, before)
				})
			}

			// A nonselectable \Junk holder never makes the selectable one
			// ambiguous, and a nested holder is both destination and source.
			for _, tc := range []struct {
				name, junk, source string
				mailboxes          func([]testkit.MailboxSeed) []testkit.MailboxSeed
			}{
				{"NonselectableHolder", junkWire, "Indésirables", func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					return append(seeds, testkit.MailboxSeed{Name: "OldJunk", Attributes: []string{`\Junk`, `\Noselect`}})
				}},
				{"Nested", "Mail/" + junkWire, "Mail/Indésirables", func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					index := slices.IndexFunc(seeds, func(mailbox testkit.MailboxSeed) bool { return mailbox.Name == junkWire })
					seeds[index].Name = "Mail/" + junkWire
					return seeds
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					seeds := spamSeeds()
					seeds.Mailboxes = tc.mailboxes(seeds.Mailboxes)
					server, session := spamSession(t, seeds)
					before := server.Snapshot()

					requireOutcomes(t, callTool(t, session, "mark_spam", triageArgs([]uint32{101}, "")), []uint32{101}, "applied")
					want := wantMovedFrom(before, "INBOX", tc.junk, 101)
					requireOutcomes(t, callTool(t, session, "unmark_spam", spamArgs(tc.source, 7200, 401)), []uint32{401}, "applied")
					requireWrites(t, server, "UID MOVE", `UID MOVE 101 "`+tc.junk+`"`, `UID MOVE 401 INBOX`)
					requireState(t, server, wantMovedFrom(want, tc.junk, "INBOX", 401))
				})
			}

			// A Labels/ holder is never a destination, so it is never Junk
			// for mark_spam.
			t.Run("Label", func(t *testing.T) {
				seeds := spamSeeds()
				index := slices.IndexFunc(seeds.Mailboxes, func(mailbox testkit.MailboxSeed) bool { return mailbox.Name == junkWire })
				seeds.Mailboxes[index].Name = "Labels/Spam"
				server, session := spamSession(t, seeds)
				before := server.Snapshot()

				requireOutcomes(t, callTool(t, session, "mark_spam", triageArgs([]uint32{101, 102}, "")), []uint32{101, 102}, "refused:unsupported", "refused:unsupported")
				requireWrites(t, server, "UID MOVE")
				requireState(t, server, before)
			})

			// Each UID rechecks both roles on the writing session and keeps
			// the first resolved Junk mailbox: once the role moves, that UID
			// and every later one are refused.
			t.Run("Drift", func(t *testing.T) {
				for _, tc := range []struct {
					name    string
					args    map[string]any
					from    string
					to      string
					wire    string
					applied uint32
				}{
					{"mark_spam", triageArgs([]uint32{101, 102, 103}, ""), "INBOX", junkWire, junkMove, 101},
					{"unmark_spam", junkArgs(401, 402, 403), junkWire, "INBOX", "INBOX", 401},
				} {
					t.Run(tc.name, func(t *testing.T) {
						var server *testkit.Server
						var searches atomic.Int32
						seeds := spamSeeds()
						seeds.BeforeUIDSearch = func() {
							if searches.Add(1) == 2 {
								if err := server.SetMailboxAttributes(junkWire); err != nil {
									panic(err)
								}
								if err := server.SetMailboxAttributes("Spam", `\Junk`); err != nil {
									panic(err)
								}
							}
						}
						server, session := spamSession(t, seeds)
						before := server.Snapshot()

						uids := tc.args["uids"].([]uint32)
						requireOutcomes(t, callTool(t, session, tc.name, tc.args), uids, "applied", "refused:unsupported", "refused:unsupported")
						requireWrites(t, server, "UID MOVE", fmt.Sprintf("UID MOVE %d %s", tc.applied, tc.wire))
						want := wantMovedFrom(before, tc.from, tc.to, tc.applied)
						for index := range want {
							switch want[index].Name {
							case junkWire:
								want[index].Attributes = nil
							case "Spam":
								want[index].Attributes = []string{`\Junk`}
							}
						}
						requireState(t, server, want)
					})
				}
			})
		})

		// requireWrites fails on any STORE, COPY, EXPUNGE or DELETE, so this
		// also proves there is no fallback sequence.
		t.Run("NoMove", func(t *testing.T) {
			seeds := spamSeeds()
			seeds.Move = false
			server, session := spamSession(t, seeds)
			before := server.Snapshot()

			requireOutcomes(t, callTool(t, session, "mark_spam", triageArgs([]uint32{101, 102}, "")), []uint32{101, 102}, "refused:unsupported", "refused:unsupported")
			requireOutcomes(t, callTool(t, session, "unmark_spam", junkArgs(401, 402)), []uint32{401, 402}, "refused:unsupported", "refused:unsupported")
			requireWrites(t, server, "UID MOVE")
			requireState(t, server, before)
		})
	})

	t.Run("Unknown", func(t *testing.T) {
		// Bridge applies the MOVE and drops the connection before replying.
		t.Run("Dropped", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: spamSeeds()})
			session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID MOVE", UIDs: "103"})
			if err != nil {
				t.Fatal(err)
			}

			uids := []uint32{101, 103, 105}
			requireOutcomes(t, callTool(t, session, "mark_spam", triageArgs(uids, "")), uids, "applied", "unknown:unavailable", "not_attempted")
			waitFor(t, fault.Finished(), "lost MOVE reply")
			want := wantMovedFrom(before, "INBOX", junkWire, 101, 103)
			requireState(t, server, want)

			// The next call opens a fresh session and never replays 103.
			uids = []uint32{105}
			requireOutcomes(t, callTool(t, session, "mark_spam", triageArgs(uids, "")), uids, "applied")
			requireState(t, server, wantMovedFrom(want, "INBOX", junkWire, uids...))
			requireWrites(t, server, "UID MOVE",
				`UID MOVE 101 `+junkMove,
				`UID MOVE 103 `+junkMove,
				`UID MOVE 105 `+junkMove,
			)
		})

		// Bridge applies the MOVE and holds its reply past the request deadline.
		t.Run("HeldOpen", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: spamSeeds()})
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID MOVE", UIDs: "404", Hold: true})
			if err != nil {
				t.Fatal(err)
			}
			session := seenClient(t, timedEndpoint(t, adapter, true, nil, nil, authorizeSpamToken, 3*time.Second), "spam.test", "2026-07-28")

			uids := []uint32{402, 404, 406}
			requireOutcomes(t, callTool(t, session, "unmark_spam", junkArgs(uids...)), uids, "applied", "unknown:timed_out", "not_attempted")
			waitFor(t, fault.Finished(), "held MOVE connection closed")
			requireWrites(t, server, "UID MOVE", `UID MOVE 402 INBOX`, `UID MOVE 404 INBOX`)
			requireState(t, server, wantMovedFrom(before, junkWire, "INBOX", 402, 404))
		})
	})
}
