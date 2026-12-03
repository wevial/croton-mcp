package mcpserver

import (
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// restoreSeeds is triageSeeds with six messages in the localized,
// attribute-marked Trash mailbox Corbeille, plus an ordinary Folders/ folder
// that carries a system role.
func restoreSeeds() *testkit.StatefulOptions {
	seeds := triageSeeds()
	index := slices.IndexFunc(seeds.Mailboxes, func(mailbox testkit.MailboxSeed) bool { return mailbox.Name == "Corbeille" })
	seeds.Mailboxes[index].UIDValidity = 7100
	seeds.Mailboxes[index].Messages = trashedMessages()
	seeds.Mailboxes = append(seeds.Mailboxes, testkit.MailboxSeed{Name: "Folders/Outbox", UIDValidity: 8202, Attributes: []string{`\Sent`}})
	return seeds
}

func trashedMessages() []testkit.MessageSeed {
	var messages []testkit.MessageSeed
	for uid := uint32(301); uid <= 306; uid++ {
		messages = append(messages, testkit.MessageSeed{UID: uid, Flags: []string{`\Seen`}, Body: fmt.Sprintf("Subject: Trashed %d\r\n\r\ntrashed-%d\r\n", uid, uid)})
	}
	return messages
}

func restoreArgs(uids []uint32, destination string) map[string]any {
	return map[string]any{"mailbox": "Corbeille", "uidvalidity": 7100, "uids": uids, "destination": destination}
}

// requireRestoreHint checks that restore_from_trash is listed as a
// destructive, non-idempotent, closed-world write.
func requireRestoreHint(t *testing.T, session *mcp.ClientSession) {
	t.Helper()
	hints := listedTool(t, session, restoreFromTrashTool).Annotations
	if hints.ReadOnlyHint || hints.DestructiveHint == nil || !*hints.DestructiveHint || hints.IdempotentHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
		t.Fatalf("%s hints = %+v", restoreFromTrashTool, hints)
	}
}

func TestRestoreFromTrash(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		// Framed stdio under a loaded owner configuration and HTTP for an
		// organize grant both list and dispatch restore_from_trash.
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: restoreSeeds()})
		before := server.Snapshot()
		session := connectFramedStdio(t, adapter, `{"groups":["mail.organize"]}`)
		requireRestoreHint(t, session)
		requireOutcomes(t, callTool(t, session, "restore_from_trash", restoreArgs([]uint32{301}, "INBOX")), []uint32{301}, "applied")
		want := wantMovedFrom(before, "Corbeille", "INBOX", 301)

		session = seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "organize.test", "2025-11-25")
		requireRestoreHint(t, session)
		requireOutcomes(t, callTool(t, session, "restore_from_trash", restoreArgs([]uint32{302}, "Folders/Existing")), []uint32{302}, "applied")
		requireState(t, server, wantMovedFrom(want, "Corbeille", "Folders/Existing", 302))
	})

	t.Run("Wire", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: restoreSeeds()})
		session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "both.test", "2026-07-28")
		before := server.Snapshot()

		// A stale generation fails whole; a missing destination is invalid.
		stale := restoreArgs([]uint32{301}, "INBOX")
		stale["uidvalidity"] = 7001
		requireToolError(t, callTool(t, session, "restore_from_trash", stale), errStaleID)
		missing := restoreArgs([]uint32{301}, "INBOX")
		delete(missing, "destination")
		requireToolError(t, callTool(t, session, "restore_from_trash", missing), errInvalidArgument)

		// Only INBOX or an ordinary Folders/ folder is a destination: a
		// system-role root, a role-carrying folder, a nonselectable or absent
		// mailbox and Trash itself are refused for the whole batch.
		uids := []uint32{301, 302}
		for _, destination := range []string{"Archivage", "Corbeille", "Folders/Outbox", "Folders", "Folders/Missing", "Labels/Restored"} {
			requireOutcomes(t, callTool(t, session, "restore_from_trash", restoreArgs(uids, destination)), uids, "refused:unsupported", "refused:unsupported")
		}

		// The source must be the \Trash holder; INBOX is not.
		inbox := restoreArgs([]uint32{101}, "Folders/Existing")
		inbox["mailbox"], inbox["uidvalidity"] = "INBOX", 7001
		requireOutcomes(t, callTool(t, session, "restore_from_trash", inbox), []uint32{101}, "refused:unsupported")
		requireWrites(t, server, "UID MOVE")
		requireState(t, server, before)

		uids = []uint32{303, 999, 301}
		requireOutcomes(t, callTool(t, session, "restore_from_trash", restoreArgs(uids, "Folders/Existing")), uids, "applied", "refused:not_found", "applied")
		want := wantMovedFrom(before, "Corbeille", "Folders/Existing", 303, 301)
		requireState(t, server, want)
		uids = []uint32{302}
		requireOutcomes(t, callTool(t, session, "restore_from_trash", restoreArgs(uids, "inbox")), uids, "applied")
		requireState(t, server, wantMovedFrom(want, "Corbeille", "INBOX", uids...))
		requireWrites(t, server, "UID MOVE", `UID MOVE 303 "Folders/Existing"`, `UID MOVE 301 "Folders/Existing"`, `UID MOVE 302 INBOX`)

		t.Run("Role", func(t *testing.T) {
			for _, tc := range []struct {
				name, source string
				mailboxes    func([]testkit.MailboxSeed) []testkit.MailboxSeed
			}{
				// An English name without the attribute is never Trash,
				// whether or not another mailbox holds the role.
				{"Decoy", "Trash", func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					return append(seeds, testkit.MailboxSeed{Name: "Trash", UIDValidity: 7100, Messages: trashedMessages()})
				}},
				{"NameOnly", "Trash", func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					seeds = slices.DeleteFunc(seeds, func(mailbox testkit.MailboxSeed) bool { return mailbox.Name == "Corbeille" })
					return append(seeds, testkit.MailboxSeed{Name: "Trash", UIDValidity: 7100, Messages: trashedMessages()})
				}},
				{"Ambiguous", "Corbeille", func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					return append(seeds, testkit.MailboxSeed{Name: "Folders/Trash", UIDValidity: 8300, Attributes: []string{`\Trash`}})
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					seeds := restoreSeeds()
					seeds.Mailboxes = tc.mailboxes(seeds.Mailboxes)
					server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
					session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "organize.test", "2026-07-28")
					before := server.Snapshot()

					args := restoreArgs([]uint32{301, 302}, "INBOX")
					args["mailbox"] = tc.source
					requireOutcomes(t, callTool(t, session, "restore_from_trash", args), []uint32{301, 302}, "refused:unsupported", "refused:unsupported")
					requireWrites(t, server, "UID MOVE")
					requireState(t, server, before)
				})
			}

			// A nonselectable \Trash holder never makes the selectable one
			// ambiguous, and a nested holder is a source even though it is
			// never a move destination.
			for _, tc := range []struct {
				name, source string
				mailboxes    func([]testkit.MailboxSeed) []testkit.MailboxSeed
			}{
				{"NonselectableHolder", "Corbeille", func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					return append(seeds, testkit.MailboxSeed{Name: "OldTrash", Attributes: []string{`\Trash`, `\Noselect`}})
				}},
				{"Nested", "Mail/Deleted", func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					seeds = slices.DeleteFunc(seeds, func(mailbox testkit.MailboxSeed) bool { return mailbox.Name == "Corbeille" })
					return append(seeds, testkit.MailboxSeed{Name: "Mail/Deleted", UIDValidity: 7100, Attributes: []string{`\Trash`}, Messages: trashedMessages()})
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					seeds := restoreSeeds()
					seeds.Mailboxes = tc.mailboxes(seeds.Mailboxes)
					server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
					session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "organize.test", "2026-07-28")
					before := server.Snapshot()

					args := restoreArgs([]uint32{301}, "INBOX")
					args["mailbox"] = tc.source
					requireOutcomes(t, callTool(t, session, "restore_from_trash", args), []uint32{301}, "applied")
					requireWrites(t, server, "UID MOVE", `UID MOVE 301 INBOX`)
					requireState(t, server, wantMovedFrom(before, tc.source, "INBOX", 301))
				})
			}

			// Each UID rechecks the role on the writing session: once the
			// source loses \Trash, that UID and every later one are refused.
			t.Run("Withdrawn", func(t *testing.T) {
				var server *testkit.Server
				var searches atomic.Int32
				seeds := restoreSeeds()
				seeds.BeforeUIDSearch = func() {
					if searches.Add(1) == 2 {
						if err := server.SetMailboxAttributes("Corbeille"); err != nil {
							panic(err)
						}
					}
				}
				server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
				session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "organize.test", "2026-07-28")
				before := server.Snapshot()

				uids := []uint32{301, 302, 303}
				requireOutcomes(t, callTool(t, session, "restore_from_trash", restoreArgs(uids, "INBOX")), uids, "applied", "refused:unsupported", "refused:unsupported")
				requireWrites(t, server, "UID MOVE", `UID MOVE 301 INBOX`)
				want := wantMovedFrom(before, "Corbeille", "INBOX", 301)
				want[slices.IndexFunc(want, func(mailbox testkit.MailboxState) bool { return mailbox.Name == "Corbeille" })].Attributes = nil
				requireState(t, server, want)
			})
		})

		// requireWrites fails on any STORE, COPY, EXPUNGE or DELETE, so this
		// also proves there is no fallback sequence.
		t.Run("NoMove", func(t *testing.T) {
			seeds := restoreSeeds()
			seeds.Move = false
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "organize.test", "2026-07-28")
			before := server.Snapshot()

			uids := []uint32{301, 302}
			requireOutcomes(t, callTool(t, session, "restore_from_trash", restoreArgs(uids, "INBOX")), uids, "refused:unsupported", "refused:unsupported")
			requireWrites(t, server, "UID MOVE")
			requireState(t, server, before)
		})
	})

	t.Run("Unknown", func(t *testing.T) {
		// Bridge applies the MOVE and drops the connection before replying.
		t.Run("Dropped", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: restoreSeeds()})
			session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID MOVE", UIDs: "303"})
			if err != nil {
				t.Fatal(err)
			}

			uids := []uint32{301, 303, 305}
			requireOutcomes(t, callTool(t, session, "restore_from_trash", restoreArgs(uids, "Folders/Existing")), uids, "applied", "unknown:unavailable", "not_attempted")
			waitFor(t, fault.Finished(), "lost MOVE reply")
			want := wantMovedFrom(before, "Corbeille", "Folders/Existing", 301, 303)
			requireState(t, server, want)

			// The next call opens a fresh session and never replays 303.
			uids = []uint32{305}
			requireOutcomes(t, callTool(t, session, "restore_from_trash", restoreArgs(uids, "Folders/Existing")), uids, "applied")
			requireState(t, server, wantMovedFrom(want, "Corbeille", "Folders/Existing", uids...))
			requireWrites(t, server, "UID MOVE",
				`UID MOVE 301 "Folders/Existing"`,
				`UID MOVE 303 "Folders/Existing"`,
				`UID MOVE 305 "Folders/Existing"`,
			)
		})

		// Bridge applies the MOVE and holds its reply past the request deadline.
		t.Run("HeldOpen", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: restoreSeeds()})
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID MOVE", UIDs: "304", Hold: true})
			if err != nil {
				t.Fatal(err)
			}
			session := seenClient(t, timedEndpoint(t, adapter, true, nil, nil, authorizeGroupToken, 3*time.Second), "organize.test", "2026-07-28")

			uids := []uint32{302, 304, 306}
			requireOutcomes(t, callTool(t, session, "restore_from_trash", restoreArgs(uids, "INBOX")), uids, "applied", "unknown:timed_out", "not_attempted")
			waitFor(t, fault.Finished(), "held MOVE connection closed")
			requireWrites(t, server, "UID MOVE", `UID MOVE 302 INBOX`, `UID MOVE 304 INBOX`)
			requireState(t, server, wantMovedFrom(before, "Corbeille", "INBOX", 302, 304))
		})
	})
}
