package mcpserver

import (
	"slices"
	"sync/atomic"
	"testing"

	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

func TestRemoteTrash(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		_, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		hints := listedTool(t, seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "organize.test", "2025-11-25"), "trash_mail").Annotations
		if hints.ReadOnlyHint || hints.DestructiveHint == nil || !*hints.DestructiveHint || hints.IdempotentHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("trash_mail annotations = %+v, want a destructive, non-idempotent closed-world write", hints)
		}

		// A bearer revoked after admission is refused at the MOVE dispatch.
		var revoked atomic.Bool
		access := func(token string) (owneroauth.BearerAccess, bool) {
			if revoked.Load() {
				return owneroauth.BearerAccess{}, false
			}
			return authorizeGroupToken(token)
		}
		seeds := triageSeeds()
		seeds.BeforeUIDSearch = func() { revoked.Store(true) }
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
		before := server.Snapshot()
		session := seenClient(t, seenEndpoint(t, adapter, true, nil, access), "organize.test", "2026-07-28")
		requireToolError(t, callTool(t, session, "trash_mail", triageArgs([]uint32{101, 103}, "")), errAccessDenied)
		requireWrites(t, server, "UID MOVE")
		requireState(t, server, before)
	})

	t.Run("Wire", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
		session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "organize.test", "2026-07-28")
		before := server.Snapshot()

		stale := triageArgs([]uint32{101}, "")
		stale["uidvalidity"] = 7002
		requireToolError(t, callTool(t, session, "trash_mail", stale), errStaleID)
		// The destination comes only from the \Trash attribute.
		for _, destination := range []string{"Corbeille", "Trash", "Folders/Existing"} {
			requireToolError(t, callTool(t, session, "trash_mail", triageArgs([]uint32{101}, destination)), errInvalidArgument)
		}
		requireWrites(t, server, "UID MOVE")
		requireState(t, server, before)

		uids := []uint32{103, 999, 101}
		requireOutcomes(t, callTool(t, session, "trash_mail", triageArgs(uids, "")), uids, "applied", "refused:not_found", "applied")
		requireState(t, server, wantMoved(before, "Corbeille", 103, 101))
		requireWrites(t, server, "UID MOVE", `UID MOVE 103 "Corbeille"`, `UID MOVE 101 "Corbeille"`)

		t.Run("Role", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				mailboxes func([]testkit.MailboxSeed) []testkit.MailboxSeed
			}{
				{"NameOnly", func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					seeds = slices.DeleteFunc(seeds, func(mailbox testkit.MailboxSeed) bool { return mailbox.Name == "Corbeille" })
					return append(seeds, testkit.MailboxSeed{Name: "Trash", UIDValidity: 8300})
				}},
				{"Ambiguous", func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					return append(seeds, testkit.MailboxSeed{Name: "Folders/Trash", UIDValidity: 8300, Attributes: []string{`\Trash`}})
				}},
				{"Nonselectable", func(seeds []testkit.MailboxSeed) []testkit.MailboxSeed {
					index := slices.IndexFunc(seeds, func(mailbox testkit.MailboxSeed) bool { return mailbox.Name == "Corbeille" })
					seeds[index].Attributes = []string{`\Trash`, `\Noselect`}
					return seeds
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					seeds := triageSeeds()
					seeds.Mailboxes = tc.mailboxes(seeds.Mailboxes)
					server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
					session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "organize.test", "2026-07-28")
					before := server.Snapshot()

					uids := []uint32{101, 103}
					requireOutcomes(t, callTool(t, session, "trash_mail", triageArgs(uids, "")), uids, "refused:unsupported", "refused:unsupported")
					requireWrites(t, server, "UID MOVE")
					requireState(t, server, before)
				})
			}
		})
	})

	// requireWrites fails on any STORE, COPY, EXPUNGE or DELETE, so these
	// cases also prove there is no fallback to a deleting sequence.
	t.Run("NoDelete", func(t *testing.T) {
		t.Run("NoMove", func(t *testing.T) {
			seeds := triageSeeds()
			seeds.Move = false
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: seeds})
			session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "organize.test", "2026-07-28")
			before := server.Snapshot()

			uids := []uint32{101, 103}
			requireOutcomes(t, callTool(t, session, "trash_mail", triageArgs(uids, "")), uids, "refused:unsupported", "refused:unsupported")
			requireWrites(t, server, "UID MOVE")
			requireState(t, server, before)
		})

		t.Run("Uncertain", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID MOVE", UIDs: "103"})
			if err != nil {
				t.Fatal(err)
			}
			session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "organize.test", "2026-07-28")

			uids := []uint32{101, 103, 105}
			requireOutcomes(t, callTool(t, session, "trash_mail", triageArgs(uids, "")), uids, "applied", "unknown:unavailable", "not_attempted")
			waitFor(t, fault.Finished(), "lost MOVE reply")
			requireWrites(t, server, "UID MOVE", `UID MOVE 101 "Corbeille"`, `UID MOVE 103 "Corbeille"`)
			requireState(t, server, wantMoved(before, "Corbeille", 101, 103))
		})
	})
}
