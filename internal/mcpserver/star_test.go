package mcpserver

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/config"
	"github.com/wevial/croton-mcp/internal/stdioframe"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// starSeeds is triageSeeds with odd INBOX UIDs unflagged and unread, even ones
// flagged and read, and every message carrying \Answered and a keyword that
// no star write may touch.
func starSeeds() *testkit.StatefulOptions {
	seeds := triageSeeds()
	for index := range seeds.Mailboxes[0].Messages {
		message := &seeds.Mailboxes[0].Messages[index]
		message.Flags = []string{`\Answered`, `$Synthetic`}
		if message.UID%2 == 0 {
			message.Flags = append(message.Flags, `\Flagged`, `\Seen`)
		}
	}
	return seeds
}

// requireStarHints checks that both star writers are marked as idempotent,
// non-destructive, closed-world writes.
func requireStarHints(t *testing.T, session *mcp.ClientSession) {
	t.Helper()
	for _, name := range starTools {
		hints := listedTool(t, session, name).Annotations
		if hints.ReadOnlyHint || hints.DestructiveHint == nil || *hints.DestructiveHint || !hints.IdempotentHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("%s hints = %+v", name, hints)
		}
	}
}

// connectFramedStdio serves adapter over the stdio frame transport with the
// writes section loaded from an owner configuration file, as startup does.
func connectFramedStdio(t *testing.T, adapter *bridge.Adapter, writes string) *mcp.ClientSession {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "croton.json")
	if err := os.WriteFile(path, []byte(`{"imap":{},"writes":`+writes+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	server := New(Options{Mail: adapter, Triage: adapter, Writes: loaded.Writes.On(), WriteGroups: loaded.Writes.Groups})
	local, remote := net.Pipe()
	serverSession, err := server.sdk.Connect(t.Context(), stdioframe.NewTransport(local, local), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serverSession.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "client.test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.IOTransport{Reader: remote, Writer: remote}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func TestStarMail(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		// Framed stdio under a loaded owner configuration and HTTP for an
		// organize grant both list and dispatch the star writers.
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		before := server.Snapshot()
		session := connectFramedStdio(t, adapter, `{"groups":["mail.organize"]}`)
		requireStarHints(t, session)
		requireOutcomes(t, callTool(t, session, "star_mail", triageArgs([]uint32{101}, "")), []uint32{101}, "applied")
		session = seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "organize.test", "2025-11-25")
		requireStarHints(t, session)
		requireOutcomes(t, callTool(t, session, "star_mail", triageArgs([]uint32{103}, "")), []uint32{103}, "applied")
		requireState(t, server, wantFlag(before, `\Flagged`, true, 101, 103))
	})

	t.Run("Wire", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
		session := seenClient(t, seenEndpoint(t, adapter, true, nil, authorizeGroupToken), "both.test", "2026-07-28")
		before := server.Snapshot()

		// A stale generation or an absent UID sends no STORE.
		stale := triageArgs([]uint32{101}, "")
		stale["uidvalidity"] = 7002
		requireToolError(t, callTool(t, session, "star_mail", stale), errStaleID)
		absent := []uint32{999}
		requireOutcomes(t, callTool(t, session, "unstar_mail", triageArgs(absent, "")), absent, "refused:not_found")
		requireWrites(t, server, "UID STORE")
		requireState(t, server, before)

		// Only \Flagged changes; \Seen, \Answered and the keyword stay.
		uids := []uint32{103, 999, 101}
		requireOutcomes(t, callTool(t, session, "star_mail", triageArgs(uids, "")), uids, "applied", "refused:not_found", "applied")
		want := wantFlag(before, `\Flagged`, true, 103, 101)
		requireState(t, server, want)
		uids = []uint32{102, 104}
		requireOutcomes(t, callTool(t, session, "unstar_mail", triageArgs(uids, "")), uids, "applied", "applied")
		want = wantFlag(want, `\Flagged`, false, uids...)
		requireState(t, server, want)

		requireWrites(t, server, "UID STORE",
			`UID STORE 103 +FLAGS.SILENT (\Flagged)`,
			`UID STORE 101 +FLAGS.SILENT (\Flagged)`,
			`UID STORE 102 -FLAGS.SILENT (\Flagged)`,
			`UID STORE 104 -FLAGS.SILENT (\Flagged)`,
		)
	})

	t.Run("Unknown", func(t *testing.T) {
		// Bridge applies the STORE and drops the connection before replying.
		t.Run("Dropped", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
			session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Writes: true})
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID STORE", UIDs: "105"})
			if err != nil {
				t.Fatal(err)
			}

			uids := []uint32{101, 105, 107}
			requireOutcomes(t, callTool(t, session, "star_mail", triageArgs(uids, "")), uids, "applied", "unknown:unavailable", "not_attempted")
			waitFor(t, fault.Finished(), "lost STORE reply")
			want := wantFlag(before, `\Flagged`, true, 101, 105)
			requireState(t, server, want)

			// The next call opens a fresh session and never replays 105.
			uids = []uint32{102}
			requireOutcomes(t, callTool(t, session, "unstar_mail", triageArgs(uids, "")), uids, "applied")
			requireState(t, server, wantFlag(want, `\Flagged`, false, uids...))
			requireWrites(t, server, "UID STORE",
				`UID STORE 101 +FLAGS.SILENT (\Flagged)`,
				`UID STORE 105 +FLAGS.SILENT (\Flagged)`,
				`UID STORE 102 -FLAGS.SILENT (\Flagged)`,
			)
		})

		// Bridge applies the STORE and holds its reply past the request deadline.
		t.Run("HeldOpen", func(t *testing.T) {
			server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: starSeeds()})
			before := server.Snapshot()
			fault, err := server.InjectFault(testkit.MutationFault{Command: "UID STORE", UIDs: "104", Hold: true})
			if err != nil {
				t.Fatal(err)
			}
			session := seenClient(t, timedEndpoint(t, adapter, true, nil, nil, authorizeGroupToken, 3*time.Second), "organize.test", "2026-07-28")

			uids := []uint32{102, 104, 106}
			requireOutcomes(t, callTool(t, session, "unstar_mail", triageArgs(uids, "")), uids, "applied", "unknown:timed_out", "not_attempted")
			waitFor(t, fault.Finished(), "held STORE connection closed")
			requireWrites(t, server, "UID STORE", `UID STORE 102 -FLAGS.SILENT (\Flagged)`, `UID STORE 104 -FLAGS.SILENT (\Flagged)`)
			requireState(t, server, wantFlag(before, `\Flagged`, false, 102, 104))
		})
	})
}
