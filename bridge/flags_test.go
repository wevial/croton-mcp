package bridge_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// TestCleanupPreviewWire pins ObserveFlags to the flag state the server
// actually returned for one mailbox generation: a changed UIDVALIDITY or a
// malformed FETCH row refuses the whole read rather than guessing.
func TestCleanupPreviewWire(t *testing.T) {
	t.Run("Observed", func(t *testing.T) {
		server, adapter := startFlagsAdapter(t)
		before := server.Snapshot()

		states, _, err := adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{103, 999, 101, 104, 102})
		want := []bridge.FlagState{
			{UID: 103, Present: true, Flagged: true},
			{UID: 999},
			{UID: 101, Present: true},
			{UID: 104, Present: true, Seen: true, Flagged: true},
			{UID: 102, Present: true, Seen: true},
		}
		if err != nil || !reflect.DeepEqual(states, want) {
			t.Fatalf("ObserveFlags = %+v, %v, want %+v", states, err, want)
		}
		if after := server.Snapshot(); !reflect.DeepEqual(after, before) {
			t.Fatalf("snapshot changed by a flag read:\nbefore %+v\nafter  %+v", before, after)
		}

		fetches := 0
		for _, command := range server.Commands() {
			parsed := testkit.ParseTranscriptCommand(command)
			if !command.TLS {
				t.Fatalf("command %q sent outside TLS", parsed.Verb)
			}
			switch parsed.Verb {
			case "CAPABILITY", "LOGIN", "NOOP", "EXAMINE", "LOGOUT":
			case "UID FETCH":
				fetches++
				upper := strings.ToUpper(command.Raw)
				if !strings.Contains(upper, "FLAGS") || strings.Contains(upper, "BODY") || strings.Contains(upper, "ENVELOPE") || strings.Contains(upper, "RFC822") {
					t.Fatalf("UID FETCH %q is not a UID and FLAGS only read", command.Raw)
				}
			default:
				t.Fatalf("flag read sent %s, want only login, EXAMINE and UID FETCH", parsed.Verb)
			}
		}
		if fetches != 1 {
			t.Fatalf("flag read sent %d UID FETCH commands, want 1", fetches)
		}
	})

	t.Run("StaleGeneration", func(t *testing.T) {
		server, adapter := startFlagsAdapter(t)
		if _, _, err := adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{101}); err != nil {
			t.Fatalf("ObserveFlags before the generation changed: %v", err)
		}
		if err := server.ReplaceUIDValidity("INBOX", 7002); err != nil {
			t.Fatalf("ReplaceUIDValidity: %v", err)
		}
		fetchesBefore := countVerb(server, "UID FETCH")

		states, _, err := adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{101})
		if bridge.CodeOf(err) != bridge.CodeStaleMessageID || err.Error() != bridge.CodeStaleMessageID || states != nil {
			t.Fatalf("stale ObserveFlags = %+v, %v, want nil and code-only %q", states, err, bridge.CodeStaleMessageID)
		}
		if fetches := countVerb(server, "UID FETCH"); fetches != fetchesBefore {
			t.Fatalf("stale read sent %d UID FETCH commands, want none", fetches-fetchesBefore)
		}

		// The refusal is about the generation, not the mailbox.
		states, _, err = adapter.ObserveFlags(context.Background(), "INBOX", 7002, []uint32{101})
		if err != nil || !reflect.DeepEqual(states, []bridge.FlagState{{UID: 101, Present: true}}) {
			t.Fatalf("ObserveFlags under the new generation = %+v, %v", states, err)
		}
	})

	t.Run("EmptyFlagsIsObserved", func(t *testing.T) {
		peer := startScriptedFlagsPeer(t, `* 1 FETCH (UID 101 FLAGS ())`)
		states, _, err := peer.adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{101, 102})
		want := []bridge.FlagState{{UID: 101, Present: true}, {UID: 102}}
		if err != nil || !reflect.DeepEqual(states, want) {
			t.Fatalf("ObserveFlags = %+v, %v, want %+v", states, err, want)
		}
		if got := peer.fetches(); len(got) != 1 || !strings.HasSuffix(got[0], "(UID FLAGS)") {
			t.Fatalf("scripted peer saw UID FETCH %q, want one (UID FLAGS) request", got)
		}
	})

	refused := []struct {
		name  string
		lines []string
	}{
		{"MissingFlags", []string{`* 1 FETCH (UID 101)`}},
		{"DuplicatedFlags", []string{`* 1 FETCH (UID 101 FLAGS (\Seen) FLAGS (\Seen))`}},
		{"DuplicatedUID", []string{`* 1 FETCH (UID 101 UID 101 FLAGS ())`}},
		{"ExtraItem", []string{`* 1 FETCH (UID 101 FLAGS () RFC822.SIZE 10)`}},
	}
	for _, test := range refused {
		t.Run(test.name, func(t *testing.T) {
			peer := startScriptedFlagsPeer(t, test.lines...)
			states, _, err := peer.adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{101, 102})
			if bridge.CodeOf(err) != bridge.CodeIMAPProtocol || err.Error() != bridge.CodeIMAPProtocol || states != nil {
				t.Fatalf("ObserveFlags = %+v, %v, want nil and code-only %q", states, err, bridge.CodeIMAPProtocol)
			}
			if got := peer.fetches(); len(got) != 1 {
				t.Fatalf("scripted peer saw UID FETCH %q, want exactly one", got)
			}
		})
	}

	// A row the command does not claim, for another UID, a UID already
	// delivered or no UID at all, is unilateral data, such as another
	// client's flag change: it is discarded, neither reported nor failing the
	// read. Each UID reports its first row; the read is not atomic.
	discarded := []struct {
		name  string
		lines []string
	}{
		{"UnrequestedUIDDiscarded", []string{`* 1 FETCH (UID 101 FLAGS ())`, `* 2 FETCH (UID 105 FLAGS ())`}},
		{"RepeatedRowDiscarded", []string{`* 1 FETCH (UID 101 FLAGS ())`, `* 1 FETCH (UID 101 FLAGS (\Seen))`}},
		{"MissingUIDDiscarded", []string{`* 1 FETCH (UID 101 FLAGS ())`, `* 2 FETCH (FLAGS (\Seen))`}},
	}
	for _, test := range discarded {
		t.Run(test.name, func(t *testing.T) {
			peer := startScriptedFlagsPeer(t, test.lines...)
			states, _, err := peer.adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{101, 102})
			want := []bridge.FlagState{{UID: 101, Present: true}, {UID: 102}}
			if err != nil || !reflect.DeepEqual(states, want) {
				t.Fatalf("ObserveFlags = %+v, %v, want %+v", states, err, want)
			}
		})
	}
}

// TestCleanupBinding pins ApplySeen and ApplyFlagged to the login generation
// and mailbox generation the preview observed: a changed login, even over
// the same mailbox and UIDs, or a changed UIDVALIDITY refuses the whole
// request before any STORE.
func TestCleanupBinding(t *testing.T) {
	ctx := context.Background()
	uids := []uint32{101, 103}

	t.Run("ChangedLogin", func(t *testing.T) {
		server, _ := startFlagsAdapter(t)
		account := filepath.Join(t.TempDir(), "login")
		switchLogin := func(login string) {
			t.Helper()
			if err := os.WriteFile(account, []byte(login), 0o600); err != nil {
				t.Fatalf("write login file: %v", err)
			}
		}
		switchLogin("owner-a@croton.test")
		config := fakeServerConfig(t, server.Addr(), bridge.TLSModeImplicit, bridge.TLSConfig{SPKISHA256: server.SPKISHA256()})
		config.IMAP.CredentialCommand = credentialHelper(t, "login-file", account)
		adapter, err := bridge.NewAdapter(config)
		if err != nil {
			t.Fatalf("NewAdapter: %v", err)
		}
		t.Cleanup(func() { _ = adapter.Close() })

		_, observed, err := adapter.ObserveFlags(ctx, "INBOX", 7001, uids)
		if err != nil {
			t.Fatalf("ObserveFlags under the first login: %v", err)
		}
		// The next read loses its session and replays on a fresh one, which
		// logs in as another login holding the same mailbox and UIDs.
		switchLogin("owner-b@croton.test")
		if _, err := server.InjectFault(testkit.MutationFault{Command: "EXAMINE"}); err != nil {
			t.Fatalf("InjectFault: %v", err)
		}
		_, current, err := adapter.ObserveFlags(ctx, "INBOX", 7001, uids)
		if err != nil || current == observed {
			t.Fatalf("ObserveFlags under the second login = generation %d, %v; want one other than %d", current, err, observed)
		}
		before := server.Snapshot()
		mark := len(server.Commands())

		seen, err := adapter.ApplySeen(ctx, observed, "INBOX", 7001, uids, true)
		if bridge.CodeOf(err) != bridge.CodeStaleMessageID || seen != nil {
			t.Fatalf("ApplySeen under the old login = %+v, %v, want nil and %q", seen, err, bridge.CodeStaleMessageID)
		}
		flagged, err := adapter.ApplyFlagged(ctx, observed, "INBOX", 7001, uids, false)
		if bridge.CodeOf(err) != bridge.CodeStaleMessageID || flagged != nil {
			t.Fatalf("ApplyFlagged under the old login = %+v, %v, want nil and %q", flagged, err, bridge.CodeStaleMessageID)
		}
		if sent := server.Commands()[mark:]; len(sent) != 0 {
			t.Fatalf("refused applies sent %d commands, want none", len(sent))
		}
		if after := server.Snapshot(); !reflect.DeepEqual(after, before) {
			t.Fatalf("snapshot changed by refused applies:\nbefore %+v\nafter  %+v", before, after)
		}

		// The refusal is about the login: the current generation applies.
		results, err := adapter.ApplySeen(ctx, current, "INBOX", 7001, []uint32{101}, true)
		if err != nil || !reflect.DeepEqual(results, []bridge.TriageResult{{UID: 101, Outcome: bridge.OutcomeApplied}}) {
			t.Fatalf("ApplySeen under the current login = %+v, %v", results, err)
		}
	})

	t.Run("StaleGeneration", func(t *testing.T) {
		server, adapter := startFlagsAdapter(t)
		_, generation, err := adapter.ObserveFlags(ctx, "INBOX", 7001, uids)
		if err != nil {
			t.Fatalf("ObserveFlags: %v", err)
		}
		if err := server.ReplaceUIDValidity("INBOX", 7002); err != nil {
			t.Fatalf("ReplaceUIDValidity: %v", err)
		}
		before := server.Snapshot()
		mark := len(server.Commands())

		seen, err := adapter.ApplySeen(ctx, generation, "INBOX", 7001, uids, true)
		if bridge.CodeOf(err) != bridge.CodeStaleMessageID || seen != nil {
			t.Fatalf("stale ApplySeen = %+v, %v, want nil and %q", seen, err, bridge.CodeStaleMessageID)
		}
		flagged, err := adapter.ApplyFlagged(ctx, generation, "INBOX", 7001, uids, false)
		if bridge.CodeOf(err) != bridge.CodeStaleMessageID || flagged != nil {
			t.Fatalf("stale ApplyFlagged = %+v, %v, want nil and %q", flagged, err, bridge.CodeStaleMessageID)
		}
		// Only the SELECT that found the new generation reached the wire.
		for _, sent := range wireSince(server, mark) {
			if !strings.HasPrefix(sent, "SELECT ") {
				t.Fatalf("stale apply sent %q, want only SELECT", sent)
			}
		}
		if after := server.Snapshot(); !reflect.DeepEqual(after, before) {
			t.Fatalf("snapshot changed by stale applies:\nbefore %+v\nafter  %+v", before, after)
		}
	})
}

// TestCleanupReceipt pins the ordered receipt of ApplySeen and ApplyFlagged.
// A UID is applied only after its STORE completed OK, a settling NOOP and a
// reread observed the target; one already there is no_op and one gone is
// refused, neither written. Any other ending is unknown: the session is
// dropped, the STORE never replayed and every later UID not_attempted.
func TestCleanupReceipt(t *testing.T) {
	ctx := context.Background()
	type apply func(*bridge.Adapter, uint64, []uint32) ([]bridge.TriageResult, error)
	seen := func(target bool) apply {
		return func(adapter *bridge.Adapter, generation uint64, uids []uint32) ([]bridge.TriageResult, error) {
			return adapter.ApplySeen(ctx, generation, "INBOX", 7001, uids, target)
		}
	}
	flagged := func(target bool) apply {
		return func(adapter *bridge.Adapter, generation uint64, uids []uint32) ([]bridge.TriageResult, error) {
			return adapter.ApplyFlagged(ctx, generation, "INBOX", 7001, uids, target)
		}
	}
	applied := func(uid uint32) bridge.TriageResult {
		return bridge.TriageResult{UID: uid, Outcome: bridge.OutcomeApplied}
	}
	noOp := func(uid uint32) bridge.TriageResult {
		return bridge.TriageResult{UID: uid, Outcome: bridge.OutcomeNoOp}
	}
	notAttempted := func(uid uint32) bridge.TriageResult {
		return bridge.TriageResult{UID: uid, Outcome: bridge.OutcomeNotAttempted}
	}
	missing := bridge.TriageResult{UID: 999, Outcome: bridge.OutcomeRefused, Code: bridge.CodeMessageNotFound}
	observe := func(t *testing.T, adapter *bridge.Adapter) uint64 {
		t.Helper()
		_, generation, err := adapter.ObserveFlags(ctx, "INBOX", 7001, []uint32{101})
		if err != nil {
			t.Fatalf("ObserveFlags: %v", err)
		}
		return generation
	}

	deltas := []struct {
		name  string
		apply apply
		flag  string
		set   bool
		uids  []uint32
		fetch string // the revalidating read's UID set as the client sends it
		want  []bridge.TriageResult
	}{
		{"Read", seen(true), `\Seen`, true, []uint32{101, 999, 102, 103}, "101:103,999", []bridge.TriageResult{applied(101), missing, noOp(102), applied(103)}},
		{"Unread", seen(false), `\Seen`, false, []uint32{102, 999, 101, 104}, "101:102,104,999", []bridge.TriageResult{applied(102), missing, noOp(101), applied(104)}},
		{"Star", flagged(true), `\Flagged`, true, []uint32{101, 999, 103, 102}, "101:103,999", []bridge.TriageResult{applied(101), missing, noOp(103), applied(102)}},
		{"Unstar", flagged(false), `\Flagged`, false, []uint32{103, 999, 101, 104}, "101,103:104,999", []bridge.TriageResult{applied(103), missing, noOp(101), applied(104)}},
	}
	for _, delta := range deltas {
		t.Run(delta.name, func(t *testing.T) {
			server, adapter := startFlagsAdapter(t)
			generation := observe(t, adapter)
			want := server.Snapshot()
			mark := len(server.Commands())

			results, err := delta.apply(adapter, generation, delta.uids)
			if err != nil || !reflect.DeepEqual(results, delta.want) {
				t.Fatalf("apply = %+v, %v, want %+v", results, err, delta.want)
			}

			// One revalidating read of every UID on the selected source, then
			// per written UID one STORE of the target flag alone, a settling
			// NOOP and a reread of that UID.
			sign := "-"
			if delta.set {
				sign = "+"
			}
			wire := []string{"SELECT INBOX", "UID FETCH " + delta.fetch + " (UID FLAGS)"}
			for _, result := range delta.want {
				if result.Outcome != bridge.OutcomeApplied {
					continue
				}
				wire = append(wire, fmt.Sprintf("UID STORE %d %sFLAGS.SILENT (%s)", result.UID, sign, delta.flag), "NOOP", fmt.Sprintf("UID FETCH %d (UID FLAGS)", result.UID))
				for index, message := range want[0].Messages {
					if message.UID != result.UID {
						continue
					}
					if delta.set {
						want[0].Messages[index].Flags = append(message.Flags, delta.flag)
					} else {
						// Snapshot copies an emptied flag list as nil.
						want[0].Messages[index].Flags = append([]string(nil), slices.DeleteFunc(message.Flags, func(flag string) bool { return flag == delta.flag })...)
					}
				}
			}
			if sent := wireSince(server, mark); !slices.Equal(sent, wire) {
				t.Fatalf("apply sent\n%q\nwant\n%q", sent, wire)
			}
			if after := server.Snapshot(); !reflect.DeepEqual(after, want) {
				t.Fatalf("snapshot after apply:\ngot  %+v\nwant %+v", after, want)
			}
		})
	}

	// Marking 101, 103, 104, 102 and 999 read: 101 applies, 103 ends
	// uncertain, and 104, which still needs the change, is not attempted.
	uncertain := []struct {
		name   string
		fault  testkit.MutationFault
		reread func(*testkit.Server) error // changes 103 before its reread
		code   string
		after  bridge.FlagState // 103 as the next read observes it
	}{
		{"LostReply", testkit.MutationFault{Command: "UID STORE", UIDs: "103"}, nil, bridge.CodeBridgeUnreachable, bridge.FlagState{UID: 103, Present: true, Seen: true, Flagged: true}},
		{"NegativeCompletionApplied", testkit.MutationFault{Command: "UID STORE", UIDs: "103", No: true}, nil, bridge.CodeIMAPCommand, bridge.FlagState{UID: 103, Present: true, Seen: true, Flagged: true}},
		{"NegativeCompletionRefused", testkit.MutationFault{Command: "UID STORE", UIDs: "103", Refuse: true}, nil, bridge.CodeIMAPCommand, bridge.FlagState{UID: 103, Present: true, Flagged: true}},
		{"MissingPostState", testkit.MutationFault{}, func(server *testkit.Server) error { return server.RemoveMessage("INBOX", 103) }, bridge.CodeIMAPProtocol, bridge.FlagState{UID: 103}},
		{"OtherPostState", testkit.MutationFault{}, func(server *testkit.Server) error { return server.SetMessageFlag("INBOX", 103, `\Seen`, false) }, bridge.CodeIMAPProtocol, bridge.FlagState{UID: 103, Present: true, Flagged: true}},
	}
	for _, test := range uncertain {
		t.Run(test.name, func(t *testing.T) {
			// The third UID FETCH of the apply is the reread of 103.
			var fetches atomic.Int32
			var fixture atomic.Pointer[testkit.Server]
			server, adapter := startFlagsAdapter(t, func() {
				if fetches.Add(-1) == 0 && test.reread != nil {
					if err := test.reread(fixture.Load()); err != nil {
						t.Errorf("change 103 before its reread: %v", err)
					}
				}
			})
			fixture.Store(server)
			if err := server.SetMessageFlag("INBOX", 104, `\Seen`, false); err != nil {
				t.Fatalf("SetMessageFlag: %v", err)
			}
			generation := observe(t, adapter)
			if test.fault.Command != "" {
				if _, err := server.InjectFault(test.fault); err != nil {
					t.Fatalf("InjectFault: %v", err)
				}
			}
			fetches.Store(3)

			results, err := seen(true)(adapter, generation, []uint32{101, 103, 104, 102, 999})
			want := []bridge.TriageResult{applied(101), {UID: 103, Outcome: bridge.OutcomeUnknown, Code: test.code}, notAttempted(104), notAttempted(102), notAttempted(999)}
			if err != nil || !reflect.DeepEqual(results, want) {
				t.Fatalf("apply = %+v, %v, want %+v", results, err, want)
			}
			logins := countVerb(server, "LOGIN")

			// The next call logs in on a fresh session, and the uncertain STORE
			// is never sent again.
			states, _, err := adapter.ObserveFlags(ctx, "INBOX", 7001, []uint32{103, 104})
			wantStates := []bridge.FlagState{test.after, {UID: 104, Present: true, Flagged: true}}
			if err != nil || !reflect.DeepEqual(states, wantStates) {
				t.Fatalf("ObserveFlags after the uncertain STORE = %+v, %v, want %+v", states, err, wantStates)
			}
			if again := countVerb(server, "LOGIN"); again != logins+1 {
				t.Fatalf("next call sent %d LOGIN commands, want 1 on a fresh session", again-logins)
			}
			var stores []string
			for _, command := range server.Commands() {
				if testkit.ParseTranscriptCommand(command).Verb == "UID STORE" {
					_, sent, _ := strings.Cut(command.Raw, " ")
					stores = append(stores, sent)
				}
			}
			if wantStores := []string{`UID STORE 101 +FLAGS.SILENT (\Seen)`, `UID STORE 103 +FLAGS.SILENT (\Seen)`}; !slices.Equal(stores, wantStores) {
				t.Fatalf("STOREs sent %q, want %q", stores, wantStores)
			}
		})
	}
}

// startFlagsAdapter serves INBOX generation 7001 with one message per flag
// shape: none at all, \Seen, \Flagged among other flags, and both. A
// beforeFetch hook runs before the fixture answers each UID FETCH.
func startFlagsAdapter(t *testing.T, beforeFetch ...func()) (*testkit.Server, *bridge.Adapter) {
	t.Helper()

	body := "From: Sender <sender@croton.test>\r\nSubject: Synthetic\r\n\r\nsynthetic\r\n"
	options := &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{{
		Name:        "INBOX",
		UIDValidity: 7001,
		Messages: []testkit.MessageSeed{
			{UID: 101, Body: body},
			{UID: 102, Flags: []string{`\Seen`}, Body: body},
			{UID: 103, Flags: []string{`\Answered`, `$Synthetic`, `\Flagged`}, Body: body},
			{UID: 104, Flags: []string{`\Flagged`, `\Seen`}, Body: body},
		},
	}}}
	if len(beforeFetch) > 0 {
		options.BeforeUIDFetch = beforeFetch[0]
	}
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: options})
	if err != nil {
		t.Fatalf("start fake server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })

	adapter, err := bridge.NewAdapter(fakeServerConfig(t, server.Addr(), bridge.TLSModeImplicit, bridge.TLSConfig{SPKISHA256: server.SPKISHA256()}))
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	t.Cleanup(func() { _ = adapter.Close() })

	return server, adapter
}

func countVerb(server *testkit.Server, verb string) int {
	count := 0
	for _, command := range server.Commands() {
		if testkit.ParseTranscriptCommand(command).Verb == verb {
			count++
		}
	}
	return count
}

// wireSince returns each command after the first mark, without its tag,
// leaving out CAPABILITY and LOGIN, whose arguments carry credentials.
func wireSince(server *testkit.Server, mark int) []string {
	var sent []string
	for _, command := range server.Commands()[mark:] {
		switch testkit.ParseTranscriptCommand(command).Verb {
		case "CAPABILITY", "LOGIN":
			continue
		}
		_, raw, _ := strings.Cut(command.Raw, " ")
		sent = append(sent, raw)
	}
	return sent
}

// scriptedFlagsPeer is a minimal loopback TLS IMAP peer that answers login,
// EXAMINE of generation 7001 and every UID FETCH with fixed untagged lines,
// so a test can send FETCH rows the stateful server never would.
type scriptedFlagsPeer struct {
	adapter *bridge.Adapter

	mu       sync.Mutex
	received []string
}

func (peer *scriptedFlagsPeer) fetches() []string {
	peer.mu.Lock()
	defer peer.mu.Unlock()

	var fetches []string
	for _, command := range peer.received {
		if strings.HasPrefix(strings.ToUpper(command), "UID FETCH ") {
			fetches = append(fetches, command)
		}
	}
	return fetches
}

func startScriptedFlagsPeer(t *testing.T, fetchLines ...string) *scriptedFlagsPeer {
	t.Helper()

	certificate, pin := selfSignedLoopbackCertificate(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	peer := &scriptedFlagsPeer{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				peer.serve(conn, fetchLines)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		wg.Wait()
	})

	adapter, err := bridge.NewAdapter(fakeServerConfig(t, listener.Addr().String(), bridge.TLSModeImplicit, bridge.TLSConfig{SPKISHA256: pin}))
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	t.Cleanup(func() { _ = adapter.Close() })
	peer.adapter = adapter

	return peer
}

func (peer *scriptedFlagsPeer) serve(conn net.Conn, fetchLines []string) {
	writer := bufio.NewWriter(conn)
	send := func(lines ...string) bool {
		for _, line := range lines {
			_, _ = writer.WriteString(line + "\r\n")
		}
		return writer.Flush() == nil
	}

	if !send(`* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready`) {
		return
	}
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		tag, command, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
		verb, _, _ := strings.Cut(strings.ToUpper(command), " ")
		if verb == "LOGIN" {
			command = "LOGIN" // Keep even synthetic credentials out of the record.
		}
		peer.mu.Lock()
		peer.received = append(peer.received, command)
		peer.mu.Unlock()

		var reply []string
		switch {
		case verb == "CAPABILITY":
			reply = []string{`* CAPABILITY IMAP4rev1 AUTH=PLAIN`, tag + ` OK CAPABILITY completed`}
		case verb == "LOGIN" || verb == "NOOP":
			reply = []string{tag + ` OK completed`}
		case verb == "EXAMINE":
			reply = []string{`* 3 EXISTS`, `* OK [UIDVALIDITY 7001] x`, `* OK [UIDNEXT 200] x`, tag + ` OK [READ-ONLY] EXAMINE completed`}
		case strings.HasPrefix(strings.ToUpper(command), "UID FETCH "):
			reply = append(append(reply, fetchLines...), tag+` OK FETCH completed`)
		case verb == "LOGOUT":
			send(`* BYE logging out`, tag+` OK LOGOUT completed`)
			return
		default:
			reply = []string{tag + ` BAD unexpected command`}
		}
		if !send(reply...) {
			return
		}
	}
}

// selfSignedLoopbackCertificate returns a fresh ECDSA leaf for 127.0.0.1 and
// its lowercase hexadecimal SPKI SHA-256 pin.
func selfSignedLoopbackCertificate(t *testing.T) (tls.Certificate, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "croton-flags.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, hex.EncodeToString(pin[:])
}
