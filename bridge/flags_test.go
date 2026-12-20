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
	"math/big"
	"net"
	"reflect"
	"strings"
	"sync"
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

		states, err := adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{103, 999, 101, 104, 102})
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
		if _, err := adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{101}); err != nil {
			t.Fatalf("ObserveFlags before the generation changed: %v", err)
		}
		if err := server.ReplaceUIDValidity("INBOX", 7002); err != nil {
			t.Fatalf("ReplaceUIDValidity: %v", err)
		}
		fetchesBefore := countVerb(server, "UID FETCH")

		states, err := adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{101})
		if bridge.CodeOf(err) != bridge.CodeStaleMessageID || err.Error() != bridge.CodeStaleMessageID || states != nil {
			t.Fatalf("stale ObserveFlags = %+v, %v, want nil and code-only %q", states, err, bridge.CodeStaleMessageID)
		}
		if fetches := countVerb(server, "UID FETCH"); fetches != fetchesBefore {
			t.Fatalf("stale read sent %d UID FETCH commands, want none", fetches-fetchesBefore)
		}

		// The refusal is about the generation, not the mailbox.
		states, err = adapter.ObserveFlags(context.Background(), "INBOX", 7002, []uint32{101})
		if err != nil || !reflect.DeepEqual(states, []bridge.FlagState{{UID: 101, Present: true}}) {
			t.Fatalf("ObserveFlags under the new generation = %+v, %v", states, err)
		}
	})

	t.Run("EmptyFlagsIsObserved", func(t *testing.T) {
		peer := startScriptedFlagsPeer(t, `* 1 FETCH (UID 101 FLAGS ())`)
		states, err := peer.adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{101, 102})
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
			states, err := peer.adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{101, 102})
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
			states, err := peer.adapter.ObserveFlags(context.Background(), "INBOX", 7001, []uint32{101, 102})
			want := []bridge.FlagState{{UID: 101, Present: true}, {UID: 102}}
			if err != nil || !reflect.DeepEqual(states, want) {
				t.Fatalf("ObserveFlags = %+v, %v, want %+v", states, err, want)
			}
		})
	}
}

// startFlagsAdapter serves INBOX generation 7001 with one message per flag
// shape: none at all, \Seen, \Flagged among other flags, and both.
func startFlagsAdapter(t *testing.T) (*testkit.Server, *bridge.Adapter) {
	t.Helper()

	body := "From: Sender <sender@croton.test>\r\nSubject: Synthetic\r\n\r\nsynthetic\r\n"
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{{
		Name:        "INBOX",
		UIDValidity: 7001,
		Messages: []testkit.MessageSeed{
			{UID: 101, Body: body},
			{UID: 102, Flags: []string{`\Seen`}, Body: body},
			{UID: 103, Flags: []string{`\Answered`, `$Synthetic`, `\Flagged`}, Body: body},
			{UID: 104, Flags: []string{`\Flagged`, `\Seen`}, Body: body},
		},
	}}}})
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
	var connsMu sync.Mutex
	conns := map[net.Conn]struct{}{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			conns[conn] = struct{}{}
			connsMu.Unlock()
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
		connsMu.Lock()
		for conn := range conns {
			_ = conn.Close()
		}
		connsMu.Unlock()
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
