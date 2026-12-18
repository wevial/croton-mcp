package bridge

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/internal/testkit"
)

// fixtureBarrier holds the first len(gates) fixture commands it guards, each
// on its own gate, and reports every arrival in order. Register openAll for
// cleanup after the adapter, so a failed test never leaves a command held.
type fixtureBarrier struct {
	arrived chan int
	gates   []chan struct{}
	opened  []sync.Once

	mu    sync.Mutex
	count int
}

func newFixtureBarrier(held int) *fixtureBarrier {
	barrier := &fixtureBarrier{arrived: make(chan int, 64), opened: make([]sync.Once, held)}
	for range held {
		barrier.gates = append(barrier.gates, make(chan struct{}))
	}
	return barrier
}

func (barrier *fixtureBarrier) open(index int) {
	barrier.opened[index].Do(func() { close(barrier.gates[index]) })
}

func (barrier *fixtureBarrier) openAll() {
	for index := range barrier.gates {
		barrier.open(index)
	}
}

func (barrier *fixtureBarrier) before() {
	barrier.mu.Lock()
	index := barrier.count
	barrier.count++
	barrier.mu.Unlock()
	barrier.arrived <- index
	if index < len(barrier.gates) {
		<-barrier.gates[index]
	}
}

func startReadPool(t *testing.T, bounds BoundsPatch, stateful testkit.StatefulOptions) (*testkit.Server, *Adapter) {
	t.Helper()
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &stateful})
	if err != nil {
		t.Fatalf("start fake server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	adapter, err := NewAdapter(readPoolConfig(t, server, bounds))
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	t.Cleanup(func() { _ = adapter.Close() })
	return server, adapter
}

func readPoolConfig(t *testing.T, server *testkit.Server, bounds BoundsPatch) Config {
	t.Helper()
	host, port, err := net.SplitHostPort(server.Addr())
	if err != nil {
		t.Fatalf("split fake server address: %v", err)
	}
	number, err := strconv.Atoi(port)
	if err != nil {
		t.Fatalf("parse fake server port: %v", err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	return Config{IMAP: IMAPConfig{
		Host:              host,
		Port:              number,
		TLSMode:           TLSModeImplicit,
		CredentialCommand: []string{executable, "-test.run=TestCredentialHelperProcess", "--", "valid"},
		TLS:               TLSConfig{SPKISHA256: server.SPKISHA256()},
		ConnectTimeoutMs:  1000,
	}, Bounds: bounds}
}

// heldRead is a read that keeps its leased worker, connected, until released.
// Cleanup releases it before the adapter closes.
type heldRead struct {
	release  chan struct{}
	released sync.Once
	done     chan error
	worker   *bridgeWorker
	// calledAt precedes the lease and startedAt follows it.
	calledAt, startedAt time.Time
}

func holdRead(t *testing.T, adapter *Adapter) *heldRead {
	t.Helper()
	held := &heldRead{release: make(chan struct{}), done: make(chan error, 1), calledAt: time.Now()}
	t.Cleanup(held.open)
	leased := make(chan *bridgeWorker, 1)
	go func() {
		held.done <- adapter.execute(context.Background(), "holder", func(_ context.Context, worker *bridgeWorker) error {
			held.startedAt = time.Now()
			leased <- worker
			<-held.release
			return nil
		})
	}()
	select {
	case held.worker = <-leased:
	case err := <-held.done:
		t.Fatalf("holder: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("holder did not lease a worker")
	}
	return held
}

func (held *heldRead) open() {
	held.released.Do(func() { close(held.release) })
}

func (held *heldRead) end(t *testing.T) {
	t.Helper()
	held.open()
	if err := receive(t, held.done, "holder result"); err != nil {
		t.Fatalf("holder: %v", err)
	}
}

func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !condition(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen", what)
		}
	}
}

// gateRecords collects every GateTiming the adapter emits.
type gateRecords struct {
	mu      sync.Mutex
	records []GateTiming
}

func (records *gateRecords) add(timing GateTiming) {
	records.mu.Lock()
	defer records.mu.Unlock()
	records.records = append(records.records, timing)
}

// worker returns the Worker of the latest record for operation.
func (records *gateRecords) worker(t *testing.T, operation string) int {
	t.Helper()
	records.mu.Lock()
	defer records.mu.Unlock()
	for index := len(records.records) - 1; index >= 0; index-- {
		if records.records[index].Operation == operation {
			return records.records[index].Worker
		}
	}
	t.Fatalf("no %s record", operation)
	return 0
}

// uidSetMembers expands a wire UID set such as 11:12,14.
func uidSetMembers(t *testing.T, set string) []uint32 {
	t.Helper()
	var members []uint32
	for _, item := range strings.Split(set, ",") {
		low, high, ranged := strings.Cut(item, ":")
		if !ranged {
			high = low
		}
		start, err := strconv.ParseUint(low, 10, 32)
		end, endErr := strconv.ParseUint(high, 10, 32)
		if err != nil || endErr != nil || start > end || end-start > 100 {
			t.Fatalf("UID set %q", set)
		}
		for uid := start; uid <= end; uid++ {
			members = append(members, uint32(uid))
		}
	}
	return members
}

func pageUIDs(page SearchPage, mailbox string) ([]uint32, bool) {
	var uids []uint32
	for _, message := range page.Messages {
		if message.Mailbox != mailbox {
			return nil, false
		}
		uids = append(uids, message.UID)
	}
	return uids, true
}

func loginCount(commands []testkit.Command) int {
	logins := 0
	for _, command := range commands {
		if command.Name == "LOGIN" {
			logins++
		}
	}
	return logins
}

func TestReadPool(t *testing.T) {
	ctx := context.Background()
	synthetic := func(uid uint32) testkit.MessageSeed {
		return testkit.MessageSeed{UID: uid, Body: "From: Sender <sender@croton.test>\r\nSubject: synthetic " + strconv.Itoa(int(uid)) + "\r\nMessage-ID: <" + strconv.Itoa(int(uid)) + "@croton.test>\r\n\r\nsynthetic\r\n"}
	}
	own := map[string][]uint32{"INBOX": {12, 11}, "Archive": {22, 21}}
	twoMailboxes := func() []testkit.MailboxSeed {
		return []testkit.MailboxSeed{
			{Name: "INBOX", UIDValidity: 7201, Messages: []testkit.MessageSeed{synthetic(11), synthetic(12)}},
			{Name: "Archive", UIDValidity: 7202, Messages: []testkit.MessageSeed{synthetic(21), synthetic(22)}},
		}
	}

	t.Run("Overlap", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			sessions *int
			overlap  bool
		}{
			{"Omitted", nil, false},
			{"One", Int(1), false},
			{"Two", Int(2), true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				barrier := newFixtureBarrier(2)
				server, adapter := startReadPool(t, BoundsPatch{ReadSessions: tc.sessions}, testkit.StatefulOptions{Mailboxes: twoMailboxes(), BeforeUIDSearch: barrier.before})
				t.Cleanup(barrier.openAll)

				type result struct {
					page SearchPage
					err  error
				}
				inbox, archive := make(chan result, 1), make(chan result, 1)
				go func() {
					page, err := adapter.SearchMailPage(ctx, SearchQuery{Mailbox: "INBOX"})
					inbox <- result{page, err}
				}()
				receive(t, barrier.arrived, "first SEARCH")
				queue := newQueueContext(ctx)
				go func() {
					page, err := adapter.SearchMailPage(queue, SearchQuery{Mailbox: "Archive"})
					archive <- result{page, err}
				}()
				if tc.overlap {
					receive(t, barrier.arrived, "second SEARCH before release")
				} else {
					receive(t, queue.queued, "second search queued")
					select {
					case <-barrier.arrived:
						t.Fatal("second search reached SEARCH while the first held the only session")
					case <-time.After(200 * time.Millisecond):
					}
				}
				barrier.open(0)
				barrier.open(1)

				for mailbox, results := range map[string]chan result{"INBOX": inbox, "Archive": archive} {
					got := receive(t, results, mailbox+" search")
					if got.err != nil {
						t.Fatalf("%s search: %v", mailbox, got.err)
					}
					if uids, ok := pageUIDs(got.page, mailbox); !ok || !slices.Equal(uids, own[mailbox]) {
						t.Fatalf("%s page = %+v, want only UIDs %v", mailbox, got.page.Messages, own[mailbox])
					}
				}

				// Each connection fetches only UIDs of the mailbox it examined.
				selected := map[int]string{}
				connections := map[int]bool{}
				for _, command := range server.Commands() {
					connections[command.ConnectionID] = true
					fields := strings.Fields(command.Raw)
					switch {
					case command.Name == "EXAMINE":
						selected[command.ConnectionID] = strings.Trim(fields[2], `"`)
					case command.Name == "UID" && strings.EqualFold(fields[2], "FETCH"):
						mailbox := selected[command.ConnectionID]
						for _, uid := range uidSetMembers(t, fields[3]) {
							if !slices.Contains(own[mailbox], uid) {
								t.Fatalf("connection %d fetched UID %d after examining %q", command.ConnectionID, uid, mailbox)
							}
						}
					}
				}
				want := 1
				if tc.overlap {
					want = 2
				}
				if len(connections) != want || loginCount(server.Commands()) != want {
					t.Fatalf("searches used %d connections with %d LOGINs, want %d", len(connections), loginCount(server.Commands()), want)
				}
			})
		}

		server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS})
		if err != nil {
			t.Fatalf("start fake server: %v", err)
		}
		t.Cleanup(func() { _ = server.Close() })
		for _, sessions := range []int{0, 5} {
			if _, err := NewAdapter(readPoolConfig(t, server, BoundsPatch{ReadSessions: Int(sessions)})); CodeOf(err) != CodeBoundsExceeded {
				t.Fatalf("readSessions %d error = %v, want %q", sessions, err, CodeBoundsExceeded)
			}
		}
	})

	t.Run("Writer", func(t *testing.T) {
		for _, order := range [][2]int{{0, 1}, {1, 0}} {
			t.Run("Release"+strconv.Itoa(order[0]+1)+strconv.Itoa(order[1]+1), func(t *testing.T) {
				barrier, store := newFixtureBarrier(2), newFixtureBarrier(1)
				server, adapter := startReadPool(t, BoundsPatch{ReadSessions: Int(2)}, testkit.StatefulOptions{Mailboxes: twoMailboxes(), BeforeUIDSearch: barrier.before, BeforeUIDStore: store.before})
				t.Cleanup(barrier.openAll)
				t.Cleanup(store.openAll)

				held := []chan error{make(chan error, 1), make(chan error, 1)}
				for index, mailbox := range []string{"INBOX", "Archive"} {
					go func() {
						_, err := adapter.SearchMailPage(ctx, SearchQuery{Mailbox: mailbox})
						held[index] <- err
					}()
					receive(t, barrier.arrived, mailbox+" SEARCH")
				}
				mark := len(server.Commands())

				type seenResult struct {
					results []TriageResult
					err     error
				}
				seenQueue := newQueueContext(ctx)
				seenDone := make(chan seenResult, 1)
				go func() {
					results, err := adapter.SetSeen(seenQueue, "INBOX", 7201, []uint32{11}, true)
					seenDone <- seenResult{results, err}
				}()
				receive(t, seenQueue.queued, "Seen queued")
				lateQueue := newQueueContext(ctx)
				lateDone := make(chan error, 1)
				go func() {
					page, err := adapter.SearchMailPage(lateQueue, SearchQuery{Mailbox: "Archive"})
					if uids, ok := pageUIDs(page, "Archive"); err == nil && (!ok || !slices.Equal(uids, own["Archive"])) {
						t.Errorf("late search page = %+v", page.Messages)
					}
					lateDone <- err
				}()
				receive(t, lateQueue.queued, "late search queued")

				// Either held search finishing alone is not enough.
				barrier.open(order[0])
				if err := receive(t, held[order[0]], "first released search"); err != nil {
					t.Fatalf("first released search: %v", err)
				}
				select {
				case got := <-seenDone:
					t.Fatalf("Seen ran while a search held a worker: %+v", got)
				case <-time.After(200 * time.Millisecond):
				}
				for _, command := range server.Commands()[mark:] {
					if command.Name == "SELECT" {
						t.Fatalf("Seen sent %q while a search held a worker", command.Raw)
					}
				}
				barrier.open(order[1])
				if err := receive(t, held[order[1]], "second released search"); err != nil {
					t.Fatalf("second released search: %v", err)
				}
				// Seen still holds the gate while its STORE reply is outstanding.
				receive(t, store.arrived, "Seen STORE")
				select {
				case err := <-lateDone:
					t.Fatalf("late search finished (%v) before Seen's STORE reply", err)
				case <-time.After(200 * time.Millisecond):
				}
				for _, command := range server.Commands()[mark:] {
					if command.Name == "EXAMINE" {
						t.Fatalf("late search sent %q before Seen's STORE reply", command.Raw)
					}
				}
				store.open(0)
				got := receive(t, seenDone, "Seen result")
				if got.err != nil || len(got.results) != 1 || got.results[0] != (TriageResult{UID: 11, Outcome: OutcomeApplied}) {
					t.Fatalf("SetSeen = %+v, %v", got.results, got.err)
				}
				if err := receive(t, lateDone, "late search"); err != nil {
					t.Fatalf("late search: %v", err)
				}

				commands := server.Commands()[mark:]
				selectAt, storeAt, examineAt, fetchesBefore, stores := -1, -1, -1, 0, 0
				for index, command := range commands {
					fields := strings.Fields(command.Raw)
					switch {
					case command.Name == "SELECT":
						selectAt = index
					case command.Name == "EXAMINE":
						examineAt = index
					case command.Name == "UID" && strings.EqualFold(fields[2], "STORE"):
						storeAt = index
						stores++
					case command.Name == "UID" && strings.EqualFold(fields[2], "FETCH") && selectAt < 0:
						fetchesBefore++
					}
				}
				if stores != 1 || selectAt < 0 || storeAt < selectAt || examineAt < storeAt || fetchesBefore != 2 {
					t.Fatalf("Seen SELECT at %d, %d STORE at %d, late EXAMINE at %d after %d held FETCHes: %+v", selectAt, stores, storeAt, examineAt, fetchesBefore, commands)
				}
				for _, command := range commands[selectAt:examineAt] {
					if command.ConnectionID != commands[selectAt].ConnectionID {
						t.Fatalf("%q on connection %d interleaved with Seen on connection %d", command.Raw, command.ConnectionID, commands[selectAt].ConnectionID)
					}
				}
				if state, _ := server.MailboxSnapshot("INBOX"); !slices.Contains(state.Messages[0].Flags, `\Seen`) {
					t.Fatalf("INBOX after Seen = %+v", state.Messages)
				}
			})
		}
	})

	t.Run("Identity", func(t *testing.T) {
		attached := testkit.MessageSeed{UID: 12, Body: "From: Sender <sender@croton.test>\r\nSubject: pooled\r\nMessage-ID: <pooled@croton.test>\r\nMIME-Version: 1.0\r\n" +
			"Content-Type: multipart/mixed; boundary=\"pool\"\r\n\r\n--pool\r\nContent-Type: text/plain\r\n\r\nbody\r\n" +
			"--pool\r\nContent-Type: text/plain; name=\"note.txt\"\r\nContent-Disposition: attachment; filename=\"note.txt\"\r\n\r\nattached\r\n--pool--\r\n"}
		server, adapter := startReadPool(t, BoundsPatch{ReadSessions: Int(2), MaxSearchResults: Int(1)}, testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{
			{Name: "INBOX", UIDValidity: 7301, Messages: []testkit.MessageSeed{synthetic(11), attached}},
		}})
		records := &gateRecords{}
		adapter.AuditGate(records.add)

		// Issued on the first worker.
		page, err := adapter.SearchMailPage(ctx, SearchQuery{Mailbox: "INBOX"})
		if err != nil || len(page.Messages) != 1 || page.Messages[0].UID != 12 || page.NextCursor == "" {
			t.Fatalf("first page = %+v, %v", page, err)
		}
		identifier, cursor, resume := page.Messages[0].ID, page.NextCursor, page.Resume[0]
		structure, err := adapter.GetMessageAttachmentStructure(ctx, identifier)
		if err != nil || len(structure.Attachments) != 1 || structure.Attachments[0].PartID == "" {
			t.Fatalf("attachment structure = %+v, %v", structure, err)
		}
		partID := structure.Attachments[0].PartID
		if records.worker(t, "search_mail_page") != 1 || records.worker(t, "get_message_attachment_structure") != 1 {
			t.Fatalf("issuing records = %+v, want worker 1", records.records)
		}

		// Resolved on the second while the first is held.
		holder := holdRead(t, adapter)
		if holder.worker.number != 1 {
			t.Fatalf("holder leased worker %d, want 1", holder.worker.number)
		}
		metadata, err := adapter.GetMessageMetadata(ctx, identifier)
		if err != nil || metadata.UID != 12 || records.worker(t, "get_message_metadata") != 2 {
			t.Fatalf("ID on worker 2 = %+v, %v", metadata, err)
		}
		content, err := adapter.ReadAttachment(ctx, partID)
		if err != nil || string(content) != "attached" || records.worker(t, "read_attachment") != 2 {
			t.Fatalf("part ID on worker 2 = %q, %v", content, err)
		}
		parent, err := adapter.ReadReplyParent(ctx, identifier)
		if err != nil || parent.MessageID != "<pooled@croton.test>" || parent.Login != "fixture-user" || records.worker(t, "read_reply_parent") != 2 {
			t.Fatalf("reply parent on worker 2 = %+v, %v", parent, err)
		}
		for _, token := range []string{cursor, resume} {
			next, err := adapter.SearchMailPage(ctx, SearchQuery{Mailbox: "INBOX", Cursor: token})
			if uids, _ := pageUIDs(next, "INBOX"); err != nil || !slices.Equal(uids, []uint32{11}) || records.worker(t, "search_mail_page") != 2 {
				t.Fatalf("cursor on worker 2 = %+v, %v", next, err)
			}
		}
		if bound, err := adapter.SearchMailPage(ctx, SearchQuery{Mailbox: "INBOX", SameLoginAs: identifier}); err != nil || len(bound.Messages) != 1 || records.worker(t, "search_mail_page") != 2 {
			t.Fatalf("search bound to the ID's login on worker 2 = %+v, %v", bound, err)
		}

		// A new generation refuses every old selection before any FETCH.
		if err := server.ReplaceUIDValidity("INBOX", 7302); err != nil {
			t.Fatal(err)
		}
		mark := len(server.Commands())
		if metadata, err := adapter.GetMessageMetadata(ctx, identifier); CodeOf(err) != CodeStaleMessageID || metadata != (MessageMetadata{}) {
			t.Fatalf("ID after UIDVALIDITY change = %+v, %v", metadata, err)
		}
		if content, err := adapter.ReadAttachment(ctx, partID); CodeOf(err) != CodeStaleMessageID || content != nil {
			t.Fatalf("part ID after UIDVALIDITY change = %q, %v", content, err)
		}
		if page, err := adapter.SearchMailPage(ctx, SearchQuery{Mailbox: "INBOX", Cursor: cursor}); CodeOf(err) != CodeStaleMessageID || len(page.Messages) != 0 {
			t.Fatalf("cursor after UIDVALIDITY change = %+v, %v", page, err)
		}
		for _, command := range server.Commands()[mark:] {
			if command.Name == "UID" && strings.Contains(strings.ToUpper(command.Raw), " FETCH ") {
				t.Fatalf("stale selection reached %q", command.Raw)
			}
		}
		if err := server.ReplaceUIDValidity("INBOX", 7301); err != nil {
			t.Fatal(err)
		}

		// The second worker reconnects as another login while the first
		// still holds the old one.
		helper := adapter.config.IMAP.CredentialCommand
		helper[len(helper)-1] = "other-login"
		_ = adapter.workers[1].session.Abort()
		mark = len(server.Commands())
		if parent, err := adapter.ReadReplyParent(ctx, identifier); CodeOf(err) != CodeStaleMessageID || !reflect.DeepEqual(parent, ReplyParent{}) {
			t.Fatalf("old ID under the new login = %+v, %v", parent, err)
		}
		if adapter.workers[1].login != "other-user" || records.worker(t, "read_reply_parent") != 2 {
			t.Fatalf("worker 2 login = %q, want other-user", adapter.workers[1].login)
		}
		// Every other read of an old selection is refused there too.
		if metadata, err := adapter.GetMessageMetadata(ctx, identifier); CodeOf(err) != CodeStaleMessageID || metadata != (MessageMetadata{}) {
			t.Fatalf("old ID metadata under the new login = %+v, %v", metadata, err)
		}
		if message, err := adapter.GetMessage(ctx, identifier); CodeOf(err) != CodeStaleMessageID || !reflect.DeepEqual(message, NormalizedMessage{}) {
			t.Fatalf("old ID message under the new login = %+v, %v", message, err)
		}
		if headers, err := adapter.GetMessageHeaders(ctx, identifier); CodeOf(err) != CodeStaleMessageID || !reflect.DeepEqual(headers, MessageHeaders{}) {
			t.Fatalf("old ID headers under the new login = %+v, %v", headers, err)
		}
		if structure, err := adapter.GetMessageAttachmentStructure(ctx, identifier); CodeOf(err) != CodeStaleMessageID || !reflect.DeepEqual(structure, MessageAttachmentStructure{}) {
			t.Fatalf("old ID attachments under the new login = %+v, %v", structure, err)
		}
		for _, token := range []string{cursor, resume} {
			if page, err := adapter.SearchMailPage(ctx, SearchQuery{Mailbox: "INBOX", Cursor: token}); CodeOf(err) != CodeStaleMessageID || len(page.Messages) != 0 {
				t.Fatalf("old cursor under the new login = %+v, %v", page, err)
			}
		}
		// A search bound to an old ID, as get_thread's sibling search is,
		// returns nothing of the new login.
		if page, err := adapter.SearchMailPage(ctx, SearchQuery{Mailbox: "INBOX", SameLoginAs: identifier}); CodeOf(err) != CodeStaleMessageID || len(page.Messages) != 0 {
			t.Fatalf("search bound to an old ID under the new login = %+v, %v", page, err)
		}
		if records.worker(t, "get_message_attachment_structure") != 2 || records.worker(t, "search_mail_page") != 2 {
			t.Fatalf("old selections ran on %+v, want worker 2", records.records)
		}
		holder.end(t)

		// The first worker's older login is dropped before it serves again.
		before := server.Commands()[mark:]
		if content, err := adapter.ReadAttachment(ctx, partID); CodeOf(err) != CodeStaleMessageID || content != nil {
			t.Fatalf("old part ID on the retired worker = %q, %v", content, err)
		}
		if adapter.workers[0].login != "other-user" || records.worker(t, "read_attachment") != 1 {
			t.Fatalf("worker 1 login = %q, want other-user", adapter.workers[0].login)
		}
		after := server.Commands()[mark:]
		if loginCount(before) != 1 || loginCount(after) != 2 {
			t.Fatalf("LOGINs after the switch = %d then %d, want one per worker", loginCount(before), loginCount(after))
		}
		for _, command := range after {
			if command.Name == "EXAMINE" || command.Name == "UID" {
				t.Fatalf("old selection reached %q under the new login", command.Raw)
			}
		}

		// A fresh selection under the new login resolves.
		fresh, err := adapter.SearchMailPage(ctx, SearchQuery{Mailbox: "INBOX"})
		if err != nil || len(fresh.Messages) != 1 {
			t.Fatalf("fresh search = %+v, %v", fresh, err)
		}
		if metadata, err := adapter.GetMessageMetadata(ctx, fresh.Messages[0].ID); err != nil || metadata.UID != 12 {
			t.Fatalf("fresh ID = %+v, %v", metadata, err)
		}

		// A login attempt that read its credentials before a switch never
		// republishes the older login once the newer one served a read,
		// whether it pauses in the helper after its snapshot or at LOGIN.
		for _, pause := range []string{"InHelper", "AtLogin"} {
			t.Run("Delayed"+pause, func(t *testing.T) {
				login := newFixtureBarrier(0)
				if pause == "AtLogin" {
					login = newFixtureBarrier(1)
				}
				_, adapter := startReadPool(t, BoundsPatch{ReadSessions: Int(2)}, testkit.StatefulOptions{BeforeLogin: login.before, Mailboxes: []testkit.MailboxSeed{
					{Name: "INBOX", UIDValidity: 7351, Messages: []testkit.MessageSeed{synthetic(11)}},
				}})
				t.Cleanup(login.openAll)
				records := &gateRecords{}
				adapter.AuditGate(records.add)
				dir := t.TempDir()
				account, marker, gate := filepath.Join(dir, "login"), filepath.Join(dir, "snapshot"), filepath.Join(dir, "exit")
				if err := os.WriteFile(account, []byte("fixture-user"), 0o600); err != nil {
					t.Fatal(err)
				}
				helper := append(slices.Clip(adapter.config.IMAP.CredentialCommand[:len(adapter.config.IMAP.CredentialCommand)-1]), "login-file", account)
				if pause == "InHelper" {
					helper = append(helper, marker, gate)
					t.Cleanup(func() { _ = os.WriteFile(gate, nil, 0o600) })
				}
				adapter.config.IMAP.CredentialCommand = helper

				slow := make(chan error, 1)
				go func() {
					_, err := adapter.ListFolders(ctx)
					slow <- err
				}()
				if pause == "InHelper" {
					waitFor(t, "first helper's snapshot", func() bool {
						_, err := os.Stat(marker)
						return err == nil
					})
				} else {
					receive(t, login.arrived, "first worker's LOGIN")
				}
				if err := os.WriteFile(account, []byte("other-user"), 0o600); err != nil {
					t.Fatal(err)
				}
				page, err := adapter.SearchMailPage(ctx, SearchQuery{Mailbox: "INBOX"})
				if err != nil || len(page.Messages) != 1 || records.worker(t, "search_mail_page") != 2 {
					t.Fatalf("search under the new login = %+v, %v", page, err)
				}
				if pause == "InHelper" {
					if err := os.WriteFile(gate, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					login.open(0)
				}
				if err := receive(t, slow, "delayed read"); err != nil || records.worker(t, "list_folders") != 1 {
					t.Fatalf("delayed read: %v", err)
				}

				adapter.mu.Lock()
				current, generation := adapter.accountLogin, adapter.account
				adapter.mu.Unlock()
				if current != "other-user" || generation != 0 || adapter.workers[0].login != "other-user" {
					t.Fatalf("after the delayed login the adapter is %q generation %d and worker 1 %q, want other-user throughout", current, generation, adapter.workers[0].login)
				}
				// The newer login's selection still resolves on the first worker.
				if metadata, err := adapter.GetMessageMetadata(ctx, page.Messages[0].ID); err != nil || metadata.UID != 11 || records.worker(t, "get_message_metadata") != 1 {
					t.Fatalf("new login's ID on worker 1 = %+v, %v", metadata, err)
				}
			})
		}

		// A write queued under one login is refused, before any LOGIN or
		// SELECT, once another worker logs in as another login.
		t.Run("QueuedWrite", func(t *testing.T) {
			login := newFixtureBarrier(2)
			login.open(0)
			server, adapter := startReadPool(t, BoundsPatch{ReadSessions: Int(2)}, testkit.StatefulOptions{BeforeLogin: login.before, Mailboxes: []testkit.MailboxSeed{
				{Name: "INBOX", UIDValidity: 7361, Messages: []testkit.MessageSeed{synthetic(11)}},
			}})
			t.Cleanup(login.openAll)
			account := filepath.Join(t.TempDir(), "login")
			if err := os.WriteFile(account, []byte("fixture-user"), 0o600); err != nil {
				t.Fatal(err)
			}
			helper := adapter.config.IMAP.CredentialCommand
			adapter.config.IMAP.CredentialCommand = append(slices.Clip(helper[:len(helper)-1]), "login-file", account)

			first := holdRead(t, adapter)
			receive(t, login.arrived, "first worker's LOGIN")
			if err := os.WriteFile(account, []byte("other-user"), 0o600); err != nil {
				t.Fatal(err)
			}
			slow := make(chan error, 1)
			go func() {
				_, err := adapter.ListFolders(ctx)
				slow <- err
			}()
			receive(t, login.arrived, "second worker's LOGIN")

			queue := newQueueContext(ctx)
			done := make(chan error, 1)
			go func() {
				results, err := adapter.SetSeen(queue, "INBOX", 7361, []uint32{11}, true)
				if results != nil {
					t.Errorf("SetSeen results = %+v", results)
				}
				done <- err
			}()
			receive(t, queue.queued, "Seen queued")
			login.open(1)
			if err := receive(t, slow, "read under the new login"); err != nil || first.worker.login != "fixture-user" {
				t.Fatalf("read under the new login: %v; worker 1 %q", err, first.worker.login)
			}
			mark := len(server.Commands())
			first.end(t)

			if err := receive(t, done, "Seen result"); CodeOf(err) != CodeStaleMessageID {
				t.Fatalf("SetSeen = %v, want %s", err, CodeStaleMessageID)
			}
			for _, command := range server.Commands()[mark:] {
				if command.Name == "LOGIN" || command.Name == "SELECT" || command.Name == "UID" {
					t.Fatalf("refused write sent %q", command.Raw)
				}
			}
		})

		// A write whose own session reopens as another login is refused
		// before any mailbox command under it.
		t.Run("ReopenedWrite", func(t *testing.T) {
			server, adapter := startReadPool(t, BoundsPatch{}, testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{
				{Name: "INBOX", UIDValidity: 7381, Messages: []testkit.MessageSeed{synthetic(11)}},
			}})
			account := filepath.Join(t.TempDir(), "login")
			if err := os.WriteFile(account, []byte("fixture-user"), 0o600); err != nil {
				t.Fatal(err)
			}
			helper := adapter.config.IMAP.CredentialCommand
			adapter.config.IMAP.CredentialCommand = append(slices.Clip(helper[:len(helper)-1]), "login-file", account)

			holdRead(t, adapter).end(t)
			if err := os.WriteFile(account, []byte("other-user"), 0o600); err != nil {
				t.Fatal(err)
			}
			// The first worker's connection fails.
			adapter.invalidate(adapter.workers[0].session)
			mark := len(server.Commands())

			results, err := adapter.SetSeen(ctx, "INBOX", 7381, []uint32{11}, true)
			if results != nil || CodeOf(err) != CodeStaleMessageID {
				t.Fatalf("SetSeen = %+v, %v, want %s", results, err, CodeStaleMessageID)
			}
			commands := server.Commands()[mark:]
			if loginCount(commands) != 1 || adapter.workers[0].login != "other-user" {
				t.Fatalf("write reopened worker 1 as %q: %+v", adapter.workers[0].login, commands)
			}
			for _, command := range commands {
				if command.Name == "SELECT" || command.Name == "UID" {
					t.Fatalf("refused write sent %q", command.Raw)
				}
			}
		})

		// A write queued after the login changed replaces the first worker's
		// session from before the change instead of writing under it.
		t.Run("LaggingWrite", func(t *testing.T) {
			server, adapter := startReadPool(t, BoundsPatch{ReadSessions: Int(2)}, testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{
				{Name: "INBOX", UIDValidity: 7371, Messages: []testkit.MessageSeed{synthetic(11)}},
			}})
			account := filepath.Join(t.TempDir(), "login")
			if err := os.WriteFile(account, []byte("fixture-user"), 0o600); err != nil {
				t.Fatal(err)
			}
			helper := adapter.config.IMAP.CredentialCommand
			adapter.config.IMAP.CredentialCommand = append(slices.Clip(helper[:len(helper)-1]), "login-file", account)

			first := holdRead(t, adapter)
			original := server.Commands()[len(server.Commands())-1].ConnectionID
			if err := os.WriteFile(account, []byte("other-user"), 0o600); err != nil {
				t.Fatal(err)
			}
			second := holdRead(t, adapter)
			if first.worker.login != "fixture-user" || second.worker.login != "other-user" {
				t.Fatalf("workers logged in as %q and %q", first.worker.login, second.worker.login)
			}
			first.end(t)
			second.end(t)
			mark := len(server.Commands())

			results, err := adapter.SetSeen(ctx, "INBOX", 7371, []uint32{11}, true)
			if err != nil || len(results) != 1 || results[0] != (TriageResult{UID: 11, Outcome: OutcomeApplied}) {
				t.Fatalf("SetSeen = %+v, %v", results, err)
			}
			commands := server.Commands()[mark:]
			if loginCount(commands) != 1 || adapter.workers[0].login != "other-user" {
				t.Fatalf("write ran with worker 1 as %q: %+v", adapter.workers[0].login, commands)
			}
			for _, command := range commands {
				if command.ConnectionID == original {
					t.Fatalf("write sent %q on the earlier login's connection", command.Raw)
				}
			}
		})
	})

	t.Run("Lifecycle", func(t *testing.T) {
		server, adapter := startReadPool(t, BoundsPatch{ReadSessions: Int(2)}, testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{
			{Name: "INBOX", UIDValidity: 7401, Messages: []testkit.MessageSeed{synthetic(11)}},
		}})
		records := &gateRecords{}
		adapter.AuditGate(records.add)
		// A preview names a mailbox login.
		helper := adapter.config.IMAP.CredentialCommand
		helper[len(helper)-1] = "mailbox-login"

		firstHeld, secondHeld := holdRead(t, adapter), holdRead(t, adapter)
		first, second := firstHeld.worker, secondHeld.worker
		if first.number != 1 || second.number != 2 {
			t.Fatalf("holders leased workers %d and %d", first.number, second.number)
		}
		healthy, healthyClosed := first.session, first.connectionClosed
		secondHeld.end(t)

		// A preview on the second worker, whose connection then fails.
		login, previewClosed, err := adapter.Sender(ctx)
		if err != nil || login != "owner@croton.test" || previewClosed != second.connectionClosed {
			t.Fatalf("Sender = %q, %v, want worker 2's session", login, err)
		}
		established := server.Commands()
		_ = second.session.Abort()
		receive(t, previewClosed, "failed connection close")

		if _, err := adapter.ListFolders(ctx); err != nil || records.worker(t, "list_folders") != 2 {
			t.Fatalf("read on the failed worker: %v", err)
		}
		replaced := server.Commands()
		if loginCount(replaced) != loginCount(established)+1 || second.connectionClosed == previewClosed {
			t.Fatalf("failed worker was not replaced by one new LOGIN")
		}
		replacement := 0
		for _, command := range replaced {
			if command.Name == "LOGIN" {
				replacement = command.ConnectionID
			}
		}
		if first.session != healthy || !sessionOpen(healthyClosed) {
			t.Fatal("the healthy worker lost its session")
		}
		firstHeld.end(t)
		mark := len(server.Commands())
		if _, err := adapter.ListFolders(ctx); err != nil || records.worker(t, "list_folders") != 1 {
			t.Fatalf("read on the healthy worker: %v", err)
		}
		for _, command := range server.Commands()[mark:] {
			if command.Name == "LOGIN" || command.ConnectionID == replacement || !slices.ContainsFunc(established, func(old testkit.Command) bool { return old.ConnectionID == command.ConnectionID }) {
				t.Fatalf("healthy worker read sent %q on connection %d, want its original one", command.Raw, command.ConnectionID)
			}
		}

		// The disconnected preview can neither submit nor save a draft.
		message := "From: owner@croton.test\r\nSubject: synthetic\r\n\r\nsynthetic\r\n"
		reserved := false
		mark = len(server.Commands())
		outcome, err := adapter.SubmitForward(ctx, ForwardConfig{SMTPPort: 1025}, login, []string{"recipient@croton.test"}, message, previewClosed, func(context.Context) error {
			reserved = true
			return nil
		})
		if CodeOf(err) != CodeAuthentication || outcome != "" || reserved {
			t.Fatalf("SubmitForward on a disconnected preview = %q, %v, reserved %v", outcome, err, reserved)
		}
		if outcome, err := adapter.AppendDraft(ctx, login, message, previewClosed); CodeOf(err) != CodeAuthentication || outcome != "" {
			t.Fatalf("AppendDraft on a disconnected preview = %q, %v", outcome, err)
		}
		if extra := server.Commands()[mark:]; len(extra) != 0 {
			t.Fatalf("disconnected preview sent %+v", extra)
		}

		// A live preview stays pinned to the session that made it.
		holder := holdRead(t, adapter)
		login, liveClosed, err := adapter.Sender(ctx)
		if err != nil || liveClosed != second.connectionClosed {
			t.Fatalf("Sender = %q, %v, want worker 2's replacement session", login, err)
		}
		holder.end(t)
		mark = len(server.Commands())
		if _, err := adapter.AppendDraft(ctx, login, message, liveClosed); CodeOf(err) != CodeUnsupported || records.worker(t, "append_draft") != 2 {
			t.Fatalf("AppendDraft without a Drafts mailbox = %v, want %q on worker 2", err, CodeUnsupported)
		}
		for _, command := range server.Commands()[mark:] {
			if command.Name != "LIST" || command.ConnectionID != replacement {
				t.Fatalf("pinned draft sent %q on connection %d, want only LIST on %d", command.Raw, command.ConnectionID, replacement)
			}
		}

		// Close waits for both leases, in either release order, then logs
		// out both sessions.
		for _, order := range [][2]int{{0, 1}, {1, 0}} {
			t.Run("Close"+strconv.Itoa(order[0]+1)+strconv.Itoa(order[1]+1), func(t *testing.T) {
				server, adapter := startReadPool(t, BoundsPatch{ReadSessions: Int(2)}, testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{
					{Name: "INBOX", UIDValidity: 7401, Messages: []testkit.MessageSeed{synthetic(11)}},
				}})
				held := []*heldRead{holdRead(t, adapter), holdRead(t, adapter)}
				closing := []<-chan struct{}{held[0].worker.connectionClosed, held[1].worker.connectionClosed}
				mark := len(server.Commands())
				closed := make(chan error, 1)
				go func() { closed <- adapter.Close() }()
				waitFor(t, "Close queued", func() bool {
					adapter.mu.Lock()
					defer adapter.mu.Unlock()
					return adapter.writers == 1
				})

				held[order[0]].end(t)
				select {
				case err := <-closed:
					t.Fatalf("Close returned %v while worker %d was leased", err, order[1]+1)
				case <-time.After(200 * time.Millisecond):
				}
				for _, command := range server.Commands()[mark:] {
					if command.Name == "LOGOUT" {
						t.Fatalf("connection %d logged out while worker %d was leased", command.ConnectionID, order[1]+1)
					}
				}
				for index, connection := range closing {
					if !sessionOpen(connection) {
						t.Fatalf("worker %d closed while worker %d was leased", index+1, order[1]+1)
					}
				}

				held[order[1]].end(t)
				if err := receive(t, closed, "Close"); err != nil {
					t.Fatalf("Close: %v", err)
				}
				for index, connection := range closing {
					receive(t, connection, "worker "+strconv.Itoa(index+1)+" connection close")
				}
				logouts := map[int]bool{}
				for _, command := range server.Commands()[mark:] {
					if command.Name == "LOGOUT" {
						logouts[command.ConnectionID] = true
					}
				}
				adapter.mu.Lock()
				idle := len(adapter.idle)
				sessions := 0
				for _, worker := range adapter.workers {
					if worker.session != nil {
						sessions++
					}
				}
				adapter.mu.Unlock()
				if len(logouts) != 2 || idle != 2 || sessions != 0 {
					t.Fatalf("Close logged out %d connections, left %d idle workers and %d sessions", len(logouts), idle, sessions)
				}
				if _, err := adapter.ListFolders(ctx); CodeOf(err) != CodeAdapterClosed {
					t.Fatalf("read after Close = %v, want %q", err, CodeAdapterClosed)
				}
			})
		}
	})

	t.Run("Timing", func(t *testing.T) {
		type emitted struct {
			timing GateTiming
			at     time.Time
		}
		emissions := make(chan emitted, 8)
		adapter := &Adapter{
			config:  ValidatedConfig{IMAP: IMAPConfig{CommandTimeoutMs: 10000}, Bounds: Bounds{ReadSessions: 2}},
			factory: func(context.Context, *bridgeWorker) (bridgeSession, error) { return &oversizedListSession{}, nil },
		}
		adapter.AuditGate(func(timing GateTiming) { emissions <- emitted{timing, time.Now()} })

		first, second := holdRead(t, adapter), holdRead(t, adapter)

		parent, cancel := context.WithCancel(ctx)
		queue := newQueueContext(parent)
		queuedDone := make(chan error, 1)
		calledAt := time.Now()
		go func() {
			queuedDone <- adapter.execute(queue, "queued", func(context.Context, *bridgeWorker) error {
				t.Error("cancelled read leased a worker")
				return nil
			})
		}()
		receive(t, queue.queued, "queue point")
		cancelledAt := time.Now()
		cancel()
		if err := receive(t, queuedDone, "queued result"); CodeOf(err) != CodeOperationCanceled {
			t.Fatalf("queued error = %v, want %q", err, CodeOperationCanceled)
		}
		cancelled := receive(t, emissions, "cancelled record")
		if got := cancelled.timing; got.Operation != "queued" || got.Outcome != GateCanceled || got.Worker != 0 || got.Hold != 0 ||
			got.Wait < cancelledAt.Sub(queue.queuedAt) || got.Wait > cancelled.at.Sub(calledAt) {
			t.Fatalf("cancelled record = %+v, want canceled with no worker or hold and wait in [%v, %v]", got, cancelledAt.Sub(queue.queuedAt), cancelled.at.Sub(calledAt))
		}

		requireHolder := func(holder *heldRead, releasedAt time.Time) {
			t.Helper()
			acquired := receive(t, emissions, "acquired record")
			if got := acquired.timing; got.Operation != "holder" || got.Outcome != GateAcquired || got.Worker != holder.worker.number ||
				got.Hold < releasedAt.Sub(holder.startedAt) || got.Hold > acquired.at.Sub(holder.calledAt) {
				t.Fatalf("acquired record = %+v, want worker %d and hold in [%v, %v]", got, holder.worker.number, releasedAt.Sub(holder.startedAt), acquired.at.Sub(holder.calledAt))
			}
		}

		// A queued read acquires the worker the first holder releases. Its
		// wait ends by the time its operation starts, however long it holds.
		waiting := newQueueContext(ctx)
		entered, leave, waitingDone := make(chan time.Time, 1), make(chan struct{}), make(chan error, 1)
		waitingCalled := time.Now()
		go func() {
			waitingDone <- adapter.execute(waiting, "waiting", func(context.Context, *bridgeWorker) error {
				entered <- time.Now()
				<-leave
				return nil
			})
		}()
		receive(t, waiting.queued, "waiting read queued")
		// Queue long enough that time since the request cannot pass as the hold.
		time.Sleep(50 * time.Millisecond)
		releasedAt := time.Now()
		first.end(t)
		requireHolder(first, releasedAt)
		enteredAt := receive(t, entered, "waiting read start")
		time.Sleep(50 * time.Millisecond)
		leftAt := time.Now()
		close(leave)
		if err := receive(t, waitingDone, "waiting read result"); err != nil {
			t.Fatalf("waiting read: %v", err)
		}
		waited := receive(t, emissions, "waiting record")
		if got := waited.timing; got.Operation != "waiting" || got.Outcome != GateAcquired || got.Worker != first.worker.number ||
			got.Wait < releasedAt.Sub(waiting.queuedAt) || got.Wait > enteredAt.Sub(waitingCalled) ||
			got.Hold < leftAt.Sub(enteredAt) || got.Hold > waited.at.Sub(releasedAt) {
			t.Fatalf("waiting record = %+v, want worker %d, wait in [%v, %v] and hold in [%v, %v]", got, first.worker.number,
				releasedAt.Sub(waiting.queuedAt), enteredAt.Sub(waitingCalled), leftAt.Sub(enteredAt), waited.at.Sub(releasedAt))
		}

		releasedAt = time.Now()
		second.end(t)
		requireHolder(second, releasedAt)
		if first.worker.number == second.worker.number {
			t.Fatalf("both reads held worker %d", first.worker.number)
		}
		select {
		case extra := <-emissions:
			t.Fatalf("extra record %+v", extra.timing)
		default:
		}
	})
}
