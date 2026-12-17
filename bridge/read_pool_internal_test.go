package bridge

import (
	"context"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/internal/testkit"
)

// searchBarrier holds the first len(gates) UID SEARCH commands the fixture
// answers, each on its own gate, and reports every arrival in order.
type searchBarrier struct {
	arrived chan int
	gates   []chan struct{}

	mu    sync.Mutex
	count int
}

func newSearchBarrier(held int) *searchBarrier {
	barrier := &searchBarrier{arrived: make(chan int, 64)}
	for range held {
		barrier.gates = append(barrier.gates, make(chan struct{}))
	}
	return barrier
}

func (barrier *searchBarrier) before() {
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
type heldRead struct {
	release chan struct{}
	done    chan error
	worker  *bridgeWorker
	// calledAt precedes the lease and startedAt follows it.
	calledAt, startedAt time.Time
}

func holdRead(t *testing.T, adapter *Adapter) *heldRead {
	t.Helper()
	held := &heldRead{release: make(chan struct{}), done: make(chan error, 1), calledAt: time.Now()}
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

func (held *heldRead) end(t *testing.T) {
	t.Helper()
	close(held.release)
	if err := receive(t, held.done, "holder result"); err != nil {
		t.Fatalf("holder: %v", err)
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
				barrier := newSearchBarrier(2)
				server, adapter := startReadPool(t, BoundsPatch{ReadSessions: tc.sessions}, testkit.StatefulOptions{Mailboxes: twoMailboxes(), BeforeUIDSearch: barrier.before})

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
				close(barrier.gates[0])
				close(barrier.gates[1])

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
		barrier := newSearchBarrier(2)
		server, adapter := startReadPool(t, BoundsPatch{ReadSessions: Int(2)}, testkit.StatefulOptions{Mailboxes: twoMailboxes(), BeforeUIDSearch: barrier.before})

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

		// One held search finishing is not enough.
		close(barrier.gates[0])
		if err := receive(t, held[0], "first held search"); err != nil {
			t.Fatalf("first held search: %v", err)
		}
		select {
		case got := <-seenDone:
			t.Fatalf("Seen ran while a search held a worker: %+v", got)
		case <-time.After(200 * time.Millisecond):
		}
		close(barrier.gates[1])
		if err := receive(t, held[1], "second held search"); err != nil {
			t.Fatalf("second held search: %v", err)
		}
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
		for _, command := range commands[selectAt : storeAt+1] {
			if command.ConnectionID != commands[selectAt].ConnectionID {
				t.Fatalf("%q on connection %d interleaved with Seen on connection %d", command.Raw, command.ConnectionID, commands[selectAt].ConnectionID)
			}
		}
		if state, _ := server.MailboxSnapshot("INBOX"); !slices.Contains(state.Messages[0].Flags, `\Seen`) {
			t.Fatalf("INBOX after Seen = %+v", state.Messages)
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
		identifier, cursor := page.Messages[0].ID, page.NextCursor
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
		next, err := adapter.SearchMailPage(ctx, SearchQuery{Mailbox: "INBOX", Cursor: cursor})
		if uids, _ := pageUIDs(next, "INBOX"); err != nil || !slices.Equal(uids, []uint32{11}) || records.worker(t, "search_mail_page") != 2 {
			t.Fatalf("cursor on worker 2 = %+v, %v", next, err)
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

		// Close waits for both leases, then logs out both sessions.
		firstHeld, secondHeld = holdRead(t, adapter), holdRead(t, adapter)
		closing := []<-chan struct{}{firstHeld.worker.connectionClosed, secondHeld.worker.connectionClosed}
		mark = len(server.Commands())
		closed := make(chan error, 1)
		go func() { closed <- adapter.Close() }()
		firstHeld.end(t)
		select {
		case err := <-closed:
			t.Fatalf("Close returned %v while worker 2 was leased", err)
		case <-time.After(200 * time.Millisecond):
		}
		secondHeld.end(t)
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

		for _, holder := range []*heldRead{first, second} {
			releasedAt := time.Now()
			holder.end(t)
			acquired := receive(t, emissions, "acquired record")
			if got := acquired.timing; got.Operation != "holder" || got.Outcome != GateAcquired || got.Worker != holder.worker.number ||
				got.Hold < releasedAt.Sub(holder.startedAt) || got.Hold > acquired.at.Sub(holder.calledAt) {
				t.Fatalf("acquired record = %+v, want worker %d and hold in [%v, %v]", got, holder.worker.number, releasedAt.Sub(holder.startedAt), acquired.at.Sub(holder.calledAt))
			}
		}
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
