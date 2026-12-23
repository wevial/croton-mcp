package testkit

import (
	"crypto/tls"
	"fmt"
	"net"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

const statefulNetworkTimeout = 10 * time.Second

// TestStatefulIMAP is the reference for the UID STORE and UID MOVE semantics
// that consumer triage tests rely on.
func TestStatefulIMAP(t *testing.T) {
	t.Parallel()

	t.Run("seen_flags_persist", func(t *testing.T) {
		t.Parallel()

		server := startStateful(t, StatefulOptions{Mailboxes: []MailboxSeed{{
			Name: "INBOX",
			Messages: []MessageSeed{
				{Body: syntheticBody(1)},
				{Body: syntheticBody(2), Flags: []string{`\Answered`, `\Flagged`}},
				{Body: syntheticBody(3), Flags: []string{`\Seen`}},
			},
		}}})
		baseline := server.Snapshot()
		seen := withFlags(baseline, "INBOX", 2, `\Answered`, `\Flagged`, `\Seen`)

		client := dialStateful(t, server)
		selectMailbox(t, client, "INBOX", false)

		for _, step := range []struct {
			op     imap.StoreFlagsOp
			silent bool
			want   []MailboxState
		}{
			{imap.StoreFlagsAdd, false, seen},
			{imap.StoreFlagsDel, false, baseline},
			{imap.StoreFlagsAdd, true, seen},
			{imap.StoreFlagsDel, true, baseline},
			{imap.StoreFlagsAdd, true, seen},
		} {
			updates := storeFlag(t, client, 2, imap.FlagSeen, step.op, step.silent)
			if step.silent && len(updates) != 0 || !step.silent && (len(updates) != 1 || !reflect.DeepEqual(flagStrings(updates[0].Flags), step.want[0].Messages[1].Flags)) {
				t.Fatalf("STORE op=%v silent=%t updates = %+v", step.op, step.silent, updates)
			}
			requireSnapshot(t, server, step.want)
		}

		reconnected := dialStateful(t, server)
		selectMailbox(t, reconnected, "INBOX", true)
		if got := searchUIDs(t, reconnected, &imap.SearchCriteria{NotFlag: []imap.Flag{imap.FlagSeen}}); !slices.Equal(got, []imap.UID{1}) {
			t.Fatalf("UID SEARCH UNSEEN = %v, want [1]", got)
		}

		if err := reconnected.Store(imap.UIDSetNum(2), &imap.StoreFlags{Op: imap.StoreFlagsDel, Flags: []imap.Flag{imap.FlagSeen}}, nil).Close(); err == nil {
			t.Fatal("STORE after EXAMINE succeeded")
		}
		requireSnapshot(t, server, seen)
	})

	t.Run("flagged_alone_changes", func(t *testing.T) {
		t.Parallel()

		server := startStateful(t, StatefulOptions{Mailboxes: []MailboxSeed{{
			Name: "INBOX",
			Messages: []MessageSeed{
				{Body: syntheticBody(1), Flags: []string{`\Answered`, `\Flagged`}},
				{Body: syntheticBody(2), Flags: []string{`\Seen`}},
			},
		}}})
		baseline := server.Snapshot()

		client := dialStateful(t, server)
		selectMailbox(t, client, "INBOX", false)
		for _, flags := range [][]imap.Flag{{imap.FlagSeen, imap.FlagFlagged}, {imap.FlagAnswered}} {
			if err := client.Store(imap.UIDSetNum(1), &imap.StoreFlags{Op: imap.StoreFlagsDel, Silent: true, Flags: flags}, nil).Close(); err == nil {
				t.Fatalf("STORE of %v succeeded", flags)
			}
		}
		requireSnapshot(t, server, baseline)

		storeFlag(t, client, 1, imap.FlagFlagged, imap.StoreFlagsDel, true)
		storeFlag(t, client, 2, imap.FlagFlagged, imap.StoreFlagsAdd, true)
		requireSnapshot(t, server, withFlags(withFlags(baseline, "INBOX", 1, `\Answered`), "INBOX", 2, `\Seen`, `\Flagged`))
	})

	t.Run("peak_connections", func(t *testing.T) {
		t.Parallel()

		server := startStateful(t, StatefulOptions{Mailboxes: []MailboxSeed{{Name: "INBOX"}}})
		first := dialStateful(t, server)
		dialStateful(t, server)
		if got := server.PeakConnections(); got != 2 {
			t.Fatalf("PeakConnections = %d, want 2", got)
		}

		// A closed connection no longer counts towards the peak.
		_ = first.Close()
		for deadline := time.Now().Add(statefulNetworkTimeout); ; time.Sleep(time.Millisecond) {
			server.mu.Lock()
			open := len(server.connections)
			server.mu.Unlock()
			if open == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("open connections = %d, want 1", open)
			}
		}
		dialStateful(t, server)
		if got := server.PeakConnections(); got != 2 {
			t.Fatalf("PeakConnections after a close = %d, want 2", got)
		}
	})

	t.Run("move_three_of_ten", func(t *testing.T) {
		t.Parallel()

		source := make([]MessageSeed, 0, 10)
		for uid := 1; uid <= 10; uid++ {
			message := MessageSeed{Body: syntheticBody(uid)}
			if uid%2 == 0 {
				message.Flags = []string{`\Seen`}
			}
			if uid == 5 {
				message.Flags = []string{`\Flagged`, `\Answered`}
			}
			source = append(source, message)
		}
		server := startStateful(t, StatefulOptions{Move: true, Mailboxes: []MailboxSeed{
			{Name: "INBOX", Messages: source},
			{Name: "Archive", Attributes: []string{`\Archive`}, Messages: []MessageSeed{
				{Body: syntheticBody(101), Flags: []string{`\Seen`}},
				{Body: syntheticBody(102)},
			}},
		}})
		baseline := server.Snapshot()

		client := dialStateful(t, server)
		selectMailbox(t, client, "INBOX", false)
		moved, err := client.Move(imap.UIDSetNum(2, 5, 9), "Archive").Wait()
		if err != nil {
			t.Fatalf("UID MOVE: %v", err)
		}
		if moved.UIDValidity != baseline[1].UIDValidity || moved.SourceUIDs.String() != "2,5,9" || moved.DestUIDs.String() != "3:5" {
			t.Fatalf("COPYUID = %d %v %v", moved.UIDValidity, moved.SourceUIDs, moved.DestUIDs)
		}
		if mailbox := client.Mailbox(); mailbox == nil || mailbox.NumMessages != 7 {
			t.Fatalf("client did not consume EXPUNGE notifications: %+v", mailbox)
		}

		want := slices.Clone(baseline)
		want[0].Messages = nil
		want[1].Messages = slices.Clone(baseline[1].Messages)
		want[1].UIDNext = 6
		for _, message := range baseline[0].Messages {
			if message.UID != 2 && message.UID != 5 && message.UID != 9 {
				want[0].Messages = append(want[0].Messages, message)
				continue
			}
			message.UID = uint32(3 + len(want[1].Messages) - 2)
			want[1].Messages = append(want[1].Messages, message)
		}
		requireSnapshot(t, server, want)

		if _, err := client.Move(imap.UIDSetNum(2, 42, 99), "Archive").Wait(); err != nil {
			t.Fatalf("UID MOVE of missing UIDs: %v", err)
		}
		requireSnapshot(t, server, want)
	})

	t.Run("append_draft", func(t *testing.T) {
		t.Parallel()

		body := "From: Fixture <fixture@croton.test>\r\nTo: Reader <reader@croton.test>\r\nSubject: Synthetic draft\r\n" +
			"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n" +
			"--b\r\nContent-Type: text/plain\r\n\r\nSYNTHETIC_DRAFT_BODY\r\n" +
			"--b\r\nContent-Type: text/plain; name=\"note.txt\"\r\nContent-Disposition: attachment; filename=\"note.txt\"\r\n\r\nSYNTHETIC_NOTE\r\n--b--\r\n"
		for _, limit := range []int{0, 1 << 20} {
			server := startStateful(t, StatefulOptions{UIDPlus: true, MaxAppendBytes: limit, Mailboxes: []MailboxSeed{
				{Name: "Drafts", Attributes: []string{`\Drafts`}, Messages: []MessageSeed{{Body: syntheticBody(1)}}},
			}})
			baseline := server.Snapshot()

			client := dialStateful(t, server)
			command := client.Append("Drafts", int64(len(body)), &imap.AppendOptions{Flags: []imap.Flag{imap.FlagDraft}})
			_, writeErr := command.Write([]byte(body))
			closeErr := command.Close()
			appended, err := command.Wait()
			if limit == 0 {
				if err == nil {
					t.Fatal("APPEND without MaxAppendBytes succeeded")
				}
				requireSnapshot(t, server, baseline)
				continue
			}
			if writeErr != nil || closeErr != nil || err != nil {
				t.Fatalf("APPEND: write %v, close %v, wait %v", writeErr, closeErr, err)
			}
			if appended.UIDValidity != baseline[0].UIDValidity || appended.UID != 2 {
				t.Fatalf("APPENDUID = %d %d", appended.UIDValidity, appended.UID)
			}

			want := slices.Clone(baseline)
			want[0].UIDNext = 3
			want[0].Messages = append(slices.Clone(baseline[0].Messages), MessageState{UID: 2, Flags: []string{`\Draft`}, Body: body})
			requireSnapshot(t, server, want)

			// A section's MIME header is its raw lines with the blank line ending them.
			if _, err := client.Select("Drafts", nil).Wait(); err != nil {
				t.Fatal(err)
			}
			section := &imap.FetchItemBodySection{Part: []int{2}, Specifier: imap.PartSpecifierMIME, Peek: true}
			fetched, err := client.Fetch(imap.UIDSetNum(2), &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{section}}).Collect()
			if err != nil || len(fetched) != 1 || string(fetched[0].FindBodySection(section)) != "Content-Type: text/plain; name=\"note.txt\"\r\nContent-Disposition: attachment; filename=\"note.txt\"\r\n\r\n" {
				t.Fatalf("BODY[2.MIME] = %v, %v", fetched, err)
			}

			missing := client.Append("Missing", 1, nil)
			_ = missing.Close()
			if _, err := missing.Wait(); err == nil {
				t.Fatal("APPEND to a missing mailbox succeeded")
			}
		}
	})

	// APPEND stores a literal of at most MaxAppendBytes, read whole, at
	// UIDNEXT with exactly its flags, and refuses a longer one before any
	// continuation, so its octets never arrive.
	t.Run("append_bounded", func(t *testing.T) {
		t.Parallel()

		server := startStateful(t, StatefulOptions{UIDPlus: true, MaxAppendBytes: 64, Mailboxes: []MailboxSeed{
			{Name: "Drafts", Attributes: []string{`\Drafts`}, UIDValidity: 7},
		}})
		client := dialStateful(t, server)
		body := "Subject: Synthetic draft\r\n\r\nSYNTHETIC_DRAFT_BODY\r\n"
		command := client.Append("Drafts", int64(len(body)), &imap.AppendOptions{Flags: []imap.Flag{imap.FlagDraft}})
		if _, err := command.Write([]byte(body)); err != nil {
			t.Fatalf("APPEND literal: %v", err)
		}
		if err := command.Close(); err != nil {
			t.Fatalf("APPEND close: %v", err)
		}
		if data, err := command.Wait(); err != nil || data.UIDValidity != 7 || data.UID != 1 {
			t.Fatalf("APPEND = %+v, %v, want APPENDUID 7 1", data, err)
		}
		want := []MailboxState{{Name: "Drafts", Attributes: []string{`\Drafts`}, UIDValidity: 7, UIDNext: 2,
			Messages: []MessageState{{UID: 1, Flags: []string{`\Draft`}, Body: body}}}}
		requireSnapshot(t, server, want)

		long := client.Append("Drafts", 65, nil)
		_, _ = long.Write(make([]byte, 65))
		_ = long.Close()
		if _, err := long.Wait(); err == nil {
			t.Fatal("APPEND over MaxAppendBytes succeeded")
		}
		requireSnapshot(t, server, want)
		if appended := server.Appended(); !slices.Equal(appended, []string{body}) {
			t.Fatalf("Appended = %d literals, want only the stored one", len(appended))
		}
	})
}

func syntheticBody(index int) string {
	return fmt.Sprintf("From: Fixture <fixture@croton.test>\r\nTo: Reader <reader@croton.test>\r\n"+
		"Subject: Synthetic triage %d\r\nMessage-ID: <triage-%d@croton.test>\r\n\r\nSYNTHETIC_TRIAGE_BODY_%d\r\n", index, index, index)
}

func startStateful(t *testing.T, options StatefulOptions) *Server {
	t.Helper()

	server, err := Start(Options{Mode: ImplicitTLS, Stateful: &options})
	if err != nil {
		t.Fatalf("start stateful server: %v", err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Errorf("close stateful server: %v", err)
		}
	})

	return server
}

func dialStateful(t *testing.T, server *Server) *imapclient.Client {
	t.Helper()

	connection, err := tls.DialWithDialer(&net.Dialer{Timeout: statefulNetworkTimeout}, "tcp", server.Addr(), server.ClientTLSConfig())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := connection.SetDeadline(time.Now().Add(statefulNetworkTimeout)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	client := imapclient.New(connection, nil)
	t.Cleanup(func() { _ = client.Close() })

	// go-imap sends CAPABILITY in the background after the greeting and after
	// LOGIN, and closing the client while one is pending races inside the
	// library. Caps waits for the greeting's. LOGIN's is requested once a
	// later NOOP completes, and Caps then waits for it unless its reply has
	// begun, which a last NOOP outlasts.
	client.Caps()
	if err := client.Login("fixture-user@client.test", "not-a-secret").Wait(); err != nil {
		t.Fatalf("login: %v", err)
	}
	if err := client.Noop().Wait(); err != nil {
		t.Fatalf("noop: %v", err)
	}
	client.Caps()
	if err := client.Noop().Wait(); err != nil {
		t.Fatalf("noop: %v", err)
	}

	return client
}

func selectMailbox(t *testing.T, client *imapclient.Client, name string, readOnly bool) *imap.SelectData {
	t.Helper()

	data, err := client.Select(name, &imap.SelectOptions{ReadOnly: readOnly}).Wait()
	if err != nil {
		t.Fatalf("select %q read-only=%t: %v", name, readOnly, err)
	}

	return data
}

func storeFlag(t *testing.T, client *imapclient.Client, uid imap.UID, flag imap.Flag, op imap.StoreFlagsOp, silent bool) []*imapclient.FetchMessageBuffer {
	t.Helper()

	updates, err := client.Store(imap.UIDSetNum(uid), &imap.StoreFlags{Op: op, Silent: silent, Flags: []imap.Flag{flag}}, nil).Collect()
	if err != nil {
		t.Fatalf("UID STORE %d: %v", uid, err)
	}

	return updates
}

func searchUIDs(t *testing.T, client *imapclient.Client, criteria *imap.SearchCriteria) []imap.UID {
	t.Helper()

	data, err := client.UIDSearch(criteria, nil).Wait()
	if err != nil {
		t.Fatalf("UID SEARCH: %v", err)
	}

	return data.AllUIDs()
}

func requireSnapshot(t *testing.T, server *Server, want []MailboxState) {
	t.Helper()

	got := server.Snapshot()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot = %+v\nwant %+v", got, want)
	}
}

// withFlags returns a deep copy of states with one message's flags replaced.
func withFlags(states []MailboxState, mailbox string, uid uint32, flags ...string) []MailboxState {
	copied := make([]MailboxState, 0, len(states))
	for _, state := range states {
		state.Attributes = slices.Clone(state.Attributes)
		state.Messages = slices.Clone(state.Messages)
		for index := range state.Messages {
			state.Messages[index].Flags = slices.Clone(state.Messages[index].Flags)
			if state.Name == mailbox && state.Messages[index].UID == uid {
				state.Messages[index].Flags = flags
			}
		}
		copied = append(copied, state)
	}

	return copied
}

func flagStrings(flags []imap.Flag) []string {
	values := make([]string, 0, len(flags))
	for _, flag := range flags {
		values = append(values, string(flag))
	}

	return values
}
