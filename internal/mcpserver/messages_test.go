package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

const selectedSentinel = "selected-attachment-sentinel"

// selectedBody is a plain synthetic message, or with files a multipart one
// whose text comes first and each file is an attachment holding the
// sentinel.
func selectedBody(subject, text string, files ...string) string {
	header := "From: Sender <sender@example.test>\r\nTo: Owner <owner@croton.test>\r\nSubject: " + subject + "\r\nDate: Thu, 01 Jan 2026 00:00:00 +0000\r\n"
	if len(files) == 0 {
		return header + "Content-Type: text/plain; charset=utf-8\r\n\r\n" + text + "\r\n"
	}
	body := header + "Content-Type: multipart/mixed; boundary=selected\r\n\r\n"
	if text != "" {
		body += "--selected\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + text + "\r\n"
	}
	for _, file := range files {
		body += "--selected\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"" + file + "\"\r\n\r\n" +
			base64.StdEncoding.EncodeToString([]byte(selectedSentinel)) + "\r\n"
	}
	return body + "--selected--\r\n"
}

// selectedMailboxes holds INBOX UIDs 1 to 4, a message filed in Folders/Work
// whose file is an attachment, one each in Folders/Old, Folders/Gone and
// Folders/Emptied and three in Folders/Slow.
func selectedMailboxes() []testkit.MailboxSeed {
	seed := func(uid uint32, subject string) testkit.MessageSeed {
		return testkit.MessageSeed{UID: uid, Body: selectedBody(subject, "Synthetic "+strings.ToLower(subject)+" body")}
	}
	return []testkit.MailboxSeed{
		{Name: "INBOX", UIDValidity: 8101, Messages: []testkit.MessageSeed{seed(1, "Inbox one"), seed(2, "Inbox two"), seed(3, "Inbox three"), seed(4, "Inbox four")}},
		{Name: "Folders", Attributes: []string{`\Noselect`}},
		{Name: "Folders/Work", UIDValidity: 8102, Messages: []testkit.MessageSeed{{UID: 1, Body: selectedBody("Invoice", "Synthetic invoice body", "invoice.pdf")}}},
		{Name: "Folders/Old", UIDValidity: 8103, Messages: []testkit.MessageSeed{seed(1, "Old one")}},
		{Name: "Folders/Slow", UIDValidity: 8104, Messages: []testkit.MessageSeed{seed(1, "Slow one"), seed(2, "Slow two"), seed(3, "Slow three")}},
		{Name: "Folders/Gone", UIDValidity: 8105, Messages: []testkit.MessageSeed{seed(1, "Gone one")}},
		{Name: "Folders/Emptied", UIDValidity: 8106, Messages: []testkit.MessageSeed{seed(1, "Emptied one")}},
	}
}

// selectedIDs maps "mailbox/uid" to the opaque ID search_mail returns.
func selectedIDs(t *testing.T, session *mcp.ClientSession) map[string]string {
	t.Helper()
	ids := map[string]string{}
	call := func(name string, arguments map[string]any, target any) { callJSON(t, session, name, arguments, target) }
	for mailbox, uids := range threadSentIDs(t, call, "INBOX", "Folders/Work", "Folders/Old", "Folders/Slow", "Folders/Gone", "Folders/Emptied") {
		for uid, id := range uids {
			ids[fmt.Sprintf("%s/%d", mailbox, uid)] = id
		}
	}
	return ids
}

// getSelected calls get_messages and requires a bounded result, free of
// attachment bytes, whose rows keep the requested IDs in order and that
// always carries truncated.
func getSelected(t *testing.T, session *mcp.ClientSession, ids ...string) getMessagesResult {
	t.Helper()
	called := callTool(t, session, getMessagesTool, map[string]any{"messageIds": ids})
	text := resultText(t, called)
	if len(text) > maxToolResultBytes || !strings.Contains(text, `"truncated":`) || strings.Contains(text, selectedSentinel) ||
		strings.Contains(text, base64.StdEncoding.EncodeToString([]byte(selectedSentinel))) {
		t.Fatalf("get_messages result of %d bytes: %.300s", len(text), text)
	}
	var result getMessagesResult
	decodeResult(t, called, &result)
	if len(result.Results) != len(ids) {
		t.Fatalf("get_messages returned %d rows for %d IDs", len(result.Results), len(ids))
	}
	for index, row := range result.Results {
		if row.ID != ids[index] || (row.Status == selectedMessageOK) != (row.Message != nil) || (row.Status == selectedMessageError) != (row.Code != "") {
			t.Fatalf("row %d = %+v, want id %q", index, row, ids[index])
		}
	}
	return result
}

// rowStatuses renders each row as its status, with an error's code.
func rowStatuses(result getMessagesResult) string {
	var statuses []string
	for _, row := range result.Results {
		statuses = append(statuses, strings.TrimSuffix(row.Status+":"+row.Code, ":"))
	}
	return strings.Join(statuses, " ")
}

// holdSlow holds every UID FETCH in Folders/Slow while armed, until the
// returned release runs, and closes held once the first is held. Register
// release once the server has started, so it runs before the server closes.
func holdSlow(options *testkit.StatefulOptions, server **testkit.Server, armed *atomic.Bool) (release func(), held <-chan struct{}) {
	gate, holding := make(chan struct{}), make(chan struct{})
	var holdOnce, releaseOnce sync.Once
	options.BeforeUIDFetch = func() {
		if armed.Load() && lastExamined(*server) == "Folders/Slow" {
			holdOnce.Do(func() { close(holding) })
			<-gate
		}
	}
	return func() { releaseOnce.Do(func() { close(gate) }) }, holding
}

// fetchedText reports whether the last command fetched a message's first
// body section, its text here.
func fetchedText(server *testkit.Server) bool {
	commands := server.Commands()
	return strings.Contains(strings.ToUpper(commands[len(commands)-1].Raw), "BODY.PEEK[1]")
}

func TestGetMessages(t *testing.T) {
	t.Parallel()

	// Three IDs across two folders come back in request order, each as
	// get_message returns it, from EXAMINE, BODYSTRUCTURE and PEEK reads
	// alone: no attachment bytes and no flag change.
	t.Run("Read", func(t *testing.T) {
		t.Parallel()

		f := newThreadSentFixture(t, &testkit.StatefulOptions{Mailboxes: selectedMailboxes()}, bridge.BoundsPatch{}, 0)
		session := connectTestClient(t, Options{Mail: f.adapter})
		ids := selectedIDs(t, session)
		snapshot := f.server.Snapshot()

		requested := []string{ids["INBOX/3"], ids["Folders/Work/1"], ids["INBOX/1"]}
		before := len(f.server.Commands())
		result := getSelected(t, session, requested...)
		commands := requireWire(t, f.server, before, true)
		if rowStatuses(result) != "ok ok ok" || result.Truncated {
			t.Fatalf("rows = %s, truncated %v", rowStatuses(result), result.Truncated)
		}
		want := []struct {
			mailbox     string
			uidValidity uint32
			subject     string
			text        string
		}{{"INBOX", 8101, "Inbox three", "Synthetic inbox three body"}, {"Folders/Work", 8102, "Invoice", "Synthetic invoice body"}, {"INBOX", 8101, "Inbox one", "Synthetic inbox one body"}}
		for index, row := range result.Results {
			message := row.Message
			if message.ID != requested[index] || message.Mailbox != want[index].mailbox || message.UIDValidity != want[index].uidValidity || message.UID == 0 ||
				message.Headers.Subject != want[index].subject || message.Headers.From != "Sender <sender@example.test>" || !strings.Contains(message.Text, want[index].text) || message.TextSource != "plain" {
				t.Fatalf("row %d message = %+v", index, message)
			}
		}
		if attachments := result.Results[1].Message.Attachments; len(attachments) != 1 || attachments[0].Filename != "invoice.pdf" || attachments[0].Disposition != "attachment" {
			t.Fatalf("invoice attachments = %+v", attachments)
		}

		// The only body sections read are each message's text; the
		// invoice's file, section 2, is never fetched.
		structures, sections := 0, []string{}
		for _, command := range commands {
			upper := strings.ToUpper(command.Raw)
			if command.Name == "SELECT" {
				t.Fatalf("read selected a mailbox read-write: %q", command.Raw)
			}
			if strings.Contains(upper, "BODYSTRUCTURE") {
				structures++
			}
			for _, match := range fetchSection.FindAllStringSubmatch(upper, -1) {
				if !headerSection.MatchString(match[1]) {
					sections = append(sections, match[0])
				}
			}
		}
		if structures != 3 || fmt.Sprint(sections) != "[BODY.PEEK[1] BODY.PEEK[1] BODY.PEEK[1]]" {
			t.Fatalf("get_messages read %d structures and sections %v", structures, sections)
		}
		if fmt.Sprint(examined(f.server, before)) != "[INBOX INBOX Folders/Work Folders/Work INBOX INBOX]" {
			t.Fatalf("examined %v", examined(f.server, before))
		}
		if !reflect.DeepEqual(f.server.Snapshot(), snapshot) {
			t.Fatal("get_messages changed mailbox state")
		}

		// Each message is exactly what get_message returns for its ID.
		for index, id := range requested {
			var single getMessageResult
			callJSON(t, session, "get_message", map[string]any{"messageId": id}, &single)
			if !reflect.DeepEqual(&single, result.Results[index].Message) {
				t.Fatalf("row %d = %+v, get_message = %+v", index, result.Results[index].Message, single)
			}
		}
	})

	// A stale, a missing, an oversized and a held message each fail their
	// own row, and their neighbours are still read.
	t.Run("Isolation", func(t *testing.T) {
		t.Parallel()

		var armed atomic.Bool
		var server *testkit.Server
		// As Bridge does, the fixture refuses a UID SEARCH in an empty
		// mailbox.
		options := &testkit.StatefulOptions{Mailboxes: selectedMailboxes(), RefuseEmptyUIDSearch: true}
		release, _ := holdSlow(options, &server, &armed)
		f := newThreadSentFixture(t, options, bridge.BoundsPatch{}, 0)
		server = f.server
		t.Cleanup(release)
		session := connectTestClient(t, Options{Mail: f.adapter, messageReadTimeout: 300 * time.Millisecond})
		ids := selectedIDs(t, session)

		if err := f.server.ReplaceUIDValidity("Folders/Old", 9103); err != nil {
			t.Fatal(err)
		}
		if err := f.server.RemoveMailbox("Folders/Gone"); err != nil {
			t.Fatal(err)
		}
		if err := f.server.RemoveMessage("Folders/Emptied", 1); err != nil {
			t.Fatal(err)
		}
		if err := f.server.RemoveMessage("INBOX", 2); err != nil {
			t.Fatal(err)
		}
		// A header beyond the 16 KiB header bound.
		if err := f.server.SetMessageBody("INBOX", 3, "X-Synthetic-Pad: "+strings.Repeat("p", 20<<10)+"\r\n"+selectedBody("Inbox three", "Synthetic")); err != nil {
			t.Fatal(err)
		}
		armed.Store(true)

		before := len(f.server.Commands())
		started := time.Now()
		result := getSelected(t, session, ids["INBOX/1"], ids["Folders/Old/1"], ids["Folders/Gone/1"], ids["Folders/Emptied/1"], ids["INBOX/2"], ids["INBOX/3"], ids["Folders/Slow/1"], ids["INBOX/4"])
		if elapsed := time.Since(started); elapsed > 4*time.Second {
			t.Fatalf("get_messages took %v; the item cap did not end the held read", elapsed)
		}
		requireWire(t, f.server, before, true)
		if got := rowStatuses(result); got != "ok error:stale_id error:not_found error:not_found error:not_found error:bounds_exceeded error:timed_out ok" || result.Truncated {
			t.Fatalf("rows = %s, truncated %v", got, result.Truncated)
		}
		if result.Results[0].Message.Headers.Subject != "Inbox one" || result.Results[7].Message.Headers.Subject != "Inbox four" {
			t.Fatalf("neighbours = %+v and %+v", result.Results[0].Message, result.Results[7].Message)
		}
		// get_message still searches the emptied mailbox, and Bridge's
		// refusal leaves it unavailable.
		before = len(f.server.Commands())
		requireToolError(t, callTool(t, session, "get_message", map[string]any{"messageId": ids["Folders/Emptied/1"]}), errUnavailable)
		if !slices.ContainsFunc(f.server.Commands()[before:], func(command testkit.Command) bool {
			return strings.HasPrefix(strings.ToUpper(testkit.ParseTranscriptCommand(command).Verb), "UID SEARCH")
		}) {
			t.Fatal("get_message did not search the emptied mailbox")
		}
		// get_message still reports a removed mailbox as unavailable.
		requireToolError(t, callTool(t, session, "get_message", map[string]any{"messageId": ids["Folders/Gone/1"]}), errUnavailable)
	})

	// A LIST that checks a refused mailbox and is held past the message's
	// cap times that message out alone.
	t.Run("Listing", func(t *testing.T) {
		t.Parallel()

		var armed atomic.Bool
		gate := make(chan struct{})
		options := &testkit.StatefulOptions{Mailboxes: selectedMailboxes()}
		options.BeforeList = func() {
			if armed.Load() {
				<-gate
			}
		}
		f := newThreadSentFixture(t, options, bridge.BoundsPatch{}, 0)
		t.Cleanup(func() { close(gate) })
		session := connectTestClient(t, Options{Mail: f.adapter, messageReadTimeout: 300 * time.Millisecond})
		ids := selectedIDs(t, session)
		if err := f.server.RemoveMailbox("Folders/Gone"); err != nil {
			t.Fatal(err)
		}
		armed.Store(true)

		result := getSelected(t, session, ids["INBOX/1"], ids["Folders/Gone/1"], ids["INBOX/4"])
		if got := rowStatuses(result); got != "ok error:timed_out ok" || result.Truncated {
			t.Fatalf("rows = %s, truncated %v", got, result.Truncated)
		}

		// get_message sends no LIST, so the held one cannot change its
		// unavailable.
		before := len(f.server.Commands())
		requireToolError(t, callTool(t, session, "get_message", map[string]any{"messageId": ids["Folders/Gone/1"]}), errUnavailable)
		if listed(f.server, before) {
			t.Fatal("get_message listed mailboxes")
		}
	})

	// Over a public listener, the call's read budget running out while a
	// message is held times that message out and skips every later one,
	// unread.
	t.Run("Budget", func(t *testing.T) {
		t.Parallel()

		var armed atomic.Bool
		var server *testkit.Server
		options := &testkit.StatefulOptions{Mailboxes: selectedMailboxes()}
		release, _ := holdSlow(options, &server, &armed)
		server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: options})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Close() })
		t.Cleanup(release)
		// Under the 4s item cap, so only the budget ends the held read.
		budget := 2500
		_, endpoint := serveReads(t, server, true, bridge.BoundsPatch{ReadTimeoutMs: &budget}, nil, 0, threadReadAccess)
		session := seenClient(t, endpoint, "reader.test", "2026-07-28")
		ids := selectedIDs(t, session)
		armed.Store(true)

		before := len(server.Commands())
		result := getSelected(t, session, ids["INBOX/1"], ids["Folders/Slow/1"], ids["INBOX/4"], ids["Folders/Old/1"])
		if got := rowStatuses(result); got != "ok error:timed_out skipped skipped" || !result.Truncated {
			t.Fatalf("rows = %s, truncated %v", got, result.Truncated)
		}
		if got := fmt.Sprint(examined(server, before)); got != "[INBOX INBOX Folders/Slow]" {
			t.Fatalf("examined %s; a skipped message was read", got)
		}
	})

	// Over stdio, which sets no deadline, the call's own read deadline ends
	// a run of held messages: later messages are skipped, not each given a
	// fresh cap.
	t.Run("Deadline", func(t *testing.T) {
		t.Parallel()

		var armed atomic.Bool
		var server *testkit.Server
		options := &testkit.StatefulOptions{Mailboxes: selectedMailboxes()}
		release, _ := holdSlow(options, &server, &armed)
		f := newThreadSentFixture(t, options, bridge.BoundsPatch{}, 0)
		server = f.server
		t.Cleanup(release)
		session := connectTestClient(t, Options{Mail: f.adapter, messageReadTimeout: 300 * time.Millisecond, messagesDeadline: 800 * time.Millisecond})
		ids := selectedIDs(t, session)
		armed.Store(true)

		before := len(f.server.Commands())
		started := time.Now()
		result := getSelected(t, session, ids["Folders/Slow/1"], ids["Folders/Slow/2"], ids["Folders/Slow/3"], ids["INBOX/1"], ids["INBOX/4"])
		if elapsed := time.Since(started); elapsed > 2*time.Second {
			t.Fatalf("get_messages took %v past its 800ms deadline", elapsed)
		}
		statuses := strings.Fields(rowStatuses(result))
		if statuses[0] != "error:timed_out" || statuses[3] != "skipped" || statuses[4] != "skipped" || !result.Truncated {
			t.Fatalf("rows = %v, truncated %v", statuses, result.Truncated)
		}
		for _, status := range statuses[1:3] {
			if status != "error:timed_out" && status != "skipped" {
				t.Fatalf("rows = %v", statuses)
			}
		}
		if slices.Contains(examined(f.server, before), "INBOX") {
			t.Fatal("a message after the deadline was read")
		}
	})

	// The wait for a session is not charged to a message's cap: a read
	// queued behind another for longer than the cap is still read.
	t.Run("Admission", func(t *testing.T) {
		t.Parallel()

		var armed atomic.Bool
		var server *testkit.Server
		options := &testkit.StatefulOptions{Mailboxes: selectedMailboxes()}
		release, held := holdSlow(options, &server, &armed)
		f := newThreadSentFixture(t, options, bridge.BoundsPatch{}, 0)
		server = f.server
		t.Cleanup(release)
		session := connectTestClient(t, Options{Mail: f.adapter, messageReadTimeout: 300 * time.Millisecond})
		ids := selectedIDs(t, session)
		armed.Store(true)

		// The one read session is held by another call for 600ms.
		occupant := connectTestClient(t, Options{Mail: f.adapter})
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = occupant.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_message", Arguments: map[string]any{"messageId": ids["Folders/Slow/1"]}})
		}()
		<-held
		time.AfterFunc(600*time.Millisecond, release)
		result := getSelected(t, session, ids["INBOX/1"])
		<-done
		if rowStatuses(result) != "ok" || result.Truncated {
			t.Fatalf("rows = %s, truncated %v", rowStatuses(result), result.Truncated)
		}
	})

	// Over a public listener, a queue that never admits the first message
	// times it out and skips the rest, unread.
	t.Run("Queue", func(t *testing.T) {
		t.Parallel()

		var armed atomic.Bool
		var server *testkit.Server
		options := &testkit.StatefulOptions{Mailboxes: selectedMailboxes()}
		release, held := holdSlow(options, &server, &armed)
		server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: options})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Close() })
		t.Cleanup(release)
		queue := 800
		_, endpoint := serveReads(t, server, true, bridge.BoundsPatch{QueueTimeoutMs: &queue}, nil, 0, threadReadAccess)
		session := seenClient(t, endpoint, "reader.test", "2026-07-28")
		ids := selectedIDs(t, session)
		armed.Store(true)

		occupant := seenClient(t, endpoint, "reader.test", "2026-07-28")
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = occupant.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_message", Arguments: map[string]any{"messageId": ids["Folders/Slow/1"]}})
		}()
		<-held
		before := len(server.Commands())
		result := getSelected(t, session, ids["INBOX/1"], ids["INBOX/4"])
		read := examined(server, before)
		release()
		<-done
		if got := rowStatuses(result); got != "error:timed_out skipped" || !result.Truncated {
			t.Fatalf("rows = %s, truncated %v", got, result.Truncated)
		}
		if len(read) != 0 {
			t.Fatalf("examined %v while the queue was full", read)
		}
	})

	// Shrinking halves the longest text first, then attachment lists, and
	// finally replaces the largest message, keeping every row in order.
	t.Run("Shrink", func(t *testing.T) {
		t.Parallel()

		messages := make([]testkit.MessageSeed, 9)
		for index := range messages {
			messages[index] = testkit.MessageSeed{UID: uint32(index + 1), Body: selectedBody(fmt.Sprintf("Shrink %d", index+1), "Synthetic")}
		}
		f := newThreadSentFixture(t, &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{{Name: "INBOX", UIDValidity: 8201, Messages: messages}}},
			bridge.BoundsPatch{MaxMimeParts: bridge.Int(120), MaxAttachmentCount: bridge.Int(100)}, 0)
		session := connectTestClient(t, Options{Mail: f.adapter})
		ids := threadSentIDs(t, func(name string, arguments map[string]any, target any) { callJSON(t, session, name, arguments, target) }, "INBOX")["INBOX"]

		// Texts of 70,000 and 40,000 bytes: halving the longer one fits.
		long, short := strings.Repeat("l", 70000), strings.Repeat("s", 40000)
		for uid, text := range map[uint32]string{1: long, 2: short} {
			if err := f.server.SetMessageBody("INBOX", uid, selectedBody(fmt.Sprintf("Shrink %d", uid), text)); err != nil {
				t.Fatal(err)
			}
		}
		var shorter getMessageResult
		callJSON(t, session, "get_message", map[string]any{"messageId": ids[2]}, &shorter)
		result := getSelected(t, session, ids[1], ids[2])
		halved, kept := result.Results[0].Message, result.Results[1].Message
		if rowStatuses(result) != "ok ok" || !result.Truncated || halved.Truncation != (messageTruncation{Output: true}) || !halved.Truncated ||
			len(halved.Text) > len(long)/2 || len(halved.Text) < len(long)/4 || !strings.HasPrefix(long, halved.Text) || !reflect.DeepEqual(kept, &shorter) {
			t.Fatalf("text shrink = %s, truncated %v: first %d bytes %+v, second %d bytes %+v", rowStatuses(result), result.Truncated, len(halved.Text), halved.Truncation, len(kept.Text), kept.Truncation)
		}

		// Four lists of 100 long file names, beside one short text: the text
		// goes first, then the longest lists are halved, one at a time.
		files := make([]string, 100)
		for index := range files {
			files[index] = fmt.Sprintf("%03d-%s.bin", index, strings.Repeat("f", 200))
		}
		for uid := uint32(3); uid <= 6; uid++ {
			text := ""
			if uid == 3 {
				text = strings.Repeat("t", 2000)
			}
			if err := f.server.SetMessageBody("INBOX", uid, selectedBody(fmt.Sprintf("Shrink %d", uid), text, files...)); err != nil {
				t.Fatal(err)
			}
		}
		result = getSelected(t, session, ids[3], ids[4], ids[5], ids[6])
		if rowStatuses(result) != "ok ok ok ok" || !result.Truncated {
			t.Fatalf("attachment shrink = %s, truncated %v", rowStatuses(result), result.Truncated)
		}
		lists := []int{}
		for index, row := range result.Results {
			message := row.Message
			cut := len(message.Attachments) < len(files)
			if message.Text != "" || len(message.Attachments) != len(files) && len(message.Attachments) != len(files)/2 || message.Truncation.Output != (cut || index == 0) || message.Truncated != message.Truncation.Output {
				t.Fatalf("row %d: text %d bytes, %d attachments, truncation %+v", index, len(message.Text), len(message.Attachments), message.Truncation)
			}
			lists = append(lists, len(message.Attachments))
		}
		// Equal lists are halved in row order, so the halved ones lead.
		if !slices.Contains(lists, len(files)/2) || !slices.IsSorted(lists) {
			t.Fatalf("attachment lists = %v, want the first ones halved", lists)
		}

		// Subjects of 12,000 and 10,000 '<', six JSON bytes each, cannot
		// shrink: the larger message becomes a bounds_exceeded row.
		for uid, subject := range map[uint32]string{7: strings.Repeat("<", 12000), 8: strings.Repeat("<", 10000)} {
			if err := f.server.SetMessageBody("INBOX", uid, selectedBody(subject, "Synthetic")); err != nil {
				t.Fatal(err)
			}
		}
		result = getSelected(t, session, ids[7], ids[8], ids[9])
		if got := rowStatuses(result); got != "error:bounds_exceeded ok ok" || !result.Truncated || len(result.Results[1].Message.Headers.Subject) != 10000 || result.Results[2].Message.Headers.Subject != "Shrink 9" {
			t.Fatalf("replacing shrink = %s, truncated %v", got, result.Truncated)
		}
	})

	// Every malformed selection is refused before any Bridge command.
	t.Run("Arguments", func(t *testing.T) {
		t.Parallel()

		f := newThreadSentFixture(t, &testkit.StatefulOptions{Mailboxes: selectedMailboxes()}, bridge.BoundsPatch{}, 0)
		eleven := make([]string, maxSelectedMessages+1)
		for index := range eleven {
			eleven[index] = fmt.Sprintf("opaque-%d", index)
		}
		elevenJSON, err := json.Marshal(map[string]any{"messageIds": eleven})
		if err != nil {
			t.Fatal(err)
		}
		for _, arguments := range []string{
			``, `{}`, `{"messageIds":null}`, `{"messageIds":[]}`, `{"messageIds":"opaque-a"}`,
			`{"messageIds":["opaque-a","opaque-a"]}`, string(elevenJSON), `{"messageIds":[""]}`, `{"messageIds":[" \t"]}`,
			`{"messageIds":["opaque-a",null]}`, `{"messageIds":[1]}`, `{"messageIds":["` + strings.Repeat("a", maxMessageIDArgumentBytes+1) + `"]}`,
			`{"messageIds":["opaque-a"],"limit":1}`, `{"MessageIds":["opaque-a"]}`, `{"messageIds":["opaque-a"],"messageIds":["opaque-b"]}`,
		} {
			if _, code := runGetMessages(t.Context(), Options{Mail: f.adapter}, json.RawMessage(arguments)); code != errInvalidArgument {
				t.Fatalf("%.80s returned %q, want %q", arguments, code, errInvalidArgument)
			}
		}
		if commands := f.server.Commands(); len(commands) != 0 {
			t.Fatalf("a refused selection reached Bridge: %d commands", len(commands))
		}
	})

	// Over HTTP, a bearer without mail.read cannot call it, and
	// a grant revoked between two messages fails the call before the second
	// is examined.
	t.Run("Grants", func(t *testing.T) {
		t.Parallel()

		var revoked, armed atomic.Bool
		var server *testkit.Server
		options := &testkit.StatefulOptions{Mailboxes: selectedMailboxes()}
		options.BeforeUIDFetch = func() {
			if armed.Load() && fetchedText(server) {
				revoked.Store(true)
			}
		}
		server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: options})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Close() })
		_, endpoint := serveReads(t, server, true, bridge.BoundsPatch{}, nil, 0, func(token string) (owneroauth.BearerAccess, bool) {
			access, ok := authorizeGroupToken(token)
			return access, ok && !revoked.Load()
		})
		reader := seenClient(t, endpoint, "reader.test", "2026-07-28")
		ids := selectedIDs(t, reader)

		organizer := seenClient(t, endpoint, "organize.test", "2026-07-28")
		before := len(server.Commands())
		requireToolError(t, callTool(t, organizer, getMessagesTool, map[string]any{"messageIds": []string{ids["INBOX/1"]}}), errAccessDenied)
		if len(server.Commands()) != before {
			t.Fatal("an ungranted call reached Bridge")
		}

		armed.Store(true)
		requireToolError(t, callTool(t, reader, getMessagesTool, map[string]any{"messageIds": []string{ids["INBOX/1"], ids["INBOX/4"]}}), errAccessDenied)
		if got := fmt.Sprint(examined(server, before)); got != "[INBOX INBOX]" {
			t.Fatalf("examined %s after the grant was revoked", got)
		}
	})

	// A session that reopens as another login between two messages fails
	// the call before any command runs under that login, so no result
	// combines two accounts.
	t.Run("Login", func(t *testing.T) {
		t.Parallel()

		var armed atomic.Bool
		var f *threadSentFixture
		options := &testkit.StatefulOptions{Mailboxes: selectedMailboxes()}
		options.BeforeUIDFetch = func() {
			if fetchedText(f.server) && armed.CompareAndSwap(true, false) {
				if err := f.login("other@croton.test"); err != nil {
					panic(err)
				}
				if _, err := f.server.InjectFault(testkit.MutationFault{Command: "EXAMINE"}); err != nil {
					panic(err)
				}
			}
		}
		f = newThreadSentFixture(t, options, bridge.BoundsPatch{}, 0)
		session := connectTestClient(t, Options{Mail: f.adapter})
		ids := selectedIDs(t, session)

		before := len(f.server.Commands())
		armed.Store(true)
		requireToolError(t, callTool(t, session, getMessagesTool, map[string]any{"messageIds": []string{ids["INBOX/1"], ids["Folders/Work/1"], ids["INBOX/4"]}}), errStaleID)
		commands := f.server.Commands()[before:]
		last := slices.IndexFunc(commands, func(command testkit.Command) bool { return command.Name == "LOGIN" })
		if last < 0 || slices.ContainsFunc(commands[last:], func(command testkit.Command) bool { return command.Name == "EXAMINE" || command.Name == "UID" }) {
			t.Fatalf("a command ran under the other login: %v", examined(f.server, before))
		}
		if got := fmt.Sprint(examined(f.server, before)); got != "[INBOX INBOX Folders/Work]" {
			t.Fatalf("examined %s, want the first message, then the dropped EXAMINE", got)
		}
	})

	// The caller's cancellation and a Bridge failure that a replay does not
	// cure each fail the whole call, keeping no message read before it.
	t.Run("Failure", func(t *testing.T) {
		t.Parallel()

		var armed, drop atomic.Bool
		var server *testkit.Server
		options := &testkit.StatefulOptions{Mailboxes: selectedMailboxes()}
		release, _ := holdSlow(options, &server, &armed)
		// Once the first message's text is read, the next EXAMINE and its
		// replay drop.
		slow := options.BeforeUIDFetch
		options.BeforeUIDFetch = func() {
			if fetchedText(server) && drop.CompareAndSwap(true, false) {
				for range 2 {
					if _, err := server.InjectFault(testkit.MutationFault{Command: "EXAMINE"}); err != nil {
						panic(err)
					}
				}
			}
			slow()
		}
		f := newThreadSentFixture(t, options, bridge.BoundsPatch{}, 0)
		server = f.server
		t.Cleanup(release)
		session := connectTestClient(t, Options{Mail: f.adapter})
		ids := selectedIDs(t, session)
		armed.Store(true)

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		before := len(f.server.Commands())
		go func() {
			for !slices.Contains(examined(f.server, before), "Folders/Slow") {
				time.Sleep(10 * time.Millisecond)
			}
			cancel()
		}()
		arguments, err := json.Marshal(map[string]any{"messageIds": []string{ids["INBOX/1"], ids["Folders/Slow/1"], ids["INBOX/4"]}})
		if err != nil {
			t.Fatal(err)
		}
		if result, code := runGetMessages(ctx, Options{Mail: f.adapter}, arguments); code != errCanceled || result != nil {
			t.Fatalf("a canceled call returned %v, %q", result, code)
		}
		if got := fmt.Sprint(examined(f.server, before)); got != "[INBOX INBOX Folders/Slow]" {
			t.Fatalf("examined %s after cancellation", got)
		}

		before = len(f.server.Commands())
		drop.Store(true)
		requireToolError(t, callTool(t, session, getMessagesTool, map[string]any{"messageIds": []string{ids["INBOX/1"], ids["INBOX/4"]}}), errUnavailable)
		if got := fmt.Sprint(examined(f.server, before)); got != "[INBOX INBOX INBOX INBOX]" {
			t.Fatalf("examined %s, want the first message, then the second's dropped EXAMINE and replay", got)
		}
	})
}
