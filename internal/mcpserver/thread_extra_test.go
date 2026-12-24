package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// threadExtraMailboxes is the fixture namespace, all under one UIDVALIDITY:
// INBOX holds the anchor at UID 7, a same-subject stranger and a stranger
// naming the anchor in another case. Gesendet holds \Sent and the reply whose
// subject changed; Archive and Folders/Tax hold a filed link at UID 7, below
// the \Noselect root Folders; Stalled holds one more. Each but INBOX also
// holds a same-subject stranger and one that holds the anchor's ID only
// inside another ID.
func threadExtraMailboxes() []testkit.MailboxSeed {
	filed := func(name string, attributes []string, link testkit.MessageSeed) testkit.MailboxSeed {
		slug := strings.ToLower(strings.ReplaceAll(name, "/", "-"))
		return testkit.MailboxSeed{Name: name, Attributes: attributes, UIDValidity: threadSentUIDValidity, Messages: []testkit.MessageSeed{
			link,
			threadSentMessage(8, "Re: Project plan", "<stranger-"+slug+"@croton.test>", "", ""),
			threadSentMessage(9, "Unrelated", "<inner-"+slug+"@croton.test>", "<re-<plan@croton.test>", ""),
		}}
	}
	return []testkit.MailboxSeed{
		{Name: "INBOX", UIDValidity: threadSentUIDValidity, Messages: []testkit.MessageSeed{
			threadSentMessage(7, "Project plan", "<plan@croton.test>", "", ""),
			threadSentMessage(8, "Re: Project plan", "<stranger@croton.test>", "", ""),
			threadSentMessage(9, "Unrelated", "<case@croton.test>", "<PLAN@croton.test>", ""),
		}},
		filed("Gesendet", []string{`\Sent`}, threadSentMessage(7, "Budget numbers", "<reply@croton.test>", "<plan@croton.test>", "<plan@croton.test>")),
		filed("Archive", nil, threadSentMessage(7, "Filed note", "<archived@croton.test>", "<plan@croton.test>", "<plan@croton.test>")),
		{Name: "Folders", Attributes: []string{`\Noselect`}},
		filed("Folders/Tax", nil, threadSentMessage(7, "Tax return", "<tax@croton.test>", "<reply@croton.test>", "<plan@croton.test> <reply@croton.test>")),
		filed("Stalled", nil, threadSentMessage(7, "Held", "<held@croton.test>", "<plan@croton.test>", "<plan@croton.test>")),
	}
}

func lastExamined(server *testkit.Server) string {
	commands := server.Commands()
	for index := len(commands) - 1; index >= 0; index-- {
		if commands[index].Name == "EXAMINE" {
			return examinedMailbox(commands[index])
		}
	}
	return ""
}

// lateDeadline reports its deadline while its error stays nil, as a call's
// context can just after that deadline passes.
type lateDeadline struct {
	context.Context
	deadline atomic.Int64
}

func newLateDeadline(parent context.Context, deadline time.Time) *lateDeadline {
	ctx := &lateDeadline{Context: parent}
	ctx.deadline.Store(deadline.UnixNano())
	return ctx
}

func (ctx *lateDeadline) Deadline() (time.Time, bool) { return time.Unix(0, ctx.deadline.Load()), true }

// slowAnchorSearch is a BeforeUIDFetch that holds the anchor search's read of
// UIDs 8 and 7, its third UID FETCH, for budget, as a slow runner can. A search
// under that budget ends its page at UID 9; one without it reads the anchor.
func slowAnchorSearch(budget time.Duration) func() {
	var fetches atomic.Int32
	return func() {
		if fetches.Add(1) == 3 {
			time.Sleep(budget)
		}
	}
}

func TestThreadDeadlineSpent(t *testing.T) {
	t.Parallel()

	var f *threadSentFixture
	var passing atomic.Pointer[lateDeadline]
	options := &testkit.StatefulOptions{Mailboxes: threadExtraMailboxes()}
	hold := make(chan struct{})
	options.BeforeUIDSearch = func() {
		switch lastExamined(f.server) {
		case "Stalled":
			<-hold
		case "Archive":
			if ctx := passing.Load(); ctx != nil {
				ctx.deadline.Store(time.Now().UnixNano())
			}
		}
	}
	f = newThreadSentFixture(t, options, bridge.BoundsPatch{}, 0)
	t.Cleanup(func() { close(hold) })
	deps := Options{Mail: f.adapter, threadFolderTimeout: 10 * time.Second}
	session := connectTestClient(t, deps)
	call := func(name string, arguments map[string]any, target any) { callJSON(t, session, name, arguments, target) }
	anchor := threadSentIDs(t, call, "INBOX")["INBOX"][7]

	// Stalled is held past the call's deadline, whose context has not yet
	// reported an error: Archive is skipped.
	arguments, err := json.Marshal(map[string]any{"messageId": anchor, "extraFolders": []string{"Stalled", "Archive"}})
	if err != nil {
		t.Fatal(err)
	}
	result, code := runGetThread(newLateDeadline(t.Context(), time.Now().Add(time.Second)), deps, arguments)
	if code != "" {
		t.Fatalf("get_thread returned %q", code)
	}
	thread := result.(*getThreadResult)
	want := []threadFolderStatus{{"Stalled", threadFolderTimedOut}, {"Archive", threadFolderSkipped}}
	if !slices.Equal(thread.ExtraFolderStatuses, want) {
		t.Fatalf("thread after the deadline passed = %+v, want statuses %v", thread, want)
	}

	// Archive's search succeeds as the call's deadline passes, whose context
	// has not yet reported an error: Folders/Tax is skipped.
	arguments, err = json.Marshal(map[string]any{"messageId": anchor, "extraFolders": []string{"Archive", "Folders/Tax"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := newLateDeadline(t.Context(), time.Now().Add(time.Minute))
	passing.Store(ctx)
	result, code = runGetThread(ctx, deps, arguments)
	if code != "" {
		t.Fatalf("get_thread returned %q", code)
	}
	thread = result.(*getThreadResult)
	want = []threadFolderStatus{{"Archive", threadFolderSearched}, {"Folders/Tax", threadFolderSkipped}}
	if !slices.Equal(thread.ExtraFolderStatuses, want) {
		t.Fatalf("thread after a search passed the deadline = %+v, want statuses %v", thread, want)
	}
}

func TestThreadExtraFolders(t *testing.T) {
	t.Parallel()

	t.Run("Linked", func(t *testing.T) {
		t.Parallel()

		server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &testkit.StatefulOptions{Mailboxes: threadExtraMailboxes()}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Close() })
		_, endpoint := serveReads(t, server, true, bridge.BoundsPatch{}, nil, 0, threadReadAccess)
		session := seenClient(t, endpoint, "reader.test", "2026-07-28")
		call := func(name string, arguments map[string]any, target any) {
			if raw := callJSON(t, session, name, arguments, target); strings.Contains(string(raw), "thread-sent-body-sentinel") {
				t.Fatalf("%s leaked a body", name)
			}
		}
		anchor := threadSentIDs(t, call, "INBOX")["INBOX"][7]

		before := len(server.Commands())
		var thread getThreadResult
		call("get_thread", map[string]any{"messageId": anchor, "includeSent": true, "extraFolders": []string{"Archive", "Folders/Tax"}}, &thread)
		requireWire(t, server, before, false)

		want := map[string]string{"INBOX/7": "", "Gesendet/7": "INBOX/7", "Archive/7": "INBOX/7", "Folders/Tax/7": "Gesendet/7"}
		if parents := threadParents(t, thread); fmt.Sprint(parents) != fmt.Sprint(want) {
			t.Fatalf("thread = %+v, want parents %v", thread, want)
		}
		wantStatuses := []threadFolderStatus{{"Archive", threadFolderSearched}, {"Folders/Tax", threadFolderSearched}}
		if thread.SentStatus != threadFolderSearched || !slices.Equal(thread.ExtraFolderStatuses, wantStatuses) || thread.Truncated || thread.UnavailableMembers != nil {
			t.Fatalf("thread = %+v", thread)
		}
		if searched := linkSearches(server, before); fmt.Sprint(searched) != "[INBOX Gesendet Archive Folders/Tax]" {
			t.Fatalf("link searches ran in %v, want INBOX, Gesendet, Archive then Folders/Tax once each", searched)
		}
		if slices.Contains(examined(server, before), "Stalled") {
			t.Fatal("a mailbox the call did not name was examined")
		}
		for _, mailbox := range server.Snapshot() {
			for _, message := range mailbox.Messages {
				if len(message.Flags) != 0 {
					t.Fatalf("%s UID %d flags = %v, want none", mailbox.Name, message.UID, message.Flags)
				}
			}
		}
	})

	t.Run("Partial", func(t *testing.T) {
		t.Parallel()

		release := make(chan struct{})
		var once sync.Once
		var armed atomic.Bool
		var f *threadSentFixture
		var cancelCall atomic.Pointer[context.CancelFunc]
		options := &testkit.StatefulOptions{Mailboxes: threadExtraMailboxes()}
		options.BeforeUIDSearch = func() {
			if armed.Load() && lastExamined(f.server) == "Stalled" {
				if cancel := cancelCall.Load(); cancel != nil {
					(*cancel)()
				}
				<-release
			}
		}
		f = newThreadSentFixture(t, options, bridge.BoundsPatch{}, 0)
		t.Cleanup(func() { once.Do(func() { close(release) }) })
		deps := Options{Mail: f.adapter, threadFolderTimeout: time.Second}
		session := connectTestClient(t, deps)
		call := func(name string, arguments map[string]any, target any) { callJSON(t, session, name, arguments, target) }
		anchor := threadSentIDs(t, call, "INBOX")["INBOX"][7]

		// A missing folder, one held past its cap and a healthy one.
		before := len(f.server.Commands())
		armed.Store(true)
		var thread getThreadResult
		started := time.Now()
		call("get_thread", map[string]any{"messageId": anchor, "extraFolders": []string{"Missing", "Stalled", "Archive"}}, &thread)
		if elapsed := time.Since(started); elapsed > 4*time.Second {
			t.Fatalf("get_thread took %v; the 1s folder cap did not end the held search", elapsed)
		}
		want := map[string]string{"INBOX/7": "", "Archive/7": "INBOX/7"}
		if parents := threadParents(t, thread); fmt.Sprint(parents) != fmt.Sprint(want) {
			t.Fatalf("thread = %+v, want parents %v", thread, want)
		}
		wantStatuses := []threadFolderStatus{{"Missing", threadFolderUnavailable}, {"Stalled", threadFolderTimedOut}, {"Archive", threadFolderSearched}}
		if !slices.Equal(thread.ExtraFolderStatuses, wantStatuses) || !thread.Truncated || thread.SentStatus != "" {
			t.Fatalf("thread = %+v, want statuses %v and truncated", thread, wantStatuses)
		}
		if searched := linkSearches(f.server, before); fmt.Sprint(searched) != "[INBOX Stalled Archive]" {
			t.Fatalf("link searches ran in %v", searched)
		}

		// A \Noselect root, refused at EXAMINE and listed, is unavailable.
		before = len(f.server.Commands())
		var root getThreadResult
		call("get_thread", map[string]any{"messageId": anchor, "extraFolders": []string{"Folders"}}, &root)
		if !slices.Equal(root.ExtraFolderStatuses, []threadFolderStatus{{"Folders", threadFolderUnavailable}}) || !root.Truncated || len(root.Nodes) != 1 {
			t.Fatalf("thread with a \\Noselect root = %+v", root)
		}
		if !slices.Contains(examined(f.server, before), "Folders") || fmt.Sprint(linkSearches(f.server, before)) != "[INBOX]" {
			t.Fatalf("examined %v and searched %v; want Folders refused at EXAMINE", examined(f.server, before), linkSearches(f.server, before))
		}

		// Over HTTP, the call's read budget running out while a folder is
		// held, before that folder's own cap, keeps what was read and skips
		// every later folder. The anchor is looked up in process, over the
		// same adapter its ID is bound to, so no budget cuts that search.
		held := make(chan struct{})
		var budgetServer *testkit.Server
		budgetOptions := &testkit.StatefulOptions{Mailboxes: threadExtraMailboxes()}
		budgetOptions.BeforeUIDSearch = func() {
			if lastExamined(budgetServer) == "Stalled" {
				<-held
			}
		}
		budget := 1500
		budgetOptions.BeforeUIDFetch = slowAnchorSearch(time.Duration(budget) * time.Millisecond)
		budgetServer, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: budgetOptions})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = budgetServer.Close() })
		t.Cleanup(func() { close(held) })
		budgetAdapter, endpoint := serveReads(t, budgetServer, true, bridge.BoundsPatch{ReadTimeoutMs: &budget}, nil, 0, threadReadAccess)
		remote := seenClient(t, endpoint, "reader.test", "2026-07-28")
		remoteCall := func(name string, arguments map[string]any, target any) { callJSON(t, remote, name, arguments, target) }
		local := connectTestClient(t, Options{Mail: budgetAdapter})
		remoteAnchor := threadSentIDs(t, func(name string, arguments map[string]any, target any) { callJSON(t, local, name, arguments, target) }, "INBOX")["INBOX"][7]
		before = len(budgetServer.Commands())
		var spent getThreadResult
		remoteCall("get_thread", map[string]any{"messageId": remoteAnchor, "extraFolders": []string{"Stalled", "Archive"}}, &spent)
		wantSpent := []threadFolderStatus{{"Stalled", threadFolderTimedOut}, {"Archive", threadFolderSkipped}}
		if len(spent.Nodes) != 1 || spent.Nodes[0].Key != remoteAnchor || !spent.Truncated || !slices.Equal(spent.ExtraFolderStatuses, wantSpent) {
			t.Fatalf("thread after the read budget ran out = %+v, want statuses %v", spent, wantSpent)
		}
		if searched := linkSearches(budgetServer, before); fmt.Sprint(searched) != "[INBOX Stalled]" {
			t.Fatalf("link searches ran in %v after the read budget ran out", searched)
		}

		// A held folder's own command timing out, while its cap and the
		// call's deadline still run, moves on to the next folder. A private
		// listener's request deadline running out instead keeps the anchor
		// and skips every later folder. The anchor is again looked up in
		// process, outside that deadline.
		stalled := func(commandTimeoutMs int, beforeFetch func()) *threadSentFixture {
			hold := make(chan struct{})
			var s *threadSentFixture
			options := &testkit.StatefulOptions{Mailboxes: threadExtraMailboxes(), BeforeUIDFetch: beforeFetch}
			options.BeforeUIDSearch = func() {
				if lastExamined(s.server) == "Stalled" {
					<-hold
				}
			}
			s = newThreadSentFixture(t, options, bridge.BoundsPatch{}, commandTimeoutMs)
			t.Cleanup(func() { close(hold) })
			return s
		}
		for _, tc := range []struct {
			name             string
			commandTimeoutMs int
			deadline         time.Duration
			archive          string
			want             map[string]string
			searches         string
		}{
			{"command_timeout", 1000, 10 * time.Second, threadFolderSearched, map[string]string{"INBOX/7": "", "Archive/7": "INBOX/7"}, "[INBOX Stalled Archive]"},
			{"private_deadline", 0, 2500 * time.Millisecond, threadFolderSkipped, map[string]string{"INBOX/7": ""}, "[INBOX Stalled]"},
		} {
			var beforeFetch func()
			if tc.name == "private_deadline" {
				beforeFetch = slowAnchorSearch(tc.deadline)
			}
			s := stalled(tc.commandTimeoutMs, beforeFetch)
			private := seenClient(t, timedEndpoint(t, s.adapter, false, nil, nil, threadReadAccess, tc.deadline), "reader.test", "2026-07-28")
			privateCall := func(name string, arguments map[string]any, target any) { callJSON(t, private, name, arguments, target) }
			local := connectTestClient(t, Options{Mail: s.adapter})
			privateAnchor := threadSentIDs(t, func(name string, arguments map[string]any, target any) { callJSON(t, local, name, arguments, target) }, "INBOX")["INBOX"][7]
			before = len(s.server.Commands())
			var thread getThreadResult
			privateCall("get_thread", map[string]any{"messageId": privateAnchor, "extraFolders": []string{"Stalled", "Archive"}}, &thread)
			wantStatuses := []threadFolderStatus{{"Stalled", threadFolderTimedOut}, {"Archive", tc.archive}}
			if parents := threadParents(t, thread); fmt.Sprint(parents) != fmt.Sprint(tc.want) || !thread.Truncated || !slices.Equal(thread.ExtraFolderStatuses, wantStatuses) {
				t.Fatalf("%s: thread = %+v, want parents %v and statuses %v", tc.name, thread, tc.want, wantStatuses)
			}
			if searched := linkSearches(s.server, before); fmt.Sprint(searched) != tc.searches {
				t.Fatalf("%s: link searches ran in %v, want %s", tc.name, searched, tc.searches)
			}
		}

		// The caller's cancellation while a folder is held fails the call,
		// and no later folder is searched.
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cancelCall.Store(&cancel)
		before = len(f.server.Commands())
		arguments, err := json.Marshal(map[string]any{"messageId": anchor, "extraFolders": []string{"Stalled", "Archive"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, code := runGetThread(ctx, deps, arguments); code != errCanceled {
			t.Fatalf("a canceled call returned %q, want %q", code, errCanceled)
		}
		if searched := linkSearches(f.server, before); fmt.Sprint(searched) != "[INBOX Stalled]" {
			t.Fatalf("link searches ran in %v after cancellation", searched)
		}
	})

	t.Run("Bounds", func(t *testing.T) {
		t.Parallel()

		f := newThreadSentFixture(t, &testkit.StatefulOptions{Mailboxes: threadExtraMailboxes()}, bridge.BoundsPatch{}, 0)
		session := connectTestClient(t, Options{Mail: f.adapter})
		call := func(name string, arguments map[string]any, target any) { callJSON(t, session, name, arguments, target) }
		ids := threadSentIDs(t, call, "INBOX")
		anchor := ids["INBOX"][7]

		// Invalid lists are refused before any IMAP command.
		quoted, err := json.Marshal(anchor)
		if err != nil {
			t.Fatal(err)
		}
		for _, folders := range []string{
			`[]`,
			`["Archive","Folders/Tax","Stalled","Gesendet"]`,
			`[""]`,
			`["  "]`,
			`["Arch\u0007ive"]`,
			`["Archive\n"]`,
			`["Archive \ud800"]`,
			"[\"Archive \xff\"]",
			`["INBOX","inbox"]`,
			`["Archive","Archive"]`,
			`["` + strings.Repeat("a", maxMailboxArgumentBytes+1) + `"]`,
			`"Archive"`,
		} {
			before := len(f.server.Commands())
			arguments := json.RawMessage(`{"messageId":` + string(quoted) + `,"extraFolders":` + folders + `}`)
			if _, code := runGetThread(t.Context(), Options{Mail: f.adapter}, arguments); code != errInvalidArgument {
				t.Fatalf("extraFolders %q returned %q, want %q", folders, code, errInvalidArgument)
			}
			if commands := f.server.Commands()[before:]; len(commands) != 0 {
				t.Fatalf("extraFolders %q sent %d commands", folders, len(commands))
			}
		}

		// maxMessages=1 reads only the anchor and searches nothing.
		before := len(f.server.Commands())
		var single getThreadResult
		call("get_thread", map[string]any{"messageId": anchor, "includeSent": true, "extraFolders": []string{"Archive", "Folders/Tax"}, "maxMessages": 1}, &single)
		commands := requireWire(t, f.server, before, false)
		wantSkipped := []threadFolderStatus{{"Archive", threadFolderSkipped}, {"Folders/Tax", threadFolderSkipped}}
		if len(single.Nodes) != 1 || single.Nodes[0].Key != anchor || !single.Truncated || single.SentStatus != threadFolderSkipped || !slices.Equal(single.ExtraFolderStatuses, wantSkipped) {
			t.Fatalf("maxMessages=1 thread = %+v", single)
		}
		fetches := 0
		for _, command := range commands {
			if strings.Contains(strings.ToUpper(command.Raw), "UID FETCH") {
				fetches++
			}
		}
		if fetches != 1 || listed(f.server, before) || len(linkSearches(f.server, before)) != 0 {
			t.Fatalf("maxMessages=1 sent %d FETCHes, LIST %v and link searches %v; want the anchor's read alone", fetches, listed(f.server, before), linkSearches(f.server, before))
		}

		// Naming the anchor's mailbox, in another case, or the \Sent mailbox
		// again takes its status without another search.
		before = len(f.server.Commands())
		var repeated getThreadResult
		call("get_thread", map[string]any{"messageId": anchor, "includeSent": true, "extraFolders": []string{"inbox", "Gesendet"}}, &repeated)
		if searched := linkSearches(f.server, before); fmt.Sprint(searched) != "[INBOX Gesendet]" {
			t.Fatalf("link searches ran in %v, want INBOX and Gesendet once each", searched)
		}
		wantRepeated := []threadFolderStatus{{"inbox", threadFolderSearched}, {"Gesendet", threadFolderSearched}}
		if len(repeated.Nodes) != 2 || repeated.SentStatus != threadFolderSearched || !slices.Equal(repeated.ExtraFolderStatuses, wantRepeated) || repeated.Truncated {
			t.Fatalf("thread naming searched folders again = %+v", repeated)
		}
	})

	t.Run("Identity", func(t *testing.T) {
		t.Parallel()

		// Once INBOX is searched and its one candidate read, Bridge reopens
		// as another login when the connection drops at the next folder's
		// EXAMINE, so that folder's search replays under the other login
		// and refuses.
		var armed, searchedInbox atomic.Bool
		var f *threadSentFixture
		options := &testkit.StatefulOptions{Mailboxes: threadExtraMailboxes()}
		options.BeforeUIDSearch = func() {
			commands := f.server.Commands()
			if armed.Load() && strings.Contains(strings.ToUpper(commands[len(commands)-1].Raw), "HEADER") {
				searchedInbox.Store(true)
			}
		}
		options.BeforeUIDFetch = func() {
			if searchedInbox.Load() && armed.CompareAndSwap(true, false) {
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
		anchor := threadSentIDs(t, func(name string, arguments map[string]any, target any) {
			callJSON(t, session, name, arguments, target)
		}, "INBOX")["INBOX"][7]

		before := len(f.server.Commands())
		armed.Store(true)
		requireToolError(t, callTool(t, session, "get_thread", map[string]any{"messageId": anchor, "extraFolders": []string{"Archive", "Folders/Tax"}}), errStaleID)
		var oldLogin []string
		logins := 0
		for _, command := range f.server.Commands()[before:] {
			switch {
			case command.Name == "LOGIN":
				logins++
			case logins > 0 && (command.Name == "EXAMINE" || command.Name == "UID" || command.Name == "LIST"):
				t.Fatalf("%q ran under the other login", command.Raw)
			case command.Name == "EXAMINE":
				oldLogin = append(oldLogin, examinedMailbox(command))
			}
		}
		if logins != 1 || len(oldLogin) == 0 || oldLogin[len(oldLogin)-1] != "Archive" {
			t.Fatalf("old login examined %v then %d LOGINs; want Archive's EXAMINE, then the other login once", oldLogin, logins)
		}
		if searched := linkSearches(f.server, before); fmt.Sprint(searched) != "[INBOX]" {
			t.Fatalf("link searches ran in %v, want INBOX alone", searched)
		}
	})

	t.Run("Compatibility", func(t *testing.T) {
		t.Parallel()

		f := newThreadSentFixture(t, &testkit.StatefulOptions{Mailboxes: threadExtraMailboxes()}, bridge.BoundsPatch{}, 0)
		session := framedClient(t, Options{Mail: f.adapter})
		call := func(name string, arguments map[string]any, target any) []byte {
			return callJSON(t, session, name, arguments, target)
		}
		ids := threadSentIDs(t, func(name string, arguments map[string]any, target any) { call(name, arguments, target) }, "INBOX", "Gesendet")
		anchor := ids["INBOX"][7]

		// extraFolders alone links by ID, without subject siblings, the
		// Sent LIST or a sentStatus.
		before := len(f.server.Commands())
		var linked getThreadResult
		raw := call("get_thread", map[string]any{"messageId": anchor, "extraFolders": []string{"Archive"}}, &linked)
		want := map[string]string{"INBOX/7": "", "Archive/7": "INBOX/7"}
		if parents := threadParents(t, linked); fmt.Sprint(parents) != fmt.Sprint(want) {
			t.Fatalf("thread = %+v, want parents %v", linked, want)
		}
		if strings.Contains(string(raw), "sentStatus") || !slices.Equal(linked.ExtraFolderStatuses, []threadFolderStatus{{"Archive", threadFolderSearched}}) || linked.Truncated {
			t.Fatalf("thread = %s", raw)
		}
		if listed(f.server, before) || fmt.Sprint(linkSearches(f.server, before)) != "[INBOX Archive]" {
			t.Fatalf("LIST %v, link searches %v; want INBOX and Archive alone", listed(f.server, before), linkSearches(f.server, before))
		}

		// Without extraFolders, the default gathers same-subject siblings
		// and includeSent searches Sent, neither reporting extra folders.
		var subject getThreadResult
		raw = call("get_thread", map[string]any{"messageId": anchor}, &subject)
		want = map[string]string{"INBOX/7": "", "INBOX/8": ""}
		if parents := threadParents(t, subject); fmt.Sprint(parents) != fmt.Sprint(want) || strings.Contains(string(raw), "extraFolderStatuses") || strings.Contains(string(raw), "sentStatus") {
			t.Fatalf("default thread = %s, want parents %v", raw, want)
		}
		var sent getThreadResult
		raw = call("get_thread", map[string]any{"messageId": anchor, "includeSent": true}, &sent)
		want = map[string]string{"INBOX/7": "", "Gesendet/7": "INBOX/7"}
		if parents := threadParents(t, sent); fmt.Sprint(parents) != fmt.Sprint(want) || sent.SentStatus != threadFolderSearched || strings.Contains(string(raw), "extraFolderStatuses") {
			t.Fatalf("includeSent thread = %s, want parents %v", raw, want)
		}

		// An anchor in Sent whose own search takes the last read still
		// resolves Sent by role and takes that search's status.
		before = len(f.server.Commands())
		var fromSent getThreadResult
		raw = call("get_thread", map[string]any{"messageId": ids["Gesendet"][7], "includeSent": true, "maxMessages": 2}, &fromSent)
		if len(fromSent.Nodes) != 1 || fromSent.SentStatus != threadFolderSearched || fromSent.Truncated || strings.Contains(string(raw), "extraFolderStatuses") {
			t.Fatalf("includeSent thread from Sent = %s", raw)
		}
		if !listed(f.server, before) || fmt.Sprint(linkSearches(f.server, before)) != "[Gesendet]" {
			t.Fatalf("LIST %v, link searches %v; want the Sent LIST and Gesendet once", listed(f.server, before), linkSearches(f.server, before))
		}
	})
}
