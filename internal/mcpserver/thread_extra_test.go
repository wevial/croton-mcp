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
	"github.com/wevial/croton-mcp/internal/owneroauth"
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
		return testkit.MailboxSeed{Name: name, Attributes: attributes, UIDValidity: threadSentUIDValidity, Messages: []testkit.MessageSeed{
			link,
			threadSentMessage(8, "Re: Project plan", "<stranger-"+strings.ToLower(strings.ReplaceAll(name, "/", "-"))+"@croton.test>", "", ""),
			threadSentMessage(9, "Unrelated", "<inner-"+strings.ToLower(strings.ReplaceAll(name, "/", "-"))+"@croton.test>", "<re-<plan@croton.test>", ""),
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

// lastExamined is the mailbox of the last EXAMINE the server recorded.
func lastExamined(server *testkit.Server) string {
	commands := server.Commands()
	for index := len(commands) - 1; index >= 0; index-- {
		if commands[index].Name == "EXAMINE" {
			return examinedMailbox(commands[index])
		}
	}
	return ""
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
		access := func(string) (owneroauth.BearerAccess, bool) {
			return owneroauth.BearerAccess{Client: "thread-client.test", Scopes: []string{owneroauth.ScopeRead}}, true
		}
		_, endpoint := serveReads(t, server, true, bridge.BoundsPatch{}, nil, 0, access)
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
		keys := map[string]bool{}
		for _, node := range thread.Nodes {
			keys[node.Key] = true
		}
		if len(keys) != 4 || !keys[anchor] {
			t.Fatalf("node keys = %v, want four distinct keys with the anchor's", keys)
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
		f = newThreadSentFixture(t, options, bridge.BoundsPatch{})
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
		// every later folder.
		held := make(chan struct{})
		var budgetServer *testkit.Server
		budgetOptions := &testkit.StatefulOptions{Mailboxes: threadExtraMailboxes()}
		budgetOptions.BeforeUIDSearch = func() {
			if lastExamined(budgetServer) == "Stalled" {
				<-held
			}
		}
		budgetServer, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: budgetOptions})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = budgetServer.Close() })
		t.Cleanup(func() { close(held) })
		access := func(string) (owneroauth.BearerAccess, bool) {
			return owneroauth.BearerAccess{Client: "thread-client.test", Scopes: []string{owneroauth.ScopeRead}}, true
		}
		budget := 1500
		_, endpoint := serveReads(t, budgetServer, true, bridge.BoundsPatch{ReadTimeoutMs: &budget}, nil, 0, access)
		remote := seenClient(t, endpoint, "reader.test", "2026-07-28")
		remoteCall := func(name string, arguments map[string]any, target any) { callJSON(t, remote, name, arguments, target) }
		remoteAnchor := threadSentIDs(t, remoteCall, "INBOX")["INBOX"][7]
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

		f := newThreadSentFixture(t, &testkit.StatefulOptions{Mailboxes: threadExtraMailboxes()}, bridge.BoundsPatch{})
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
		f = newThreadSentFixture(t, options, bridge.BoundsPatch{})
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

		f := newThreadSentFixture(t, &testkit.StatefulOptions{Mailboxes: threadExtraMailboxes()}, bridge.BoundsPatch{})
		session := connectTestClient(t, Options{Mail: f.adapter})
		call := func(name string, arguments map[string]any, target any) []byte {
			return callJSON(t, session, name, arguments, target)
		}
		anchor := threadSentIDs(t, func(name string, arguments map[string]any, target any) { call(name, arguments, target) }, "INBOX")["INBOX"][7]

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
	})
}
