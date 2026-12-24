package mcpserver

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// threadSentUIDValidity is shared by INBOX and the localized Sent mailbox, so
// their messages differ only by mailbox.
const threadSentUIDValidity = 4242

func threadSentMessage(uid uint32, subject, messageID, inReplyTo, references string) testkit.MessageSeed {
	header := "From: Colleague <colleague@sender.test>\r\nTo: Owner <owner@croton.test>\r\nSubject: " + subject + "\r\nMessage-ID: " + messageID + "\r\n"
	if inReplyTo != "" {
		header += "In-Reply-To: " + inReplyTo + "\r\n"
	}
	if references != "" {
		header += "References: " + references + "\r\n"
	}
	return testkit.MessageSeed{UID: uid, Body: header + "\r\nthread-sent-body-sentinel\r\n"}
}

// threadSentMailboxes is the fixture namespace: INBOX holds the kickoff, the
// anchor at UID 7, a same-subject stranger and a stranger naming the anchor
// in another case. Sent is a decoy without the \Sent role; Gesendet holds it,
// with the reply whose subject changed at UID 7, a same-subject stranger and
// one that holds the anchor's ID only inside another ID.
func threadSentMailboxes(sentAttributes ...[]string) []testkit.MailboxSeed {
	inbox := testkit.MailboxSeed{Name: "INBOX", UIDValidity: threadSentUIDValidity, Messages: []testkit.MessageSeed{
		threadSentMessage(6, "Kickoff", "<kickoff@croton.test>", "", ""),
		threadSentMessage(7, "Project plan", "<plan@croton.test>", "<kickoff@croton.test>", "<kickoff@croton.test>"),
		threadSentMessage(8, "Re: Project plan", "<stranger@croton.test>", "", ""),
		threadSentMessage(9, "Unrelated", "<case@croton.test>", "<PLAN@croton.test>", ""),
	}}
	decoy := testkit.MailboxSeed{Name: "Sent", Messages: []testkit.MessageSeed{
		threadSentMessage(0, "Decoy", "<decoy@croton.test>", "<plan@croton.test>", "<plan@croton.test>"),
	}}
	mailboxes := []testkit.MailboxSeed{inbox, decoy}
	for index, attributes := range sentAttributes {
		sent := testkit.MailboxSeed{Name: "Gesendet", Attributes: attributes, UIDValidity: threadSentUIDValidity, Messages: []testkit.MessageSeed{
			threadSentMessage(7, "Budget numbers", "<reply@croton.test>", "<plan@croton.test>", "<kickoff@croton.test> <plan@croton.test>"),
			threadSentMessage(8, "Re: Project plan", "<stranger-sent@croton.test>", "", ""),
			threadSentMessage(9, "Unrelated", "<inner@croton.test>", "<re-<plan@croton.test>", ""),
		}}
		if index > 0 {
			sent.Name = "Enviados"
		}
		mailboxes = append(mailboxes, sent)
	}
	return mailboxes
}

// threadSentFixture serves options over TLS to an adapter whose credential
// helper reads a file the test can rewrite to switch logins.
type threadSentFixture struct {
	server      *testkit.Server
	adapter     *bridge.Adapter
	credentials string
}

// newThreadSentFixture's adapter has a 30s command timeout, far above any
// folder cap so only that cap can end a held command, unless commandTimeoutMs
// sets another.
func newThreadSentFixture(t *testing.T, options *testkit.StatefulOptions, bounds bridge.BoundsPatch, commandTimeoutMs int) *threadSentFixture {
	t.Helper()

	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: options})
	if err != nil {
		t.Fatalf("start fake server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })

	f := &threadSentFixture{server: server, credentials: filepath.Join(t.TempDir(), "synthetic.json")}
	if err := f.login("owner@croton.test"); err != nil {
		t.Fatal(err)
	}
	cat, err := exec.LookPath("cat")
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(server.Addr())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	f.adapter, err = bridge.NewAdapter(bridge.Config{IMAP: bridge.IMAPConfig{
		Host: host, Port: port, TLSMode: bridge.TLSModeImplicit,
		CredentialCommand: []string{cat, f.credentials},
		TLS:               bridge.TLSConfig{SPKISHA256: server.SPKISHA256()},
		ConnectTimeoutMs:  2000,
		CommandTimeoutMs:  cmp.Or(commandTimeoutMs, 30000),
	}, Bounds: bounds})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.adapter.Close() })
	return f
}

func (f *threadSentFixture) login(address string) error {
	data, err := json.Marshal(map[string]string{"username": address, "password": "synthetic"})
	if err != nil {
		return err
	}
	return os.WriteFile(f.credentials, data, 0600)
}

// threadSentIDs searches each mailbox for the opaque ID of every message,
// by mailbox and UID. A partial page, which may lack any of them, fails the
// test.
func threadSentIDs(t *testing.T, call func(string, map[string]any, any), mailboxes ...string) map[string]map[uint32]string {
	t.Helper()
	ids := map[string]map[uint32]string{}
	for _, mailbox := range mailboxes {
		var page wireSearch
		call("search_mail", map[string]any{"mailbox": mailbox}, &page)
		if page.Truncated {
			t.Fatalf("search_mail in %s returned a partial page of %d messages", mailbox, len(page.Results))
		}
		ids[mailbox] = map[uint32]string{}
		for _, item := range page.Results {
			ids[mailbox][item.UID] = item.ID
		}
	}
	return ids
}

// threadParents maps each node to "mailbox/uid" of itself and its parent.
func threadParents(t *testing.T, thread getThreadResult) map[string]string {
	t.Helper()
	locations := map[string]string{}
	for _, node := range thread.Nodes {
		if node.UIDValidity != threadSentUIDValidity {
			t.Fatalf("node identity = %+v", node)
		}
		locations[node.Key] = fmt.Sprintf("%s/%d", node.Mailbox, node.UID)
	}
	parents := map[string]string{}
	for _, node := range thread.Nodes {
		parents[locations[node.Key]] = locations[node.ParentKey]
	}
	return parents
}

// linkSearches returns the mailbox each link search since before ran in.
func linkSearches(server *testkit.Server, before int) []string {
	selected := map[int]string{}
	var searched []string
	for _, command := range server.Commands()[before:] {
		upper := strings.ToUpper(command.Raw)
		switch {
		case command.Name == "EXAMINE":
			selected[command.ConnectionID] = examinedMailbox(command)
		case strings.Contains(upper, "UID SEARCH") && strings.Contains(upper, "HEADER"):
			searched = append(searched, selected[command.ConnectionID])
		}
	}
	return searched
}

// examinedMailbox is the mailbox operand of a recorded "<tag> EXAMINE <name>".
func examinedMailbox(command testkit.Command) string {
	fields := strings.SplitN(command.Raw, " ", 3)
	return strings.Trim(fields[len(fields)-1], `"`)
}

func examined(server *testkit.Server, before int) []string {
	var names []string
	for _, command := range server.Commands()[before:] {
		if command.Name == "EXAMINE" {
			names = append(names, examinedMailbox(command))
		}
	}
	return names
}

func listed(server *testkit.Server, before int) bool {
	return slices.ContainsFunc(server.Commands()[before:], func(command testkit.Command) bool { return command.Name == "LIST" })
}

func threadReadAccess(string) (owneroauth.BearerAccess, bool) {
	return owneroauth.BearerAccess{Client: "thread-client.test", Scopes: []string{owneroauth.ScopeRead}}, true
}

func TestThreadSent(t *testing.T) {
	t.Parallel()

	t.Run("Linked", func(t *testing.T) {
		t.Parallel()

		server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &testkit.StatefulOptions{Mailboxes: threadSentMailboxes([]string{`\Sent`})}})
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
		ids := threadSentIDs(t, call, "INBOX", "Gesendet")
		anchor, reply := ids["INBOX"][7], ids["Gesendet"][7]
		if anchor == "" || reply == "" || anchor == reply {
			t.Fatalf("UID 7 keys = %q and %q, want two distinct keys", anchor, reply)
		}

		before := len(server.Commands())
		var thread getThreadResult
		call("get_thread", map[string]any{"messageId": anchor, "includeSent": true}, &thread)
		commands := requireWire(t, server, before, false)

		want := map[string]string{"INBOX/6": "", "INBOX/7": "INBOX/6", "Gesendet/7": "INBOX/7"}
		if parents := threadParents(t, thread); fmt.Sprint(parents) != fmt.Sprint(want) {
			t.Fatalf("thread = %+v, want parents %v", thread, want)
		}
		if thread.ID != anchor || thread.SentStatus != threadFolderSearched || thread.Truncated || thread.UnavailableMembers != nil {
			t.Fatalf("thread = %+v", thread)
		}
		if searched := linkSearches(server, before); fmt.Sprint(searched) != "[INBOX Gesendet]" {
			t.Fatalf("link searches ran in %v, want INBOX then Gesendet once each", searched)
		}
		if slices.Contains(examined(server, before), "Sent") {
			t.Fatal("the Sent decoy without the \\Sent role was examined")
		}
		headerReads := 0
		for _, command := range commands {
			if strings.Contains(strings.ToUpper(command.Raw), "BODY.PEEK[HEADER]") {
				headerReads++
			}
		}
		if headerReads != 5 {
			t.Fatalf("header reads = %d, want the anchor, the kickoff, the reply and two strangers", headerReads)
		}

		// The reply's own key resolves to it in Gesendet.
		var fromReply getThreadResult
		call("get_thread", map[string]any{"messageId": reply, "includeSent": true, "maxMessages": 1}, &fromReply)
		if len(fromReply.Nodes) != 1 || fromReply.Nodes[0].Key != reply || fromReply.Nodes[0].Mailbox != "Gesendet" || fromReply.Nodes[0].UID != 7 {
			t.Fatalf("thread from the reply = %+v", fromReply)
		}
		requireWire(t, server, 0, false)
		for _, mailbox := range server.Snapshot() {
			for _, message := range mailbox.Messages {
				if len(message.Flags) != 0 {
					t.Fatalf("%s UID %d flags = %v, want none", mailbox.Name, message.UID, message.Flags)
				}
			}
		}

		// \Sent is found by role alone, even under a name only a Bridge
		// aggregate view would have elsewhere.
		for _, name := range []string{"Starred", "All Mail"} {
			mailboxes := threadSentMailboxes([]string{`\Sent`})
			mailboxes[2].Name = name
			f := newThreadSentFixture(t, &testkit.StatefulOptions{Mailboxes: mailboxes}, bridge.BoundsPatch{}, 0)
			session := connectTestClient(t, Options{Mail: f.adapter})
			var thread getThreadResult
			callJSON(t, session, "get_thread", map[string]any{"messageId": threadSentIDs(t, func(tool string, arguments map[string]any, target any) {
				callJSON(t, session, tool, arguments, target)
			}, "INBOX")["INBOX"][7], "includeSent": true}, &thread)
			want := map[string]string{"INBOX/6": "", "INBOX/7": "INBOX/6", name + "/7": "INBOX/7"}
			if parents := threadParents(t, thread); fmt.Sprint(parents) != fmt.Sprint(want) || thread.SentStatus != threadFolderSearched {
				t.Fatalf("thread with \\Sent named %q = %+v, want parents %v", name, thread, want)
			}
		}
	})

	t.Run("Partial", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name       string
			attributes [][]string
			status     string
			vanish     bool
			maxFolders int
		}{
			{"absent", nil, threadFolderUnavailable, false, 0},
			{"ambiguous", [][]string{{`\Sent`}, {`\Sent`}}, threadFolderUnavailable, false, 0},
			{"timed_out", [][]string{{`\Sent`}}, threadFolderTimedOut, false, 0},
			{"vanished", [][]string{{`\Sent`}}, threadFolderUnavailable, true, 0},
			// The first LIST names INBOX, Sent and Gesendet; once Gesendet
			// vanishes, the second names INBOX and Sent twice each, past
			// three.
			{"vanished_overlisted", [][]string{{`\Sent`}}, threadFolderUnavailable, true, 3},
			// The Sent LIST names INBOX, Sent and Gesendet, past two.
			{"overlisted", [][]string{{`\Sent`}}, threadFolderUnavailable, false, 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				release := make(chan struct{})
				var once sync.Once
				options := &testkit.StatefulOptions{Mailboxes: threadSentMailboxes(tc.attributes...)}
				if tc.status == threadFolderTimedOut {
					options.BeforeList = func() { <-release }
				}
				// Gesendet is removed after the Sent LIST names it and
				// before its EXAMINE.
				var armed, listedSent, removed atomic.Bool
				var f *threadSentFixture
				if tc.vanish {
					options.BeforeList = func() { listedSent.Store(armed.Load()) }
					options.BeforeExamine = func() {
						if listedSent.CompareAndSwap(true, false) {
							removed.Store(f.server.RemoveMailbox("Gesendet") == nil)
							if tc.maxFolders > 0 && (f.server.ListTwice("INBOX") != nil || f.server.ListTwice("Sent") != nil) {
								removed.Store(false)
							}
						}
					}
				}
				var bounds bridge.BoundsPatch
				if tc.maxFolders > 0 {
					bounds.MaxFolderResults = &tc.maxFolders
				}
				f = newThreadSentFixture(t, options, bounds, 0)
				t.Cleanup(func() { once.Do(func() { close(release) }) })
				session := connectTestClient(t, Options{Mail: f.adapter, threadFolderTimeout: time.Second})
				call := func(name string, arguments map[string]any, target any) { callJSON(t, session, name, arguments, target) }
				anchor := threadSentIDs(t, call, "INBOX")["INBOX"][7]

				before := len(f.server.Commands())
				armed.Store(true)
				var thread getThreadResult
				started := time.Now()
				call("get_thread", map[string]any{"messageId": anchor, "includeSent": true}, &thread)
				elapsed := time.Since(started)
				once.Do(func() { close(release) })
				if tc.status == threadFolderTimedOut && elapsed > 4*time.Second {
					t.Fatalf("get_thread took %v; the 1s Sent cap did not end the held LIST", elapsed)
				}

				want := map[string]string{"INBOX/6": "", "INBOX/7": "INBOX/6"}
				if parents := threadParents(t, thread); fmt.Sprint(parents) != fmt.Sprint(want) {
					t.Fatalf("thread = %+v, want parents %v", thread, want)
				}
				if thread.SentStatus != tc.status || !thread.Truncated {
					t.Fatalf("sentStatus = %q, truncated = %v; want %q and truncated", thread.SentStatus, thread.Truncated, tc.status)
				}
				if searched := linkSearches(f.server, before); fmt.Sprint(searched) != "[INBOX]" {
					t.Fatalf("link searches ran in %v, want INBOX alone", searched)
				}
				names := examined(f.server, before)
				if tc.vanish {
					if !removed.Load() || names[len(names)-1] != "Gesendet" {
						t.Fatalf("examined %v, removed %v; want Gesendet removed before its EXAMINE", names, removed.Load())
					}
					names = names[:len(names)-1]
				}
				if slices.Contains(names, "Sent") || slices.Contains(names, "Gesendet") || slices.Contains(names, "Enviados") {
					t.Fatalf("examined %v after Sent could not be resolved", names)
				}
			})
		}
	})

	t.Run("Bounds", func(t *testing.T) {
		t.Parallel()

		f := newThreadSentFixture(t, &testkit.StatefulOptions{Mailboxes: threadSentMailboxes([]string{`\Sent`})}, bridge.BoundsPatch{}, 0)
		session := connectTestClient(t, Options{Mail: f.adapter})
		call := func(name string, arguments map[string]any, target any) { callJSON(t, session, name, arguments, target) }
		ids := threadSentIDs(t, call, "INBOX", "Gesendet")

		// maxMessages=1 reads only the anchor and searches nothing.
		before := len(f.server.Commands())
		var single getThreadResult
		call("get_thread", map[string]any{"messageId": ids["INBOX"][7], "includeSent": true, "maxMessages": 1}, &single)
		commands := requireWire(t, f.server, before, false)
		if len(single.Nodes) != 1 || single.Nodes[0].Key != ids["INBOX"][7] || !single.Truncated || single.SentStatus != threadFolderSkipped {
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

		// An anchor already in Sent searches that mailbox once.
		before = len(f.server.Commands())
		var fromSent getThreadResult
		call("get_thread", map[string]any{"messageId": ids["Gesendet"][7], "includeSent": true}, &fromSent)
		requireWire(t, f.server, before, false)
		if searched := linkSearches(f.server, before); fmt.Sprint(searched) != "[Gesendet]" {
			t.Fatalf("link searches ran in %v, want Gesendet once", searched)
		}
		if slices.Contains(examined(f.server, before), "INBOX") {
			t.Fatal("an anchor in Sent searched INBOX")
		}
		if len(fromSent.Nodes) != 1 || fromSent.Nodes[0].Key != ids["Gesendet"][7] || fromSent.SentStatus != threadFolderSearched || fromSent.Truncated {
			t.Fatalf("thread from Sent = %+v", fromSent)
		}
	})

	t.Run("Identity", func(t *testing.T) {
		t.Parallel()

		var armed atomic.Bool
		var f *threadSentFixture
		options := &testkit.StatefulOptions{Mailboxes: threadSentMailboxes([]string{`\Sent`})}
		options.BeforeUIDFetch = func() {
			// After the anchor's header read, the INBOX link search's reply
			// is cut and the connection dropped, so Bridge reopens as
			// another login at the first candidate read, and the Sent LIST
			// runs under it too.
			if armed.CompareAndSwap(true, false) {
				if err := f.login("other@croton.test"); err != nil {
					panic(err)
				}
				if _, err := f.server.InjectFault(testkit.MutationFault{Command: "UID SEARCH", Truncate: true}); err != nil {
					panic(err)
				}
			}
		}
		f = newThreadSentFixture(t, options, bridge.BoundsPatch{}, 0)
		session := connectTestClient(t, Options{Mail: f.adapter})
		call := func(name string, arguments map[string]any, target any) { callJSON(t, session, name, arguments, target) }
		anchor := threadSentIDs(t, call, "INBOX")["INBOX"][7]

		before := len(f.server.Commands())
		armed.Store(true)
		requireToolError(t, callTool(t, session, "get_thread", map[string]any{"messageId": anchor, "includeSent": true}), errStaleID)
		if armed.Load() {
			t.Fatal("the anchor was never read")
		}
		logins := 0
		for _, command := range f.server.Commands()[before:] {
			if command.Name == "LOGIN" {
				logins++
				continue
			}
			if logins > 0 && (command.Name == "EXAMINE" || command.Name == "UID" || command.Name == "LIST") {
				t.Fatalf("%q ran under the other login", command.Raw)
			}
		}
		if logins != 1 {
			t.Fatalf("LOGINs = %d, want the other login once", logins)
		}

		// Bridge reopens as another login when the connection drops at the
		// Sent link search's EXAMINE, after the old login's LIST, so the
		// search itself replays under the other login and refuses.
		var listedOnce atomic.Bool
		var sent *threadSentFixture
		sentOptions := &testkit.StatefulOptions{Mailboxes: threadSentMailboxes([]string{`\Sent`})}
		sentOptions.BeforeList = func() {
			if listedOnce.CompareAndSwap(false, true) {
				if err := sent.login("other@croton.test"); err != nil {
					panic(err)
				}
				if _, err := sent.server.InjectFault(testkit.MutationFault{Command: "EXAMINE"}); err != nil {
					panic(err)
				}
			}
		}
		sent = newThreadSentFixture(t, sentOptions, bridge.BoundsPatch{}, 0)
		sentSession := connectTestClient(t, Options{Mail: sent.adapter})
		sentAnchor := threadSentIDs(t, func(name string, arguments map[string]any, target any) {
			callJSON(t, sentSession, name, arguments, target)
		}, "INBOX")["INBOX"][7]
		before = len(sent.server.Commands())
		requireToolError(t, callTool(t, sentSession, "get_thread", map[string]any{"messageId": sentAnchor, "includeSent": true}), errStaleID)
		var oldLogin []string
		logins = 0
		for _, command := range sent.server.Commands()[before:] {
			switch {
			case command.Name == "LOGIN":
				logins++
			case logins > 0 && (command.Name == "EXAMINE" || command.Name == "UID" || command.Name == "LIST"):
				t.Fatalf("%q ran under the other login", command.Raw)
			case command.Name == "LIST" || command.Name == "EXAMINE":
				oldLogin = append(oldLogin, command.Name+" "+examinedMailbox(command))
			}
		}
		if logins != 1 || len(oldLogin) < 2 || oldLogin[len(oldLogin)-1] != "EXAMINE Gesendet" || !strings.HasPrefix(oldLogin[len(oldLogin)-2], "LIST") {
			t.Fatalf("old login ran %v then %d LOGINs; want the Sent LIST and EXAMINE, then the other login once", oldLogin, logins)
		}
		if searched := linkSearches(sent.server, before); fmt.Sprint(searched) != "[INBOX]" {
			t.Fatalf("link searches ran in %v, want INBOX alone", searched)
		}

		// A stale anchor is refused before any link search.
		fresh := threadSentIDs(t, call, "INBOX")["INBOX"][7]
		if err := f.server.ReplaceUIDValidity("INBOX", threadSentUIDValidity+1); err != nil {
			t.Fatal(err)
		}
		before = len(f.server.Commands())
		requireToolError(t, callTool(t, session, "get_thread", map[string]any{"messageId": fresh, "includeSent": true}), errStaleID)
		if listed(f.server, before) || len(linkSearches(f.server, before)) != 0 {
			t.Fatal("a stale anchor reached a link search")
		}
	})
}
