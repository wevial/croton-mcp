package mcpserver

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// arrivalsPage is the part of a check_inbox_arrivals result these tests read.
type arrivalsPage struct {
	Messages []struct {
		UID               uint32 `json:"uid"`
		Subject           string `json:"subject"`
		MetadataTruncated bool   `json:"metadataTruncated"`
	} `json:"messages"`
	Truncated  bool   `json:"truncated"`
	NextCursor string `json:"nextCursor"`
}

func arrivalsInbox() *testkit.StatefulOptions {
	return &testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{{Name: "INBOX", UIDValidity: 7101, Messages: []testkit.MessageSeed{
		{UID: 1, Body: arrivalBody("Existing")},
	}}}}
}

func arrivalBody(subject string) string {
	return "From: sender@example.test\r\nSubject: " + subject + "\r\n\r\nSynthetic arrival\r\n"
}

func deliver(t *testing.T, server *testkit.Server, subject string) uint32 {
	t.Helper()
	uid, err := server.InsertMessage("INBOX", testkit.MessageSeed{Body: arrivalBody(subject)})
	if err != nil {
		t.Fatal(err)
	}
	return uid
}

// checkArrivals calls check_inbox_arrivals and requires a result within the
// tool output cap.
func checkArrivals(t *testing.T, session *mcp.ClientSession, args map[string]any) arrivalsPage {
	t.Helper()
	result := callTool(t, session, checkInboxArrivalsTool, args)
	if text := resultText(t, result); len(text) > maxToolResultBytes || !strings.Contains(text, `"messages":[`) || !strings.Contains(text, `"truncated":`) {
		t.Fatalf("arrivals result of %d bytes: %.200s", len(text), text)
	}
	var page arrivalsPage
	decodeResult(t, result, &page)
	if page.NextCursor == "" {
		t.Fatal("arrivals result without nextCursor")
	}
	return page
}

func TestInboxArrivals(t *testing.T) {
	// The adapter's own bounds admit every page here, so only the tool
	// output cap shrinks it, and each shrunk page resumes just above its
	// last message.
	t.Run("Shrink", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: arrivalsInbox()}, bridge.BoundsPatch{MaxHeaderBytes: bridge.Int(65536), MaxOutputBytes: bridge.Int(400000)})
		session := connectTestClient(t, Options{Mail: adapter})
		cursor := checkArrivals(t, session, map[string]any{}).NextCursor

		// Six arrivals of about 30000 bytes each fill no tool result alone.
		var want []uint32
		for index := range 6 {
			want = append(want, deliver(t, server, fmt.Sprintf("Synthetic arrival %d %s", index, strings.Repeat("s", 30000))))
		}
		var got []uint32
		shrunk := false
		for calls := 0; len(got) < len(want); calls++ {
			if calls == len(want) {
				t.Fatalf("arrivals stopped at %v, want %v", got, want)
			}
			page := checkArrivals(t, session, map[string]any{"cursor": cursor, "limit": 6})
			if len(page.Messages) == 0 {
				t.Fatalf("empty page after %v, want %v", got, want)
			}
			shrunk = shrunk || page.Truncated
			for _, message := range page.Messages {
				got = append(got, message.UID)
			}
			cursor = page.NextCursor
		}
		if fmt.Sprint(got) != fmt.Sprint(want) || !shrunk {
			t.Fatalf("arrivals = %v (shrunk %v), want %v each once", got, shrunk, want)
		}
		if page := checkArrivals(t, session, map[string]any{"cursor": cursor}); len(page.Messages) != 0 || page.Truncated {
			t.Fatalf("caught-up page = %+v", page)
		}

		// One arrival whose subject alone overflows is kept with its subject
		// halved, and the next call resumes at the arrival after it. Each
		// '<' is escaped to six JSON bytes.
		big := "Synthetic oversized " + strings.Repeat("<", 20000)
		oversized := deliver(t, server, big)
		after := deliver(t, server, "Synthetic after")
		page := checkArrivals(t, session, map[string]any{"cursor": cursor})
		if len(page.Messages) != 1 || page.Messages[0].UID != oversized || !page.Truncated {
			t.Fatalf("oversized page = %d messages, truncated %v", len(page.Messages), page.Truncated)
		}
		if kept := page.Messages[0]; !kept.MetadataTruncated || len(kept.Subject) >= len(big) || len(kept.Subject) == 0 || !strings.HasPrefix(big, kept.Subject) {
			t.Fatalf("oversized subject of %d bytes, metadataTruncated %v", len(kept.Subject), kept.MetadataTruncated)
		}
		page = checkArrivals(t, session, map[string]any{"cursor": page.NextCursor})
		if len(page.Messages) != 1 || page.Messages[0].UID != after || page.Messages[0].MetadataTruncated || page.Truncated {
			t.Fatalf("page after oversized = %+v", page)
		}
		if page = checkArrivals(t, session, map[string]any{"cursor": page.NextCursor}); len(page.Messages) != 0 {
			t.Fatalf("caught-up page = %+v", page)
		}
	})

	// A subject the adapter halved to its own output bound is marked
	// metadataTruncated even when the message has no sender.
	t.Run("Bound", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: arrivalsInbox()}, bridge.BoundsPatch{MaxOutputBytes: bridge.Int(1024)})
		session := connectTestClient(t, Options{Mail: adapter})
		cursor := checkArrivals(t, session, map[string]any{}).NextCursor
		subject := strings.Repeat("s", 5000)
		if _, err := server.InsertMessage("INBOX", testkit.MessageSeed{Body: "Subject: " + subject + "\r\n\r\nSynthetic arrival\r\n"}); err != nil {
			t.Fatal(err)
		}
		page := checkArrivals(t, session, map[string]any{"cursor": cursor})
		if len(page.Messages) != 1 || page.Truncated {
			t.Fatalf("bounded page = %+v", page)
		}
		if kept := page.Messages[0]; !kept.MetadataTruncated || kept.Subject == "" || len(kept.Subject) >= len(subject) || !strings.HasPrefix(subject, kept.Subject) {
			t.Fatalf("bounded subject of %d bytes, metadataTruncated %v", len(kept.Subject), kept.MetadataTruncated)
		}
	})

	// Over HTTP with writes on or off, a mail.read bearer lists and runs the
	// read; an organize-only bearer and invalid arguments are refused before
	// any IMAP command.
	t.Run("HTTP", func(t *testing.T) {
		server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: arrivalsInbox()})
		for _, writes := range []bool{false, true} {
			endpoint := seenEndpoint(t, adapter, writes, nil, authorizeGroupToken)
			reader := seenClient(t, endpoint, "reader.test", "2026-07-28")
			if hints := listedTool(t, reader, checkInboxArrivalsTool).Annotations; !hints.ReadOnlyHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
				t.Fatalf("arrivals hints = %+v, want closed-world read-only", hints)
			}
			baseline := checkArrivals(t, reader, map[string]any{})
			if len(baseline.Messages) != 0 || baseline.Truncated {
				t.Fatalf("baseline = %+v, want no messages", baseline)
			}
			uid := deliver(t, server, "Synthetic remote arrival")
			if page := checkArrivals(t, reader, map[string]any{"cursor": baseline.NextCursor}); len(page.Messages) != 1 || page.Messages[0].UID != uid {
				t.Fatalf("arrivals = %+v, want UID %d", page, uid)
			}

			commands := len(server.Commands())
			organizer := seenClient(t, endpoint, "organize.test", "2026-07-28")
			requireToolError(t, callTool(t, organizer, checkInboxArrivalsTool, map[string]any{"cursor": baseline.NextCursor}), errAccessDenied)
			for _, args := range []map[string]any{
				{"cursor": ""},
				{"limit": 0},
				{"cursor": nil},
				{"limit": nil},
				{"unknown": 1},
				{"Cursor": baseline.NextCursor},
				{"cursor": baseline.NextCursor, "Limit": 5},
			} {
				requireToolError(t, callTool(t, reader, checkInboxArrivalsTool, args), errInvalidArgument)
			}
			// A request that omits its arguments object reaches the handler
			// as nil and is valid; a null object is not.
			if _, code := runCheckInboxArrivals(t.Context(), Options{Mail: &fakeMail{}}, nil); code != errUnavailable {
				t.Fatalf("omitted arguments = %q, want the adapter check's %q", code, errUnavailable)
			}
			if _, code := runCheckInboxArrivals(t.Context(), Options{Mail: adapter}, json.RawMessage("null")); code != errInvalidArgument {
				t.Fatalf("null arguments = %q, want %q", code, errInvalidArgument)
			}
			if got := server.Commands()[commands:]; len(got) != 0 {
				t.Fatalf("refused arrivals reached Bridge with writes %v: %v", writes, got)
			}
		}
	})

	// A check queued behind the only session whose bearer is revoked before
	// it gets one is refused without an IMAP command, on a public or private
	// listener.
	for name, public := range map[string]bool{"RevokedQueuedPublic": true, "RevokedQueuedPrivate": false} {
		t.Run(name, func(t *testing.T) {
			examined := make(chan struct{}, 4)
			gate := make(chan struct{})
			seeds := arrivalsInbox()
			seeds.BeforeExamine = func() {
				examined <- struct{}{}
				<-gate
			}
			server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: seeds})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Close() })
			release := sync.OnceFunc(func() { close(gate) })
			t.Cleanup(release)

			var mu sync.Mutex
			checks, revoked := map[string]int{}, map[string]bool{}
			access := func(token string) (owneroauth.BearerAccess, bool) {
				mu.Lock()
				defer mu.Unlock()
				checks[token]++
				return owneroauth.BearerAccess{Client: "arrivals-client.test", Scopes: []string{owneroauth.ScopeRead}}, !revoked[token]
			}
			checked := func(token string) int {
				mu.Lock()
				defer mu.Unlock()
				return checks[token]
			}
			_, endpoint := serveReads(t, server, public, bridge.BoundsPatch{ReadSessions: bridge.Int(1)}, nil, 0, access)
			holder := seenClient(t, endpoint, "holder.test", "2026-07-28")
			waiting := seenClient(t, endpoint, "waiting.test", "2026-07-28")

			call := func(session *mcp.ClientSession) <-chan *mcp.CallToolResult {
				done := make(chan *mcp.CallToolResult, 1)
				go func() {
					result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: checkInboxArrivalsTool, Arguments: map[string]any{}})
					if err != nil {
						result = nil
					}
					done <- result
				}()
				return done
			}
			held := call(holder)
			receiveWithin(t, examined, "holder EXAMINE")

			// The waiting call has passed HTTP admission and MCP dispatch once
			// its bearer has been checked twice more.
			base := checked("waiting.test")
			queued := call(waiting)
			for deadline := time.Now().Add(5 * time.Second); checked("waiting.test") < base+2; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("waiting check was not dispatched")
				}
			}
			mu.Lock()
			revoked["waiting.test"] = true
			mu.Unlock()
			release()

			if result := receiveWithin(t, held, "holder result"); result == nil || result.IsError {
				t.Fatal("holder call failed")
			}
			commands := len(server.Commands())
			if result := receiveWithin(t, queued, "waiting result"); result == nil {
				t.Fatal("waiting call failed")
			} else {
				requireToolError(t, result, errAccessDenied)
			}
			if got := server.Commands()[commands:]; len(got) != 0 || len(examined) != 0 {
				t.Fatalf("a revoked queued check reached Bridge: %v", got)
			}
		})
	}
}
