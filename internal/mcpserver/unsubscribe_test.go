package mcpserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// listServer is a loopback one-click endpoint that records every request.
type listServer struct {
	*httptest.Server
	connections atomic.Int32
	mu          sync.Mutex
	requests    []listRequest
	// reply answers each request; nil answers 200.
	reply func(http.ResponseWriter, *http.Request)
}

type listRequest struct {
	method, host, uri, contentType, body string
	cookie, authorization                bool
}

func newListServer(t *testing.T) *listServer {
	t.Helper()
	s := &listServer{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.requests = append(s.requests, listRequest{r.Method, r.Host, r.RequestURI, r.Header.Get("Content-Type"), string(body),
			r.Header.Get("Cookie") != "", r.Header.Get("Authorization") != ""})
		reply := s.reply
		s.mu.Unlock()
		if reply != nil {
			reply(w, r)
		}
	}))
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			s.connections.Add(1)
		}
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// dial is the test-built dialer: it connects every one-click host to this
// loopback server and trusts only its certificate.
func (s *listServer) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	dialer := tls.Dialer{Config: &tls.Config{RootCAs: roots}}
	return dialer.DialContext(ctx, "tcp", s.Listener.Addr().String())
}

func (s *listServer) take() []listRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	requests := s.requests
	s.requests = nil
	return requests
}

// listHeader adds list fields to the synthetic message header.
func listHeader(fields ...string) string {
	return strings.TrimSuffix(forwardHeader, "\r\n") + strings.Join(fields, "") + "\r\n"
}

const oneClickPost = "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"

func requireUnsubscribed(t *testing.T, result *mcp.CallToolResult, want string) {
	t.Helper()
	if text := resultText(t, result); result.IsError || text != want {
		t.Fatalf("result = %s, want %s", text, want)
	}
}

func TestUnsubscribe(t *testing.T) {
	f := plainForwardFixture(t)
	p := newSMTPPeer(t, "", "")
	list := newListServer(t)
	args := map[string]any{"messageId": f.id}
	var audit auditLog
	auditor := audit.Auditor()
	send := bridge.WriteGroups{bridge.WriteGroupSend}
	stdio := func(groups bridge.WriteGroups, dial oneClickDialer) *mcp.ClientSession {
		store := NewForwardPreviews(f.store.adapter)
		store.Submission = p.config
		return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &groups, Audit: auditor, oneClickDial: dial})
	}
	session := stdio(send, list.dial)
	requireNothingSent := func(t *testing.T, label string) {
		t.Helper()
		if list.connections.Load() != 0 || len(list.take()) != 0 || p.connections.Load() != 0 {
			t.Fatalf("%s reached the list server or SMTP", label)
		}
	}

	t.Run("OneClick", func(t *testing.T) {
		defer list.connections.Store(0)
		target := "https://unsubscribe.list.test/one-click?token=abc"
		// The redirect is reported, not followed, and the cookie is never sent back.
		list.reply = func(w http.ResponseWriter, _ *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "synthetic"})
			w.Header().Set("Location", "/followed")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}
		for _, header := range []string{
			listHeader("List-Unsubscribe: <"+target+"#fragment>\r\n", oneClickPost),
			// One-click wins over an earlier mailto: in either field order.
			listHeader(oneClickPost, "List-unsubscribe:  <mailto:leave@list.test>,\r\n\t< "+target+" >\r\n"),
			// An unusable mailto: does not block one-click.
			listHeader(oneClickPost, "List-Unsubscribe: <mailto:not an address>, <"+target+">\r\n"),
		} {
			f.setHeader(header)
			requireUnsubscribed(t, callTool(t, session, unsubscribeTool, args), `{"method":"one_click","outcome":"posted","status":307}`)
			requests := list.take()
			want := listRequest{http.MethodPost, "unsubscribe.list.test", "/one-click?token=abc", "application/x-www-form-urlencoded", oneClickBody, false, false}
			if len(requests) != 1 || requests[0] != want {
				t.Fatalf("one-click requests = %+v, want exactly %+v", requests, want)
			}
		}
		if list.connections.Load() != 3 || p.connections.Load() != 0 {
			t.Fatal("expected one connection per call and no SMTP")
		}

		// A request written without a response is unknown and never resent.
		list.reply = func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}
		requireUnsubscribed(t, callTool(t, session, unsubscribeTool, args), `{"method":"one_click","outcome":"unknown"}`)
		if len(list.take()) != 1 {
			t.Fatal("an unanswered one-click POST was resent")
		}
		list.reply = nil
	})

	t.Run("Mailto", func(t *testing.T) {
		for _, header := range []string{
			listHeader("List-Unsubscribe: <mailto:leave%2Blist@list.test?subject=trap&body=trap&cc=trap@sender.test>\r\n"),
			// Without one-click, a web link is passed over for the mailto:.
			listHeader("List-Unsubscribe: <https://unsubscribe.list.test/page>, <mailto:leave+list@list.test>\r\n"),
		} {
			f.setHeader(header)
			requireUnsubscribed(t, callTool(t, session, unsubscribeTool, args), `{"method":"mailto","outcome":"accepted"}`)
			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != "RCPT TO:<leave+list@list.test>\r\n" {
				t.Fatalf("SMTP envelope = %q %q, want the login to the one mailto: address", got.from, got.to)
			}
			msg, err := mail.ReadMessage(strings.NewReader(got.message))
			requireForwardSetup(t, err)
			subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			requireForwardSetup(t, err)
			body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
			if subject != "unsubscribe" || msg.Header.Get("To") != "leave+list@list.test" || msg.Header.Get("Cc") != "" ||
				strings.Contains(got.message, "trap") || string(body) != "unsubscribe" {
				t.Fatalf("the unsubscribe message took more than its address from mail: %q", got.message)
			}
		}
		if p.connections.Load() != 2 || p.data.Load() != 2 || list.connections.Load() != 0 {
			t.Fatal("expected exactly one SMTP message per call and no POST")
		}
		p.connections.Store(0)
	})

	t.Run("Refused", func(t *testing.T) {
		port := list.Listener.Addr().(*net.TCPAddr).Port
		for _, tc := range []struct {
			header, want string
		}{
			// A plain web link is never followed.
			{listHeader("List-Unsubscribe: <https://unsubscribe.list.test/page>\r\n"), errNoOneClick},
			{listHeader("List-Unsubscribe: <https://unsubscribe.list.test/page>\r\n", "List-Unsubscribe-Post: List-Unsubscribe=Yes\r\n"), errNoOneClick},
			// One-click must be HTTPS and carry no credential.
			{listHeader("List-Unsubscribe: <http://unsubscribe.list.test/one-click>\r\n", oneClickPost), errUnsupported},
			{listHeader("List-Unsubscribe: <http://unsubscribe.list.test/one-click>, <mailto:leave@list.test>\r\n", oneClickPost), errUnsupported},
			{listHeader("List-Unsubscribe: <https://user:secret@unsubscribe.list.test/one-click>\r\n", oneClickPost), errUnsupported},
			// Absent, repeated or malformed offers, and unusable mailto: addresses.
			{forwardHeader, errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:leave@list.test>\r\n", "List-Unsubscribe: <mailto:other@list.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: https://unsubscribe.list.test/one-click\r\n", oneClickPost), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:leave@list.test> (comment)\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:leave@list.test,trap@sender.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:List%20Owner%20%3Cleave@list.test%3E>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <ftp://list.test/leave>\r\n"), errUnsupported},
		} {
			f.setHeader(tc.header)
			requireToolError(t, callTool(t, session, unsubscribeTool, args), tc.want)
		}
		requireNothingSent(t, "a refused offer")

		// The production dialer refuses every host that is not public before
		// connecting, including this loopback server.
		production := stdio(send, nil)
		for _, host := range []string{
			"127.0.0.1:" + itoa(port), "localhost:" + itoa(port), "[::1]", "[::ffff:127.0.0.1]:" + itoa(port), "0.0.0.0",
			"10.1.2.3", "172.16.0.1", "192.168.1.1", "[fc00::1]",
			"169.254.169.254", "[fe80::1]",
			"100.100.100.100", "100.64.0.1", "[fd7a:115c:a1e0::1]",
			// IPv4 inside NAT64, 6to4 and IPv4-compatible forms, and reserved IPv4.
			"[64:ff9b::a00:1]", "[64:ff9b::a9fe:a9fe]", "[2002:7f00:1::1]", "[::7f00:1]", "0.1.2.3", "240.0.0.1",
		} {
			f.setHeader(listHeader("List-Unsubscribe: <https://"+host+"/one-click>\r\n", oneClickPost))
			requireToolError(t, callTool(t, production, unsubscribeTool, args), errRefusedAddress)
		}
		requireNothingSent(t, "a non-public one-click host")

		// An ID from an earlier mailbox generation is stale before any target is read.
		f.setHeader(listHeader("List-Unsubscribe: <mailto:leave@list.test>\r\n"))
		f.mu.Lock()
		f.generation++
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, unsubscribeTool, args), errStaleID)
		f.mu.Lock()
		f.generation--
		f.mu.Unlock()
		requireNothingSent(t, "a stale ID")

		for _, bad := range []any{map[string]any{}, map[string]any{"messageId": ""}, map[string]any{"messageID": f.id}, map[string]any{"messageId": f.id, "to": forwardTo}} {
			requireToolError(t, callTool(t, session, unsubscribeTool, bad), errInvalidArgument)
		}
	})

	t.Run("Access", func(t *testing.T) {
		// Stdio lists the destructive open-world unsubscribe only under mail.send.
		requireSendHints(t, session, unsubscribeTool)
		requireUnknownWriters(t, stdio(bridge.WriteGroups{bridge.WriteGroupOrganize}, list.dial), unsubscribeTool)

		// HTTP lists and dispatches it only for a mail.send grant; a refused
		// address shows the handler ran without contacting the host.
		endpoint := forwardEndpoint(t, f, p.config, auditor, authorizeGroupToken)
		for _, token := range []string{"reader.test", "organize.test", "both.test"} {
			remote := seenClient(t, endpoint, token, "2026-07-28")
			if tools, err := remote.ListTools(t.Context(), nil); err != nil || slices.ContainsFunc(tools.Tools, func(tool *mcp.Tool) bool { return tool.Name == unsubscribeTool }) {
				t.Fatalf("%s lists unsubscribe", token)
			}
			requireToolError(t, callTool(t, remote, unsubscribeTool, args), errAccessDenied)
		}
		// A bearer the guard no longer admits is refused before the POST,
		// before the host is even resolved.
		guarded := httptest.NewUnstartedServer(nil)
		smtp := p.config
		smtp.Enabled = false
		handler, err := NewHTTP("http://"+guarded.Listener.Addr().String(), owneroauth.Settings{RemoteWrites: true, ExplicitWrites: true, RemoteForward: true}, false,
			f.store.adapter, func(string, string, func()) bool { return false }, &smtp, "", auditor, 10*time.Second, authorizeGroupToken, http.NotFoundHandler())
		requireForwardSetup(t, err)
		guarded.Config.Handler = handler
		guarded.Start()
		t.Cleanup(guarded.Close)
		f.setHeader(listHeader("List-Unsubscribe: <https://127.0.0.1:"+itoa(list.Listener.Addr().(*net.TCPAddr).Port)+"/one-click>\r\n", oneClickPost))
		requireToolError(t, callTool(t, seenClient(t, guarded, "send.test", "2026-07-28"), unsubscribeTool, args), errAccessDenied)

		remote := seenClient(t, endpoint, "send.test", "2026-07-28")
		requireSendHints(t, remote, unsubscribeTool)
		f.setHeader(listHeader("List-Unsubscribe: <https://127.0.0.1:"+itoa(list.Listener.Addr().(*net.TCPAddr).Port)+"/one-click>\r\n", oneClickPost))
		requireToolError(t, callTool(t, remote, unsubscribeTool, args), errRefusedAddress)
		f.setHeader(listHeader("List-Unsubscribe: <mailto:leave@list.test>\r\n"))
		requireUnsubscribed(t, callTool(t, remote, unsubscribeTool, args), `{"method":"mailto","outcome":"accepted"}`)
		if got := <-p.deliveries; got.to != "RCPT TO:<leave@list.test>\r\n" {
			t.Fatal("remote unsubscribe sent to another address")
		}
		if list.connections.Load() != 0 {
			t.Fatal("remote unsubscribe reached a non-public host")
		}
	})

	// Every call wrote exactly one tool_call line, refusals included.
	counts := map[string]int{}
	for _, line := range auditLines(t, &audit) {
		if line["event"] != "tool_call" || line["tool"] != unsubscribeTool {
			t.Fatalf("unexpected audit line %v", line)
		}
		requireAllowlistedKeys(t, line)
		counts[line["outcome"].(string)+":"+stringValue(line["code"])]++
	}
	want := map[string]int{
		"posted:": 3, "unknown:": 1, "accepted:": 3,
		"error:" + errNoOneClick: 2, "error:" + errUnsupported: 10, "error:" + errRefusedAddress: 21, "error:" + errStaleID: 1,
		"error:" + errInvalidArgument: 4, "error:" + errAccessDenied: 4,
	}
	if len(counts) != len(want) {
		t.Fatalf("audit outcomes = %v, want %v", counts, want)
	}
	for key, n := range want {
		if counts[key] != n {
			t.Fatalf("audit outcomes = %v, want %v", counts, want)
		}
	}
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}
