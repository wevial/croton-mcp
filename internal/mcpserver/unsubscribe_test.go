package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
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

// partialConn writes half of each write, then fails.
type partialConn struct{ net.Conn }

func (c partialConn) Write(b []byte) (int, error) {
	n, _ := c.Conn.Write(b[:len(b)/2])
	return n, net.ErrClosed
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

func TestUnsubscribe(t *testing.T) {
	f := plainForwardFixture(t)
	p := newSMTPPeer(t, "", "")
	list := newListServer(t)
	port := itoa(list.Listener.Addr().(*net.TCPAddr).Port)
	args := map[string]any{"messageId": f.id}
	var audit auditLog
	auditor := audit.Auditor()
	send := bridge.WriteGroups{bridge.WriteGroupSend}
	stdio := func(groups bridge.WriteGroups, dial oneClickDialer, submission bridge.ForwardConfig) *mcp.ClientSession {
		store := NewForwardPreviews(f.store.adapter)
		store.Submission = submission
		return connectTestClient(t, Options{Mail: store.adapter, Forward: store, Writes: true, WriteGroups: &groups, Audit: auditor, oneClickDial: dial})
	}
	session := stdio(send, list.dial, p.config)
	// audited requires the call just made to have written exactly one
	// tool_call line with this outcome and code, then clears the log.
	audited := func(t *testing.T, outcome, code string) {
		t.Helper()
		lines := auditLines(t, &audit)
		audit.Reset()
		if len(lines) != 1 {
			t.Fatalf("audit lines = %v, want one %s:%s", lines, outcome, code)
		}
		requireAllowlistedKeys(t, lines[0])
		if got, _ := lines[0]["code"].(string); lines[0]["event"] != "tool_call" || lines[0]["tool"] != unsubscribeTool || lines[0]["outcome"] != outcome || got != code {
			t.Fatalf("audit line = %v, want %s:%s", lines[0], outcome, code)
		}
	}
	refused := func(t *testing.T, result *mcp.CallToolResult, code string) {
		t.Helper()
		requireToolError(t, result, code)
		audited(t, "error", code)
	}
	unsubscribed := func(t *testing.T, result *mcp.CallToolResult, want string) {
		t.Helper()
		if text := resultText(t, result); result.IsError || text != want {
			t.Fatalf("result = %s, want %s", text, want)
		}
		var decoded struct{ Outcome string }
		requireForwardSetup(t, json.Unmarshal([]byte(want), &decoded))
		audited(t, decoded.Outcome, "")
	}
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
			listHeader(oneClickPost, "List-Unsubscribe: <mailto:leave@list.test#%zz>, <"+target+">\r\n"),
			listHeader(oneClickPost, "List-Unsubscribe: <mailto://other.list.test?to=leave@list.test>, <"+target+">\r\n"),
			// Comments may surround the URIs (RFC 2369).
			listHeader(oneClickPost, "List-Unsubscribe: (Use this to leave) <"+target+"> (one (nested\\) click))\r\n"),
		} {
			f.setHeader(header)
			unsubscribed(t, callTool(t, session, unsubscribeTool, args), `{"method":"one_click","outcome":"posted","status":307}`)
			requests := list.take()
			want := listRequest{http.MethodPost, "unsubscribe.list.test", "/one-click?token=abc", "application/x-www-form-urlencoded", oneClickBody, false, false}
			if len(requests) != 1 || requests[0] != want {
				t.Fatalf("one-click requests = %+v, want exactly %+v", requests, want)
			}
		}
		if list.connections.Load() != 6 || p.connections.Load() != 0 {
			t.Fatal("expected one connection per call and no SMTP")
		}

		// A redirect is never parsed, so a malformed Location keeps its status.
		list.reply = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://%zz/followed")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}
		unsubscribed(t, callTool(t, session, unsubscribeTool, args), `{"method":"one_click","outcome":"posted","status":307}`)
		if len(list.take()) != 1 {
			t.Fatal("expected exactly one POST")
		}

		// Interim responses are read past to the final status.
		list.reply = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Link", "</style.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(http.StatusNoContent)
		}
		unsubscribed(t, callTool(t, session, unsubscribeTool, args), `{"method":"one_click","outcome":"posted","status":204}`)
		if len(list.take()) != 1 {
			t.Fatal("expected exactly one POST")
		}

		// The body's framing is never checked, so a transfer coding Go does
		// not decode keeps the final status.
		list.reply = func(w http.ResponseWriter, _ *http.Request) {
			conn, buffered, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_, _ = buffered.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n")
				_ = buffered.Flush()
				_ = conn.Close()
			}
		}
		unsubscribed(t, callTool(t, session, unsubscribeTool, args), `{"method":"one_click","outcome":"posted","status":200}`)
		if len(list.take()) != 1 {
			t.Fatal("expected exactly one POST")
		}

		// Extra spaces after the version are tolerated, as Go's parser does.
		list.reply = func(w http.ResponseWriter, _ *http.Request) {
			conn, buffered, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_, _ = buffered.WriteString("HTTP/1.1  204 No Content\r\n\r\n")
				_ = buffered.Flush()
				_ = conn.Close()
			}
		}
		unsubscribed(t, callTool(t, session, unsubscribeTool, args), `{"method":"one_click","outcome":"posted","status":204}`)
		if len(list.take()) != 1 {
			t.Fatal("expected exactly one POST")
		}

		// A complete final status line counts even when the header after it
		// runs past the read cap, but a status line cut off does not.
		for raw, want := range map[string]string{
			"HTTP/1.1 204 No Content\r\nX-Padding: " + strings.Repeat("p", maxOneClickResponseBytes) + "\r\n\r\n": `{"method":"one_click","outcome":"posted","status":204}`,
			"HTTP/1.1 204": `{"method":"one_click","outcome":"unknown"}`,
		} {
			list.reply = func(w http.ResponseWriter, _ *http.Request) {
				conn, buffered, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_, _ = buffered.WriteString(raw)
					_ = buffered.Flush()
					_ = conn.Close()
				}
			}
			unsubscribed(t, callTool(t, session, unsubscribeTool, args), want)
			if len(list.take()) != 1 {
				t.Fatal("expected exactly one POST")
			}
		}

		// A request written without a response is unknown and never resent.
		list.reply = func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}
		unsubscribed(t, callTool(t, session, unsubscribeTool, args), `{"method":"one_click","outcome":"unknown"}`)
		if len(list.take()) != 1 {
			t.Fatal("an unanswered one-click POST was resent")
		}
		list.reply = nil

		encoded, err := json.Marshal(args)
		requireForwardSetup(t, err)

		// An internationalized host is dialed, verified and sent as its
		// ASCII form.
		f.setHeader(listHeader("List-Unsubscribe: <https://b%C3%BCcher.list.test:8443/one-click>\r\n", oneClickPost))
		var dialed string
		recorded := func(ctx context.Context, network, address string) (net.Conn, error) {
			dialed = address
			return list.dial(ctx, network, address)
		}
		unsubscribed(t, unsubscribe(t.Context(), f.store.adapter, p.config, recorded, encoded, auditor), `{"method":"one_click","outcome":"posted","status":200}`)
		if requests := list.take(); dialed != "xn--bcher-kva.list.test:8443" || len(requests) != 1 || requests[0].host != "xn--bcher-kva.list.test:8443" {
			t.Fatalf("internationalized one-click dialed %q with %+v", dialed, requests)
		}
		f.setHeader(listHeader("List-Unsubscribe: <https://unsubscribe.list.test/one-click?token=abc>\r\n", oneClickPost))

		// A request cut off partway is unknown too, not unavailable.
		partial := func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := list.dial(ctx, network, address)
			return partialConn{conn}, err
		}
		unsubscribed(t, unsubscribe(t.Context(), f.store.adapter, p.config, partial, encoded, auditor), `{"method":"one_click","outcome":"unknown"}`)
		list.take()

		// A peer that takes the POST and then stops reading cannot hold the
		// call past its deadline: net.Pipe blocks every write until read, so
		// a TLS close alert would wait five more seconds.
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		go func() {
			config := list.TLS.Clone()
			config.SessionTicketsDisabled = true
			if request, err := http.ReadRequest(bufio.NewReader(tls.Server(server, config))); err == nil {
				_, _ = io.ReadAll(request.Body)
			}
		}()
		stalled := func(ctx context.Context, _, _ string) (net.Conn, error) {
			roots := x509.NewCertPool()
			roots.AddCert(list.Certificate())
			conn := tls.Client(client, &tls.Config{RootCAs: roots, ServerName: "example.com"})
			return conn, conn.HandshakeContext(ctx)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		started := time.Now()
		if status, code := postOneClick(ctx, stalled, &url.URL{Scheme: "https", Host: "unsubscribe.list.test", Path: "/one-click"}); status != 0 || code != "" || time.Since(started) > 4*time.Second {
			t.Fatalf("stalled one-click = %d %q after %v, want unknown at its deadline", status, code, time.Since(started))
		}

		// A bearer revoked while the connection is set up is refused before
		// the request is written.
		revoked := bridge.WithWriteDispatch(t.Context(), func(func()) bool { return false })
		refused(t, unsubscribe(revoked, f.store.adapter, p.config, list.dial, encoded, auditor), errAccessDenied)
		if len(list.take()) != 0 {
			t.Fatal("a revoked bearer's POST was written")
		}
	})

	t.Run("Mailto", func(t *testing.T) {
		for _, tc := range []struct{ header, subject, body string }{
			// The list's own subject and body commands are kept, every other field dropped.
			{listHeader("List-Unsubscribe: <mailto:leave%2Blist@list.test?subject=SIG%20example&Body=unsubscribe%20example%0D%0Abye&cc=trap@sender.test&subject=trap>\r\n"),
				"SIG example", "unsubscribe example\r\nbye"},
			// Without one-click, a web link is passed over for the mailto:.
			{listHeader("List-Unsubscribe: <https://unsubscribe.list.test/page>, <mailto:leave+list@list.test>\r\n"), "unsubscribe", "unsubscribe"},
			{listHeader("List-Unsubscribe: (Leave the list) <mailto:leave+list@list.test?subject=> (thanks)\r\n"), "unsubscribe", "unsubscribe"},
			// With nothing before the query, the only to field names the mailbox.
			{listHeader("List-Unsubscribe: <mailto:?To=leave%2Blist@list.test&subject=unsubscribe>\r\n"), "unsubscribe", "unsubscribe"},
		} {
			f.setHeader(tc.header)
			unsubscribed(t, callTool(t, session, unsubscribeTool, args), `{"method":"mailto","outcome":"accepted"}`)
			got := <-p.deliveries
			if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != "RCPT TO:<leave+list@list.test>\r\n" {
				t.Fatalf("SMTP envelope = %q %q, want the login to the one mailto: address", got.from, got.to)
			}
			msg, err := mail.ReadMessage(strings.NewReader(got.message))
			requireForwardSetup(t, err)
			subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			requireForwardSetup(t, err)
			body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
			if subject != tc.subject || msg.Header.Get("To") != "leave+list@list.test" || msg.Header.Get("Cc") != "" ||
				strings.Contains(got.message, "trap") || string(body) != tc.body {
				t.Fatalf("the unsubscribe message differs from its mailto: command: %q", got.message)
			}
		}
		if p.connections.Load() != 4 || p.data.Load() != 4 || list.connections.Load() != 0 {
			t.Fatal("expected exactly one SMTP message per call and no POST")
		}
		p.connections.Store(0)

		// A bare mailto token is a relative reference, not an absolute URI:
		// it is refused, and the later mailto: is not used instead.
		f.setHeader(listHeader("List-Unsubscribe: <mailto>, <mailto:leave+list@list.test>\r\n"))
		refused(t, callTool(t, session, unsubscribeTool, args), errUnsupported)
		requireNothingSent(t, "a bare mailto entry")

		// An internationalized domain is addressed in its ASCII form.
		f.setHeader(listHeader("List-Unsubscribe: <mailto:leave@b%C3%BCcher.list.test>\r\n"))
		unsubscribed(t, callTool(t, session, unsubscribeTool, args), `{"method":"mailto","outcome":"accepted"}`)
		if got := <-p.deliveries; got.to != "RCPT TO:<leave@xn--bcher-kva.list.test>\r\n" || !strings.Contains(got.message, "To: leave@xn--bcher-kva.list.test\r\n") || p.connections.Load() != 1 {
			t.Fatalf("internationalized mailto: sent to %q", got.to)
		}
		p.connections.Store(0)
	})

	t.Run("Unavailable", func(t *testing.T) {
		// Without writes, or without valid SMTP settings, unsubscribe is
		// omitted and refused by name like send_mail, and sends nothing.
		f.setHeader(listHeader("List-Unsubscribe: <mailto:leave@list.test>\r\n"))
		omitted := func(t *testing.T, session *mcp.ClientSession) {
			t.Helper()
			tools, err := session.ListTools(t.Context(), nil)
			requireForwardSetup(t, err)
			if slices.ContainsFunc(tools.Tools, func(tool *mcp.Tool) bool { return tool.Name == unsubscribeTool || tool.Name == sendMailTool }) {
				t.Fatal("a send tool is listed while send is unavailable")
			}
		}
		withoutSMTP := stdio(send, list.dial, bridge.ForwardConfig{})
		writesOff := connectTestClient(t, Options{Mail: f.store.adapter, Forward: &ForwardPreviews{adapter: f.store.adapter, Submission: p.config}, WriteGroups: &send, Audit: auditor, oneClickDial: list.dial})
		for _, session := range []*mcp.ClientSession{withoutSMTP, writesOff} {
			omitted(t, session)
			if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: unsubscribeTool, Arguments: args}); err == nil || !strings.Contains(err.Error(), "unknown tool") {
				t.Fatalf("unavailable stdio unsubscribe dispatched: %v", err)
			}
			audit.Reset()
		}
		smtpOn := p.config
		smtpOn.Enabled = false
		for _, endpoint := range []*httptest.Server{
			timedEndpoint(t, f.store.adapter, true, nil, auditor, authorizeGroupToken, 10*time.Second),
			timedEndpoint(t, f.store.adapter, false, &smtpOn, auditor, authorizeGroupToken, 10*time.Second),
		} {
			remote := seenClient(t, endpoint, "send.test", "2026-07-28")
			omitted(t, remote)
			refused(t, callTool(t, remote, unsubscribeTool, args), errAccessDenied)
		}
		requireNothingSent(t, "an unavailable unsubscribe")

		// With audit off, as the CLI runs it with no auditor, nothing reaches
		// stderr or the standard logger from building either transport, from
		// a successful or refused dispatched call, or from an identified
		// client's HTTP refusal.
		defer list.connections.Store(0)
		defer p.connections.Store(0)
		diagnostics, err := os.CreateTemp(t.TempDir(), "stderr")
		requireForwardSetup(t, err)
		stderr, logged := os.Stderr, log.Writer()
		os.Stderr = diagnostics
		log.SetOutput(diagnostics)
		defer func() {
			os.Stderr = stderr
			log.SetOutput(logged)
			_ = diagnostics.Close()
		}()
		silent := connectTestClient(t, Options{Mail: f.store.adapter, Forward: &ForwardPreviews{adapter: f.store.adapter, Submission: p.config}, Writes: true, WriteGroups: &send, oneClickDial: list.dial})
		quiet := timedEndpoint(t, f.store.adapter, true, &smtpOn, nil, authorizeGroupToken, 10*time.Second)
		sender, organizer := seenClient(t, quiet, "send.test", "2026-07-28"), seenClient(t, quiet, "organize.test", "2026-07-28")
		f.setHeader(listHeader("List-Unsubscribe: <https://unsubscribe.list.test/one-click>\r\n", oneClickPost))
		if text := resultText(t, callTool(t, silent, unsubscribeTool, args)); text != `{"method":"one_click","outcome":"posted","status":200}` {
			t.Fatalf("stdio one-click with audit off = %s", text)
		}
		f.setHeader(listHeader("List-Unsubscribe: <mailto:leave@list.test>\r\n"))
		if text := resultText(t, callTool(t, sender, unsubscribeTool, args)); text != `{"method":"mailto","outcome":"accepted"}` {
			t.Fatalf("HTTP mailto with audit off = %s", text)
		}
		f.setHeader(listHeader("List-Unsubscribe: <https://unsubscribe.list.test/page>\r\n"))
		requireToolError(t, callTool(t, silent, unsubscribeTool, args), "no_one_click")
		requireToolError(t, callTool(t, sender, unsubscribeTool, args), "no_one_click")
		requireToolError(t, callTool(t, organizer, unsubscribeTool, args), errAccessDenied)
		// An auditor queues its lines for a background writer, so watch the
		// capture for a grace period after the last call.
		for deadline := time.Now().Add(250 * time.Millisecond); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if written, err := os.ReadFile(diagnostics.Name()); err != nil || len(written) != 0 {
				t.Fatalf("unsubscribe with audit off wrote %q (%v)", written, err)
			}
		}
		if lines := auditLines(t, &audit); len(lines) != 0 {
			t.Fatalf("unsubscribe with audit off wrote %v", lines)
		}
		if requests, got := list.take(), <-p.deliveries; len(requests) != 1 || got.to != "RCPT TO:<leave@list.test>\r\n" || len(p.deliveries) != 0 {
			t.Fatalf("audit-off calls made %d POSTs and sent to %q, want one of each", len(requests), got.to)
		}
	})

	t.Run("Refused", func(t *testing.T) {
		for _, tc := range []struct {
			header, want string
		}{
			// A plain web link is never followed.
			{listHeader("List-Unsubscribe: <https://unsubscribe.list.test/page>\r\n"), "no_one_click"},
			{listHeader("List-Unsubscribe: <https://unsubscribe.list.test/page>\r\n", "List-Unsubscribe-Post: List-Unsubscribe=Yes\r\n"), "no_one_click"},
			// One-click must be HTTPS and carry no credential.
			{listHeader("List-Unsubscribe: <http://unsubscribe.list.test/one-click>\r\n", oneClickPost), errUnsupported},
			{listHeader("List-Unsubscribe: <http://unsubscribe.list.test/one-click>, <mailto:leave@list.test>\r\n", oneClickPost), errUnsupported},
			{listHeader("List-Unsubscribe: <https://user:secret@unsubscribe.list.test/one-click>\r\n", oneClickPost), errUnsupported},
			// An internationalized host that maps to nothing has no host.
			{listHeader("List-Unsubscribe: <https://%C2%AD/one-click>\r\n", oneClickPost), errUnsupported},
			// Absent, repeated or malformed offers, and unusable mailto: addresses.
			{forwardHeader, errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:leave@list.test>\r\n", "List-Unsubscribe: <mailto:other@list.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: https://unsubscribe.list.test/one-click\r\n", oneClickPost), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:leave@list.test> (unterminated\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:leave@list.test> leave\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <>, <https://unsubscribe.list.test/one-click>\r\n", oneClickPost), errUnsupported},
			{listHeader("List-Unsubscribe: < >, <mailto:leave@list.test>\r\n"), errUnsupported},
			// A mailto: command that is too long or could add a header is refused.
			{listHeader("List-Unsubscribe: <mailto:leave@list.test?subject=" + strings.Repeat("s", maxSendSubjectBytes+1) + ">\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:leave@list.test?subject=leave%0D%0ABcc:%20trap@sender.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:leave@list.test?body=" + strings.Repeat("b", maxUnsubscribeBodyBytes+1) + ">\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:leave@list.test?body=" + strings.Repeat(strings.Repeat("b", 63)+"%0D%0A", 16) + ">\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:leave@list.test,trap@sender.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:List%20Owner%20%3Cleave@list.test%3E>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:?to=leave@list.test&to=trap@sender.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:?to=leave@list.test,trap@sender.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:?subject=unsubscribe>\r\n"), errUnsupported},
			// A chosen mailto: that does not parse, or has an authority or
			// path, is refused even when a later one is usable.
			{listHeader("List-Unsubscribe: <mailto:leave@list.test#%zz>, <mailto:other@list.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <https://unsubscribe.list.test/page>, <mailto:leave@list.test#%zz>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto://other.list.test?to=leave@list.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:/other?to=leave@list.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <ftp://list.test/leave>\r\n"), errUnsupported},
			// A query with a broken percent escape or a character RFC 3986
			// does not allow is malformed, so it is never sent verbatim, and
			// a later mailto: is not used instead.
			{listHeader("List-Unsubscribe: <https://unsubscribe.list.test/one-click?token=%zz>\r\n", oneClickPost), errUnsupported},
			{listHeader("List-Unsubscribe: <https://unsubscribe.list.test/one-click?token=ab%4>, <mailto:leave@list.test>\r\n", oneClickPost), errUnsupported},
			{listHeader("List-Unsubscribe: <https://unsubscribe.list.test/one-click?token=\"abc\">\r\n", oneClickPost), errUnsupported},
			{listHeader("List-Unsubscribe: <https://unsubscribe.list.test/page?token=%zz>, <mailto:leave@list.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <mailto:leave@list.test?cc=%zz>\r\n"), errUnsupported},
			// url.Parse leaves an opaque part unchecked, so a malformed one is
			// refused here, and a later mailto: is not used instead.
			{listHeader("List-Unsubscribe: <urn:example:%zz>, <mailto:leave@list.test>\r\n"), errUnsupported},
			{listHeader("List-Unsubscribe: <urn:example:\"abc\">, <mailto:leave@list.test>\r\n"), errUnsupported},
		} {
			f.setHeader(tc.header)
			refused(t, callTool(t, session, unsubscribeTool, args), tc.want)
		}
		requireNothingSent(t, "a refused offer")

		// The production dialer refuses every host that is not public before
		// connecting, including this loopback server.
		production := stdio(send, nil, p.config)
		for _, host := range []string{
			"127.0.0.1:" + port, "localhost:" + port, "[::1]", "[::ffff:127.0.0.1]:" + port, "0.0.0.0",
			"10.1.2.3", "172.16.0.1", "192.168.1.1", "[fc00::1]", "[fec0::1]",
			"169.254.169.254", "[fe80::1]",
			"100.100.100.100", "100.64.0.1", "[fd7a:115c:a1e0::1]",
			// IPv4 inside NAT64, 6to4 and IPv4-compatible forms, and reserved IPv4.
			"[64:ff9b::a00:1]", "[64:ff9b::a9fe:a9fe]", "[2002:7f00:1::1]", "[::7f00:1]", "0.1.2.3", "240.0.0.1",
		} {
			f.setHeader(listHeader("List-Unsubscribe: <https://"+host+"/one-click>\r\n", oneClickPost))
			refused(t, callTool(t, production, unsubscribeTool, args), errRefusedAddress)
		}
		requireNothingSent(t, "a non-public one-click host")

		// An ID from an earlier mailbox generation is stale before any target is read.
		f.setHeader(listHeader("List-Unsubscribe: <mailto:leave@list.test>\r\n"))
		f.mu.Lock()
		f.generation++
		f.mu.Unlock()
		refused(t, callTool(t, session, unsubscribeTool, args), errStaleID)
		f.mu.Lock()
		f.generation--
		f.mu.Unlock()
		requireNothingSent(t, "a stale ID")

		for _, bad := range []any{map[string]any{}, map[string]any{"messageId": ""}, map[string]any{"messageID": f.id}, map[string]any{"messageId": f.id, "to": forwardTo}} {
			refused(t, callTool(t, session, unsubscribeTool, bad), errInvalidArgument)
		}
	})

	t.Run("Access", func(t *testing.T) {
		// Stdio lists the destructive open-world unsubscribe only under mail.send.
		requireSendHints(t, session, unsubscribeTool)
		requireUnknownWriters(t, stdio(bridge.WriteGroups{bridge.WriteGroupOrganize}, list.dial, p.config), unsubscribeTool)

		// HTTP lists and dispatches it only for a mail.send grant; a refused
		// address shows the handler ran without contacting the host.
		endpoint := forwardEndpoint(t, f, p.config, auditor, authorizeGroupToken)
		// A request without a valid bearer keeps the transport's 401 challenge,
		// identifies no client and writes no audit line.
		call, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": unsubscribeTool, "arguments": args}})
		requireForwardSetup(t, err)
		for _, bearer := range []string{"", "Bearer unknown.test"} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint.URL+"/mcp", bytes.NewReader(call))
			requireForwardSetup(t, err)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			if bearer != "" {
				req.Header.Set("Authorization", bearer)
			}
			resp, err := endpoint.Client().Do(req)
			requireForwardSetup(t, err)
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
				t.Fatalf("unauthenticated unsubscribe = %d, want the 401 challenge", resp.StatusCode)
			}
		}
		if lines := auditLines(t, &audit); len(lines) != 0 {
			t.Fatalf("unauthenticated unsubscribe wrote audit lines %v", lines)
		}
		for _, token := range []string{"reader.test", "organize.test", "both.test"} {
			remote := seenClient(t, endpoint, token, "2026-07-28")
			if tools, err := remote.ListTools(t.Context(), nil); err != nil || slices.ContainsFunc(tools.Tools, func(tool *mcp.Tool) bool { return tool.Name == unsubscribeTool }) {
				t.Fatalf("%s lists unsubscribe", token)
			}
			refused(t, callTool(t, remote, unsubscribeTool, args), errAccessDenied)
		}
		remote := seenClient(t, endpoint, "send.test", "2026-07-28")
		requireSendHints(t, remote, unsubscribeTool)
		f.setHeader(listHeader("List-Unsubscribe: <https://127.0.0.1:"+port+"/one-click>\r\n", oneClickPost))
		refused(t, callTool(t, remote, unsubscribeTool, args), errRefusedAddress)
		f.setHeader(listHeader("List-Unsubscribe: <mailto:leave@list.test>\r\n"))
		unsubscribed(t, callTool(t, remote, unsubscribeTool, args), `{"method":"mailto","outcome":"accepted"}`)
		if got := <-p.deliveries; got.to != "RCPT TO:<leave@list.test>\r\n" {
			t.Fatal("remote unsubscribe sent to another address")
		}
		if list.connections.Load() != 0 {
			t.Fatal("remote unsubscribe reached a non-public host")
		}

		// While one call holds the shared write slot, another is refused busy.
		held := newSMTPPeer(t, "", holdGreeting)
		heldEndpoint := forwardEndpoint(t, f, held.config, auditor, authorizeGroupToken)
		first, second := seenClient(t, heldEndpoint, "send.test", "2026-07-28"), seenClient(t, heldEndpoint, "send.test", "2026-07-28")
		done := make(chan *mcp.CallToolResult, 1)
		go func() {
			result, _ := first.CallTool(t.Context(), &mcp.CallToolParams{Name: unsubscribeTool, Arguments: args})
			done <- result
		}()
		for deadline := time.Now().Add(2 * time.Second); held.connections.Load() == 0; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("unsubscribe did not reach SMTP")
			}
		}
		refused(t, callTool(t, second, unsubscribeTool, args), errBusy)
		close(held.hold)
		unsubscribed(t, waitFor(t, done, "held unsubscribe"), `{"method":"mailto","outcome":"accepted"}`)
		if held.data.Load() != 1 {
			t.Fatal("expected exactly one held message")
		}
	})
}
