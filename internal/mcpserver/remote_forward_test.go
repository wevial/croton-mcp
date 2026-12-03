package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"golang.org/x/oauth2"
	"golang.org/x/sys/unix"
)

var forwardTokens = map[string]owneroauth.BearerAccess{
	"forward.test":    {Client: "f", Scopes: []string{owneroauth.ScopeForward}},
	"everything.test": {Client: "e", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeSeen, owneroauth.ScopeMove, owneroauth.ScopeForward}},
	"anonymous.test":  {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeForward}},
}

func authorizeForwardToken(token string) (owneroauth.BearerAccess, bool) {
	if grant, ok := forwardTokens[token]; ok {
		return grant, true
	}
	return authorizeTrashToken(token)
}

// forwardEndpoint serves remote writes with the peer's SMTP settings but
// with stdio submission off.
func forwardEndpoint(t *testing.T, f *forwardFixture, cfg bridge.ForwardConfig, audit *Auditor, access func(string) (owneroauth.BearerAccess, bool)) *httptest.Server {
	t.Helper()
	cfg.Enabled = false
	return timedEndpoint(t, f.store.adapter, true, &cfg, audit, access, 10*time.Second)
}

// forwardClient answers any form, so a prompt from Croton would be counted.
func forwardClient(t *testing.T, server *httptest.Server, token, version string, forms *atomic.Int32) *mcp.ClientSession {
	t.Helper()
	transport := &oauth2.Transport{Base: server.Client().Transport, Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token})}
	client := mcp.NewClient(&mcp.Implementation{Name: "client.test", Version: "1"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}}},
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			forms.Add(1)
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": true}}, nil
		},
	})
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: transport}, DisableStandaloneSSE: true}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	requireForwardSetup(t, err)
	t.Cleanup(func() { session.Close() })
	return session
}

// requireRemoteOutcome requires a final result with no form, state or handle.
func requireRemoteOutcome(t *testing.T, result *mcp.CallToolResult, want string) {
	t.Helper()
	if result.RequestState != "" || len(result.InputRequests) != 0 {
		t.Fatal("remote forward asked a follow-up question")
	}
	if text := resultText(t, result); text != `{"outcome":"`+want+`"}` {
		t.Fatalf("result = %s, want outcome %q", text, want)
	}
}

// guardProbe observes the write guard that stands in for the owner's authority.
type guardProbe struct {
	held    atomic.Bool
	longest atomic.Int64 // nanoseconds
}

// guardedEndpoint serves remote writes through an observed guard.
func guardedEndpoint(t *testing.T, f *forwardFixture, cfg bridge.ForwardConfig, access func(string) (owneroauth.BearerAccess, bool)) (*httptest.Server, *guardProbe) {
	t.Helper()
	cfg.Enabled = false
	probe := &guardProbe{}
	server := httptest.NewUnstartedServer(nil)
	handler, err := NewHTTP("http://"+server.Listener.Addr().String(), "", nil, false, f.store.adapter, func(scope, token string, send func()) bool {
		grant, ok := access(token)
		if !ok || !grant.Scopes.Has(scope) {
			return false
		}
		probe.held.Store(true)
		start := time.Now()
		defer func() {
			probe.held.Store(false)
			if held := int64(time.Since(start)); held > probe.longest.Load() {
				probe.longest.Store(held)
			}
		}()
		send()
		return true
	}, &cfg, "", nil, 10*time.Second, access, http.NotFoundHandler())
	requireForwardSetup(t, err)
	server.Config.Handler = handler
	server.Start()
	t.Cleanup(server.Close)
	return server, probe
}

// startForward calls send_forward in the background and returns once reached
// reports true, failing with stuck otherwise. The returned function waits for
// the call's result under label and fails with missing if there is none.
func startForward(t *testing.T, session *mcp.ClientSession, args map[string]any, reached func() bool, stuck, label, missing string) func() *mcp.CallToolResult {
	t.Helper()
	done := make(chan *mcp.CallToolResult, 1)
	go func() {
		result, _ := session.CallTool(t.Context(), &mcp.CallToolParams{Name: sendForwardTool, Arguments: args})
		done <- result
	}()
	for deadline := time.Now().Add(2 * time.Second); !reached(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(stuck)
		}
	}
	return func() *mcp.CallToolResult {
		t.Helper()
		result := waitFor(t, done, label)
		if result == nil {
			t.Fatal(missing)
		}
		return result
	}
}

// postMCP sends one independent JSON-RPC request with a bearer and returns
// the HTTP status and body.
func postMCP(t *testing.T, server *httptest.Server, token, method string, params map[string]any) (int, string) {
	t.Helper()
	params["_meta"] = map[string]any{
		mcp.MetaKeyProtocolVersion:    "2026-07-28",
		mcp.MetaKeyClientInfo:         map[string]any{"name": "client.test", "version": "1"},
		mcp.MetaKeyClientCapabilities: map[string]any{},
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	requireForwardSetup(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/mcp", bytes.NewReader(body))
	requireForwardSetup(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", method)
	if name, ok := params["name"].(string); ok {
		req.Header.Set("Mcp-Name", name)
	}
	resp, err := server.Client().Do(req)
	requireForwardSetup(t, err)
	defer resp.Body.Close()
	reply, err := io.ReadAll(resp.Body)
	requireForwardSetup(t, err)
	return resp.StatusCode, string(reply)
}

func (f *forwardFixture) commandCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.commands)
}

func (f *forwardFixture) fetchedBody() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.commands, func(command string) bool {
		return strings.Contains(command, "BODY.PEEK[1]<")
	})
}

func TestRemoteForward(t *testing.T) {
	if len(os.Args) > 2 && os.Args[len(os.Args)-2] == "--check-remote-quota" {
		if err := forwardpolicy.ReserveQuota(t.Context(), bridge.ForwardConfig{StateDir: os.Args[len(os.Args)-1]}, forwardLogin); err != forwardpolicy.ErrLimit {
			t.Fatal("fresh process lost an uncertain reservation", err)
		}
		return
	}

	t.Run("Access", func(t *testing.T) {
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		endpoint := forwardEndpoint(t, f, p.config, nil, authorizeForwardToken)
		args := f.arguments(false)
		for _, tc := range []struct {
			token string
			want  []string
		}{
			{"legacy.test", readTools},
			{"reader.test", readTools},
			{"seen.test", seenTools},
			{"move.test", []string{"move_mail"}},
			{"all.test", slices.Concat(readTools, seenTools, []string{"move_mail"})},
			{"archive.test", []string{"archive_mail"}},
			{"every.test", slices.Concat(readTools, seenTools, []string{"move_mail", "archive_mail"})},
			{"trash.test", []string{"trash_mail"}},
			{"whole.test", slices.Concat(readTools, seenTools, []string{"move_mail", "archive_mail", "trash_mail"})},
			{"anonymous.test", readTools},
			{"forward.test", []string{sendForwardTool}},
			{"everything.test", slices.Concat(readTools, seenTools, []string{"move_mail", sendForwardTool})},
		} {
			session := seenClient(t, endpoint, tc.token, "2026-07-28")
			requireCatalog(t, session, tc.want...)
			if !slices.Contains(tc.want, sendForwardTool) {
				requireToolError(t, callTool(t, session, sendForwardTool, args), errAccessDenied)
			}
		}

		// Writes off, or no SMTP settings, leave no remote forward at all.
		disabled := timedEndpoint(t, f.store.adapter, false, &p.config, nil, authorizeForwardToken, 10*time.Second)
		requireCatalog(t, seenClient(t, disabled, "forward.test", "2026-07-28"))
		requireCatalog(t, seenClient(t, disabled, "everything.test", "2026-07-28"), readTools...)
		requireToolError(t, callTool(t, seenClient(t, disabled, "forward.test", "2026-07-28"), sendForwardTool, args), errAccessDenied)
		unconfigured := timedEndpoint(t, f.store.adapter, true, nil, nil, authorizeForwardToken, 10*time.Second)
		session := seenClient(t, unconfigured, "forward.test", "2026-07-28")
		requireCatalog(t, session)
		if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: sendForwardTool, Arguments: args}); err == nil || !strings.Contains(err.Error(), "unknown tool") {
			t.Fatal("send_forward dispatched without SMTP settings", err)
		}
		if f.commandCount() != 0 || p.connections.Load() != 0 {
			t.Fatal("an unauthorized forward reached Bridge")
		}

		list, err := seenClient(t, endpoint, "forward.test", "2025-11-25").ListTools(t.Context(), nil)
		requireForwardSetup(t, err)
		hints := list.Tools[0].Annotations
		if hints.ReadOnlyHint || hints.DestructiveHint == nil || !*hints.DestructiveHint || hints.IdempotentHint || hints.OpenWorldHint == nil || !*hints.OpenWorldHint {
			t.Fatalf("send_forward annotations = %+v, want a destructive, non-idempotent open-world write", hints)
		}

		// The client's approval is the only one, including Always allow.
		var forms atomic.Int32
		for _, version := range []string{"2026-07-28", "2025-11-25"} {
			session := forwardClient(t, endpoint, "forward.test", version, &forms)
			requireRemoteOutcome(t, callTool(t, session, sendForwardTool, args), "accepted")
		}
		if forms.Load() != 0 || p.connections.Load() != 2 || p.data.Load() != 2 {
			t.Fatal("expected two unprompted submissions")
		}

		// A bearer revoked after admission is refused before the reservation.
		f.set(plainStructure("Hello"), "1", "Hello")
		access := func(token string) (owneroauth.BearerAccess, bool) {
			f.mu.Lock()
			read := slices.Contains(f.commands, "UID FETCH 1 (UID BODYSTRUCTURE)")
			f.mu.Unlock()
			if read {
				return owneroauth.BearerAccess{}, false
			}
			return authorizeForwardToken(token)
		}
		revoked := newSMTPPeer(t, "", "")
		requireForwardSetup(t, forwardpolicy.SetLimit(revoked.config, forwardLogin, 1))
		session = seenClient(t, forwardEndpoint(t, f, revoked.config, nil, access), "forward.test", "2026-07-28")
		requireToolError(t, callTool(t, session, sendForwardTool, args), errAccessDenied)
		if revoked.connections.Load() != 0 {
			t.Fatal("revoked bearer reached SMTP")
		}
		requireForwardSetup(t, forwardpolicy.ReserveQuota(t.Context(), revoked.config, forwardLogin))

		// An unpair that completes while Bridge holds its SMTP greeting stops
		// the forward before MAIL FROM, after its slot was reserved.
		held := newSMTPPeer(t, "", holdGreeting)
		var unpaired atomic.Bool
		access = func(token string) (owneroauth.BearerAccess, bool) {
			if unpaired.Load() {
				return owneroauth.BearerAccess{}, false
			}
			return authorizeForwardToken(token)
		}
		heldEndpoint := forwardEndpoint(t, f, held.config, nil, access)
		if status, body := postMCP(t, heldEndpoint, "forward.test", "tools/list", map[string]any{}); status != http.StatusOK || !strings.Contains(body, `"`+sendForwardTool+`"`) {
			t.Fatalf("paired tools/list = %d %s", status, body)
		}
		session = seenClient(t, heldEndpoint, "forward.test", "2026-07-28")
		result := startForward(t, session, args, func() bool { return held.connections.Load() != 0 },
			"forward did not reach SMTP", "forward after unpair", "missing tool result after unpair")
		unpaired.Store(true)
		close(held.hold)
		requireToolError(t, result(), errAccessDenied)
		if held.mail.Load() != 0 || held.rcpt.Load() != 0 || held.data.Load() != 0 {
			t.Fatal("revoked bearer issued the SMTP envelope")
		}
		// Fresh requests with the unpaired bearer can neither discover nor
		// call the tool.
		commands := f.commandCount()
		for method, params := range map[string]map[string]any{
			"tools/list": map[string]any{},
			"tools/call": map[string]any{"name": sendForwardTool, "arguments": args},
		} {
			if status, body := postMCP(t, heldEndpoint, "forward.test", method, params); status != http.StatusUnauthorized || body != "" {
				t.Fatalf("unpaired %s = %d %s", method, status, body)
			}
		}
		if f.commandCount() != commands || held.connections.Load() != 1 {
			t.Fatal("unpaired bearer reached Bridge")
		}

		// A stalled SMTP reply never holds the owner's guard, and an unpair
		// that completes during it stops the forward before its final dot.
		stalled := newSMTPPeer(t, "", holdRcpt)
		unpaired.Store(false)
		server, guard := guardedEndpoint(t, f, stalled.config, access)
		session = seenClient(t, server, "forward.test", "2026-07-28")
		result = startForward(t, session, args, func() bool { return stalled.rcpt.Load() != 0 },
			"forward did not reach RCPT", "forward after unpair during RCPT", "missing tool result after unpair")
		if guard.held.Load() {
			t.Fatal("the write guard is held across an SMTP reply")
		}
		unpaired.Store(true)
		close(stalled.hold)
		requireToolError(t, result(), errAccessDenied)
		if len(stalled.deliveries) != 0 {
			t.Fatal("revoked bearer completed the message")
		}

		// Waiting for another process's quota lock never holds the guard.
		contended := newSMTPPeer(t, "", "")
		lock, err := os.Open(contended.config.StateDir)
		requireForwardSetup(t, err)
		defer lock.Close()
		requireForwardSetup(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX))
		f.set(plainStructure("Hello"), "1", "Hello")
		server, guard = guardedEndpoint(t, f, contended.config, authorizeForwardToken)
		session = seenClient(t, server, "forward.test", "2026-07-28")
		result = startForward(t, session, args, f.fetchedBody,
			"forward did not read its source", "forward after quota contention", "missing tool result after quota contention")
		time.Sleep(300 * time.Millisecond)
		requireForwardSetup(t, unix.Flock(int(lock.Fd()), unix.LOCK_UN))
		requireRemoteOutcome(t, result(), "accepted")
		if longest := time.Duration(guard.longest.Load()); longest >= 150*time.Millisecond {
			t.Fatalf("the write guard was held for %v during quota contention", longest)
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f := newForwardFixture(t, bridge.BoundsPatch{})
		f.setWrappedText(t, strings.Repeat("long é", 800)+"\r\n.\r\n..last")
		preview := f.prepare(t, false).Preview
		args := f.arguments(false)

		var audit bytes.Buffer
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, f, p.config, NewAuditor(&audit), authorizeForwardToken), "forward.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, session, sendForwardTool, args), "accepted")
		if p.connections.Load() != 1 || p.rcpt.Load() != 1 || p.data.Load() != 1 {
			t.Fatal("expected one SMTP transaction with one recipient")
		}
		got := <-p.deliveries
		if got.from != "MAIL FROM:<"+forwardLogin+">\r\n" || got.to != "RCPT TO:<"+forwardTo+">\r\n" {
			t.Fatal("SMTP envelope differs from the login and explicit recipient")
		}
		msg, err := mail.ReadMessage(strings.NewReader(got.message))
		requireForwardSetup(t, err)
		subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
		requireForwardSetup(t, err)
		if msg.Header.Get("From") != forwardLogin || msg.Header.Get("To") != forwardTo || subject != preview.Subject ||
			msg.Header.Get("Cc") != "" || msg.Header.Get("Bcc") != "" || msg.Header.Get("Reply-To") != "" {
			t.Fatal("MIME header differs from the explicit envelope")
		}
		body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
		if err != nil || string(body) != preview.Body {
			t.Fatal("SMTP payload differs from the complete inline rendering")
		}
		const event = `{"event":"tool_call","tool":"send_forward","outcome":"accepted"}` + "\n"
		if audit.String() != event {
			t.Fatalf("unexpected audit fields: %s", audit.String())
		}

		// Stale identity and missing omission consent stop before SMTP.
		f.mu.Lock()
		f.generation++
		f.mu.Unlock()
		requireToolError(t, callTool(t, session, sendForwardTool, args), errStaleID)
		f.mu.Lock()
		f.generation--
		f.mu.Unlock()
		const file = `("application" "pdf" NIL NIL NIL "base64" 7000 NIL ("attachment" ("filename" "file.pdf")) NIL NIL)`
		f.set(fmt.Sprintf(`(%s %s "mixed" ("boundary" "mixed") NIL NIL NIL)`, plainStructure("ok"), file), "1", "ok")
		f.setMIME(map[string]string{"HEADER": "Content-Type: multipart/mixed; boundary=mixed\r\n", "1.MIME": plainMIME,
			"2.MIME": "Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=file.pdf\r\nContent-Transfer-Encoding: base64\r\n"})
		requireToolError(t, callTool(t, session, sendForwardTool, args), errUnsupported)
		if p.connections.Load() != 1 {
			t.Fatal("refused source reached SMTP")
		}
		f.set(plainStructure("Hello"), "1", "Hello")

		for _, tc := range []struct{ fault, want string }{
			{"rcpt refused", "not_submitted"},
			{"lost final reply", "unknown"},
		} {
			t.Run(tc.fault, func(t *testing.T) {
				p := newSMTPPeer(t, "", tc.fault)
				session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeForwardToken), "forward.test", "2026-07-28")
				requireRemoteOutcome(t, callTool(t, session, sendForwardTool, args), tc.want)
				data := int32(1)
				if tc.fault == "rcpt refused" {
					data = 0
				}
				if p.connections.Load() != 1 || p.rcpt.Load() != 1 || p.data.Load() != data {
					t.Fatal("unexpected DATA or resend")
				}
			})
		}

		// A source session that closes while the reservation waits for its
		// lock stops the forward before SMTP.
		closing := newSMTPPeer(t, "", "")
		lock, err := os.Open(closing.config.StateDir)
		requireForwardSetup(t, err)
		defer lock.Close()
		requireForwardSetup(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX))
		f.set(plainStructure("Hello"), "1", "Hello")
		session = seenClient(t, forwardEndpoint(t, f, closing.config, nil, authorizeForwardToken), "forward.test", "2026-07-28")
		result := startForward(t, session, args, f.fetchedBody,
			"forward did not read its source", "forward after the source closed", "missing tool result after the source closed")
		f.mu.Lock()
		source := f.conn
		f.mu.Unlock()
		_ = source.Close()
		time.Sleep(300 * time.Millisecond)
		requireForwardSetup(t, unix.Flock(int(lock.Fd()), unix.LOCK_UN))
		requireToolError(t, result(), errUnavailable)
		if closing.connections.Load() != 0 {
			t.Fatal("a closed source session reached SMTP")
		}
	})

	t.Run("Quota", func(t *testing.T) {
		f := plainForwardFixture(t)
		p := newSMTPPeer(t, "", "")
		p.config.DailyLimit = new(4)
		// The listener's configuration seeds recipients that stdio's does not,
		// one of them unusable. A remote call never reads either. Distinct
		// limits show whether the remote call stored a policy.
		local := p.config
		local.DailyLimit = new(3)
		p.config.RememberedRecipients = []string{"seed@recipient.test", "not a mailbox"}
		lost := newSMTPPeer(t, "", "lost final reply")
		lost.config.StateDir = p.config.StateDir
		args := f.arguments(false)

		// First use of fresh state: the slot counts, but no policy is stored.
		remote := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeForwardToken), "forward.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, remote, sendForwardTool, args), "accepted")
		policy, err := forwardpolicy.Inspect(local, forwardLogin)
		requireForwardSetup(t, err)
		if len(policy.RememberedRecipients) != 0 || policy.DailyLimit != 3 {
			t.Fatal("remote forward stored a policy or seeded or learned remembered recipients")
		}
		requireForwardSetup(t, forwardpolicy.SetLimit(local, forwardLogin, 4))

		requireSendOutcome(t, f.store.send(t.Context(), local, confirmation(t, f, local, f.prepare(t, false)), nil), "accepted")
		// With a stored policy, a remote forward to a recipient stdio never
		// confirmed is sent, and the remembered recipients stay unchanged.
		stored, err := forwardpolicy.Inspect(local, forwardLogin)
		requireForwardSetup(t, err)
		other := maps.Clone(args)
		other["to"] = "other@recipient.test"
		requireRemoteOutcome(t, callTool(t, remote, sendForwardTool, other), "accepted")
		policy, err = forwardpolicy.Inspect(local, forwardLogin)
		requireForwardSetup(t, err)
		if len(stored.RememberedRecipients) == 0 || !slices.Equal(policy.RememberedRecipients, stored.RememberedRecipients) {
			t.Fatal("remote forward consulted or updated stored remembered recipients")
		}
		<-p.deliveries
		<-p.deliveries
		if got := <-p.deliveries; got.to != "RCPT TO:<other@recipient.test>\r\n" {
			t.Fatal("remote forward did not reach the explicit new recipient")
		}
		uncertain := seenClient(t, forwardEndpoint(t, f, lost.config, nil, authorizeForwardToken), "forward.test", "2026-07-28")
		requireRemoteOutcome(t, callTool(t, uncertain, sendForwardTool, args), "unknown")

		exe, err := os.Executable()
		requireForwardSetup(t, err)
		if output, err := exec.CommandContext(t.Context(), exe, "-test.run=^TestRemoteForward$", "--", "--check-remote-quota", p.config.StateDir).CombinedOutput(); err != nil {
			t.Fatalf("quota restart check: %v\n%s", err, output)
		}
		requireToolError(t, callTool(t, remote, sendForwardTool, args), "quota_reached")
		// Stdio learned the recipient it confirmed, so it asks no form now.
		requireToolError(t, f.store.send(t.Context(), local, forwardRequest(t, f, f.prepare(t, false)), nil), "quota_reached")
		if p.connections.Load() != 3 || lost.connections.Load() != 1 {
			t.Fatal("quota refusal opened SMTP")
		}

		// The reservation waits for the state lock only until the request
		// deadline, and the client still receives a structured refusal.
		for _, target := range []string{"", "quota.db"} {
			t.Run("lock held/"+target, func(t *testing.T) {
				p := newSMTPPeer(t, "", "")
				p.config.Enabled, p.config.DailyLimit = false, new(1)
				locked, err := os.Open(filepath.Join(p.config.StateDir, target))
				requireForwardSetup(t, err)
				defer locked.Close()
				requireForwardSetup(t, unix.Flock(int(locked.Fd()), unix.LOCK_EX))

				session := seenClient(t, timedEndpoint(t, f.store.adapter, true, &p.config, nil, authorizeForwardToken, time.Second), "forward.test", "2026-07-28")
				requireToolError(t, callTool(t, session, sendForwardTool, args), errUnavailable)
				// Cancellation ends the wait well before the five-second bound.
				canceled, cancel := context.WithCancel(t.Context())
				time.AfterFunc(50*time.Millisecond, cancel)
				start := time.Now()
				if err := forwardpolicy.ReserveQuota(canceled, p.config, forwardLogin); err != forwardpolicy.ErrUnavailable {
					t.Fatalf("canceled reservation returned %v", err)
				}
				if waited := time.Since(start); waited > time.Second {
					t.Fatalf("canceled reservation waited %v for the lock", waited)
				}
				requireForwardSetup(t, unix.Flock(int(locked.Fd()), unix.LOCK_UN))
				if p.connections.Load() != 0 {
					t.Fatal("expired reservation opened SMTP")
				}
				requireForwardSetup(t, forwardpolicy.ReserveQuota(t.Context(), p.config, forwardLogin))
			})
		}

		for _, damage := range []string{"damaged", "missing"} {
			t.Run(damage, func(t *testing.T) {
				p := newSMTPPeer(t, "", "")
				path := filepath.Join(p.config.StateDir, "quota.db")
				if damage == "damaged" {
					requireForwardSetup(t, os.WriteFile(path, []byte("broken"), 0600))
				} else {
					requireForwardSetup(t, os.Remove(path))
				}
				session := seenClient(t, forwardEndpoint(t, f, p.config, nil, authorizeForwardToken), "forward.test", "2026-07-28")
				requireToolError(t, callTool(t, session, sendForwardTool, args), errUnavailable)
				if p.connections.Load() != 0 {
					t.Fatal("invalid quota state opened SMTP")
				}
			})
		}
	})
}
