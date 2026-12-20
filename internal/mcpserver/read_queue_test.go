package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// publicReads is the default read queue over one Bridge session.
var publicReads = bridge.Bounds{ReadSessions: 1, ActiveReads: 3, WaitingReads: 8, QueueTimeoutMs: 10000, ReadTimeoutMs: 10000}

// readQueue serves one adapter over a public endpoint. Each UID SEARCH and
// UID STORE the fixture receives takes the current gate, is reported and then
// waits for that gate.
type readQueue struct {
	adapter  *bridge.Adapter
	endpoint *httptest.Server
	searched chan struct{}
	stored   chan struct{}

	mu         sync.Mutex
	searchGate chan struct{}
	storeGate  chan struct{}
	revoked    map[string]bool
	checks     map[string]int
}

const (
	queueUIDValidity    = 7
	queueCommandTimeout = 30 * time.Second
	// queueHTTPTimeout is the listener's timeout for calls other than public
	// reads. It is shorter than every read budget here, so a read held to it
	// rather than to its own budgets fails.
	queueHTTPTimeout = 500 * time.Millisecond
)

// newReadQueue's listener has readTimeout as its http.Server ReadTimeout, if
// not zero.
func newReadQueue(t *testing.T, patch bridge.BoundsPatch, audit *Auditor, readTimeout time.Duration) *readQueue {
	t.Helper()
	q := &readQueue{
		searched: make(chan struct{}, 64), stored: make(chan struct{}, 4),
		searchGate: make(chan struct{}), storeGate: make(chan struct{}),
		revoked: map[string]bool{}, checks: map[string]int{},
	}
	close(q.searchGate)
	close(q.storeGate)

	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &testkit.StatefulOptions{
		Mailboxes: []testkit.MailboxSeed{{Name: "INBOX", UIDValidity: queueUIDValidity, Messages: []testkit.MessageSeed{{UID: 1, Body: "From: sender@example.test\r\nSubject: Queued\r\n\r\nSynthetic\r\n"}}}},
		BeforeUIDSearch: func() {
			gate := q.gate(&q.searchGate)
			q.searched <- struct{}{}
			<-gate
		},
		BeforeUIDStore: func() {
			gate := q.gate(&q.storeGate)
			q.stored <- struct{}{}
			<-gate
		},
	}})
	if err != nil {
		t.Fatalf("start fake server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	// Registered after the server's Close, so it runs first and no fixture
	// command stays held.
	t.Cleanup(q.openAll)

	access := func(token string) (owneroauth.BearerAccess, bool) {
		q.mu.Lock()
		defer q.mu.Unlock()
		q.checks[token]++
		return owneroauth.BearerAccess{Client: "queue-client.test", Scopes: []string{owneroauth.ScopeRead}}, strings.HasSuffix(token, ".test") && !q.revoked[token]
	}
	q.adapter, q.endpoint = serveReads(t, server, true, patch, audit, readTimeout, access)
	return q
}

// serveReads serves an adapter over server through a public or private
// endpoint whose listener has readTimeout as its http.Server ReadTimeout, if not zero.
func serveReads(tb testing.TB, server *testkit.Server, public bool, patch bridge.BoundsPatch, audit *Auditor, readTimeout time.Duration, access func(string) (owneroauth.BearerAccess, bool)) (*bridge.Adapter, *httptest.Server) {
	tb.Helper()
	host, portText, err := net.SplitHostPort(server.Addr())
	if err != nil {
		tb.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		tb.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		tb.Fatal(err)
	}
	config := bridge.Config{Bounds: patch, IMAP: bridge.IMAPConfig{
		Host: host, Port: port, TLSMode: bridge.TLSModeImplicit,
		CredentialCommand: []string{executable, "-test.run=TestMCPCredentialHelperProcess", "--", "valid"},
		TLS:               bridge.TLSConfig{SPKISHA256: server.SPKISHA256()},
		ConnectTimeoutMs:  2000,
		// Longer than every read budget here, so only a budget ends a read.
		CommandTimeoutMs: int(queueCommandTimeout.Milliseconds()),
	}}
	validated, err := bridge.ValidateConfig(config)
	if err != nil {
		tb.Fatal(err)
	}
	adapter, err := bridge.NewAdapter(config)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = adapter.Close() })
	adapter.AuditGate(audit.Gate)

	// A private listener has no read queue, so its reads end at timeout.
	timeout := queueHTTPTimeout
	if !public {
		timeout = queueCommandTimeout
	}
	endpoint := httptest.NewUnstartedServer(nil)
	handler, err := NewHTTP("http://"+endpoint.Listener.Addr().String(), owneroauth.Settings{}, public, adapter, nil, nil, "", nil, audit, timeout, validated.Bounds, access, http.NotFoundHandler())
	if err != nil {
		tb.Fatal(err)
	}
	endpoint.Config.Handler = handler
	endpoint.Config.ReadTimeout = readTimeout
	endpoint.Start()
	tb.Cleanup(endpoint.Close)
	return adapter, endpoint
}

// gate returns the current gate that held commands wait on.
func (q *readQueue) gate(gate *chan struct{}) chan struct{} {
	q.mu.Lock()
	defer q.mu.Unlock()
	return *gate
}

// hold makes later commands wait on gate until the returned function opens it.
func (q *readQueue) hold(gate *chan struct{}) func() {
	held := make(chan struct{})
	q.mu.Lock()
	*gate = held
	q.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { close(held) }) }
}

// pass lets later commands through while those already held stay held.
func (q *readQueue) pass(gate *chan struct{}) {
	open := make(chan struct{})
	close(open)
	q.mu.Lock()
	*gate = open
	q.mu.Unlock()
}

func (q *readQueue) openAll() {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, gate := range []chan struct{}{q.searchGate, q.storeGate} {
		select {
		case <-gate:
		default:
			close(gate)
		}
	}
}

// dispatched waits until token's call has passed HTTP admission and been
// authorized again at MCP dispatch, so it holds its place in the queue.
func (q *readQueue) dispatched(t *testing.T, token string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		q.mu.Lock()
		checks := q.checks[token]
		q.mu.Unlock()
		if checks >= 2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s was not dispatched", token)
		}
	}
}

func (q *readQueue) revoke(token string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.revoked[token] = true
}

// quiet fails if a UID SEARCH reaches the fixture before settle passes.
func (q *readQueue) quiet(t *testing.T, what string) {
	t.Helper()
	select {
	case <-q.searched:
		t.Fatalf("%s reached UID SEARCH", what)
	case <-time.After(150 * time.Millisecond):
	}
}

// queuedSearch is one search_mail request's outcome: its HTTP status and,
// for a 200, the tool error code or "ok".
type queuedSearch struct {
	status int
	code   string
}

const searchCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
	"name":"search_mail","arguments":{"mailbox":"INBOX","subject":"queued-argument.test"},"_meta":{
		"io.modelcontextprotocol/protocolVersion":"2026-07-28",
		"io.modelcontextprotocol/clientInfo":{"name":"queue.test","version":"1"},
		"io.modelcontextprotocol/clientCapabilities":{}
	}}}`

func (q *readQueue) search(ctx context.Context, token string) queuedSearch {
	return q.send(ctx, token, strings.NewReader(searchCall))
}

// send posts payload as a search_mail request.
func (q *readQueue) send(ctx context.Context, token string, payload io.Reader) queuedSearch {
	resp, err := postSearch(ctx, q.endpoint.Client(), q.endpoint.URL, token, payload)
	if err != nil {
		return queuedSearch{code: "disconnected"}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return queuedSearch{status: resp.StatusCode}
	}
	var rpc struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if json.Unmarshal(body, &rpc) != nil || len(rpc.Result.Content) == 0 {
		return queuedSearch{status: resp.StatusCode, code: "malformed"}
	}
	if !rpc.Result.IsError {
		return queuedSearch{status: resp.StatusCode, code: "ok"}
	}
	var failure struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal([]byte(rpc.Result.Content[0].Text), &failure)
	return queuedSearch{status: resp.StatusCode, code: failure.Error.Code}
}

// postSearch posts payload to endpoint as a search_mail request.
func postSearch(ctx context.Context, client *http.Client, endpoint, token string, payload io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint+"/mcp", payload)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "search_mail")
	return client.Do(req)
}

// start sends a search on its own goroutine.
func (q *readQueue) start(ctx context.Context, token string) <-chan queuedSearch {
	done := make(chan queuedSearch, 1)
	go func() { done <- q.search(ctx, token) }()
	return done
}

func requireSearch(t *testing.T, done <-chan queuedSearch, want queuedSearch) {
	t.Helper()
	if got := receiveWithin(t, done, "search result"); got != want {
		t.Fatalf("search = %+v, want %+v", got, want)
	}
}

func receiveWithin[T any](t *testing.T, channel <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-channel:
		return value
	case <-time.After(15 * time.Second):
		t.Fatalf("%s did not arrive", what)
		var zero T
		return zero
	}
}

func TestReadQueue(t *testing.T) {
	ok := queuedSearch{status: http.StatusOK, code: "ok"}
	busy := queuedSearch{status: http.StatusTooManyRequests}

	t.Run("Capacity", func(t *testing.T) {
		for _, tc := range []struct {
			name           string
			sessions, sent int
			active         int
		}{
			{"ThreeSessions", 3, 11, 3},
			{"OneSession", 1, 9, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				q := newReadQueue(t, bridge.BoundsPatch{ReadSessions: bridge.Int(tc.sessions)}, nil, 0)
				release := q.hold(&q.searchGate)
				var results []<-chan queuedSearch
				for index := range tc.sent {
					token := "queued-" + strconv.Itoa(index) + ".test"
					results = append(results, q.start(t.Context(), token))
				}
				for index := range tc.sent {
					q.dispatched(t, "queued-"+strconv.Itoa(index)+".test")
				}
				for range tc.active {
					receiveWithin(t, q.searched, "active UID SEARCH")
				}
				q.quiet(t, "a waiting search")

				// Every place is taken, so the next search is refused at once.
				if got := q.search(t.Context(), "overflow.test"); got != busy {
					t.Fatalf("overflow search = %+v, want HTTP 429", got)
				}

				release()
				for _, done := range results {
					requireSearch(t, done, ok)
				}
				for range tc.sent - tc.active {
					receiveWithin(t, q.searched, "queued UID SEARCH")
				}
			})
		}
	})

	t.Run("ActiveReads", func(t *testing.T) {
		// Four sessions, but activeReads lets only three searches hold one.
		q := newReadQueue(t, bridge.BoundsPatch{ReadSessions: bridge.Int(4)}, nil, 0)
		// Log all four in first through reads outside the queue, so only the
		// cap, not a LOGIN, keeps a fourth search from UID SEARCH.
		release := q.hold(&q.searchGate)
		warmed := make(chan error, 4)
		for range 4 {
			go func() {
				_, err := q.adapter.SearchMailPage(t.Context(), bridge.SearchQuery{Mailbox: "INBOX"})
				warmed <- err
			}()
		}
		for range 4 {
			receiveWithin(t, q.searched, "login UID SEARCH")
		}
		release()
		for range 4 {
			if err := receiveWithin(t, warmed, "login search"); err != nil {
				t.Fatalf("login search: %v", err)
			}
		}

		var releases []func()
		defer func() {
			for _, release := range releases {
				release()
			}
		}()
		var results []<-chan queuedSearch
		for index := range 3 {
			token := "active-" + strconv.Itoa(index) + ".test"
			releases = append(releases, q.hold(&q.searchGate))
			results = append(results, q.start(t.Context(), token))
			receiveWithin(t, q.searched, "active UID SEARCH")
		}
		releases = append(releases, q.hold(&q.searchGate))
		fourth := q.start(t.Context(), "fourth.test")
		q.dispatched(t, "fourth.test")
		q.quiet(t, "a fourth search beside three active")

		// Releasing one of the three lets the fourth reach UID SEARCH.
		releases[0]()
		requireSearch(t, results[0], ok)
		receiveWithin(t, q.searched, "fourth UID SEARCH")
		for _, release := range releases[1:] {
			release()
		}
		for _, done := range append(results[1:], fourth) {
			requireSearch(t, done, ok)
		}
	})

	t.Run("Budgets", func(t *testing.T) {
		const budget = 1500 * time.Millisecond
		q := newReadQueue(t, bridge.BoundsPatch{ReadSessions: bridge.Int(1), QueueTimeoutMs: bridge.Int(int(budget.Milliseconds())), ReadTimeoutMs: bridge.Int(int(budget.Milliseconds()))}, nil, 0)
		// Log in first, so the holder's budget covers only its search.
		requireSearch(t, q.start(t.Context(), "login.test"), ok)
		<-q.searched

		release := q.hold(&q.searchGate)
		holder := q.start(t.Context(), "holder.test")
		receiveWithin(t, q.searched, "holder UID SEARCH")

		// The queued search spends most of its queue budget, then its
		// SEARCH is held past what remains of it.
		sent := time.Now()
		queued := q.start(t.Context(), "queued.test")
		q.dispatched(t, "queued.test")
		time.Sleep(budget - time.Since(sent) - 500*time.Millisecond)
		releaseQueued := q.hold(&q.searchGate)
		release()
		requireSearch(t, holder, ok)

		receiveWithin(t, q.searched, "queued UID SEARCH")
		time.Sleep(time.Until(sent.Add(budget + 200*time.Millisecond)))
		releaseQueued()
		requireSearch(t, queued, ok)
		if elapsed := time.Since(sent); elapsed <= budget {
			t.Fatalf("queued search took %v, want more than its queue budget and the listener's timeout", elapsed)
		}

		// Held past its own budget, the search times out then, not at the
		// listener's timeout, its two budgets together or the command
		// timeout, and frees the only session while its SEARCH is still held.
		release = q.hold(&q.searchGate)
		defer release()
		started := time.Now()
		overrun := q.start(t.Context(), "overrun.test")
		receiveWithin(t, q.searched, "overrun UID SEARCH")
		requireSearch(t, overrun, queuedSearch{status: http.StatusOK, code: errTimedOut})
		if elapsed := time.Since(started); elapsed < budget || elapsed >= 2*budget {
			t.Fatalf("overrun search ended after %v, want its %v read budget", elapsed, budget)
		}
		q.pass(&q.searchGate)
		requireSearch(t, q.start(t.Context(), "after.test"), ok)
	})

	t.Run("Body", func(t *testing.T) {
		const short, long = 300 * time.Millisecond, 10 * time.Second
		for _, tc := range []struct {
			name               string
			queue, readTimeout time.Duration
		}{
			{"Queue", short, 0},
			// The listener's read timeout counts from the request's first
			// byte; a queue budget no shorter leaves it in place.
			{"Listener", long, short},
		} {
			t.Run(tc.name, func(t *testing.T) {
				q := newReadQueue(t, bridge.BoundsPatch{ActiveReads: bridge.Int(1), WaitingReads: bridge.Int(0), QueueTimeoutMs: bridge.Int(int(tc.queue.Milliseconds()))}, nil, tc.readTimeout)

				// The only place is taken by a search whose body stalls halfway.
				body, stall := io.Pipe()
				defer stall.Close()
				go func() { _, _ = io.WriteString(stall, searchCall[:len(searchCall)/2]) }()
				sent := time.Now()
				slow := make(chan queuedSearch, 1)
				go func() { slow <- q.send(t.Context(), "slow.test", body) }()

				// It gives the place up when the shorter deadline ends, not
				// when the body would finish, and then the next search runs.
				requireSearch(t, slow, queuedSearch{status: http.StatusRequestTimeout})
				if elapsed := time.Since(sent); elapsed < short || elapsed >= long {
					t.Fatalf("slow body refused after %v, want %v", elapsed, short)
				}
				q.quiet(t, "a stalled search")
				requireSearch(t, q.start(t.Context(), "after.test"), ok)
				receiveWithin(t, q.searched, "after UID SEARCH")
			})
		}
	})

	t.Run("Drop", func(t *testing.T) {
		for _, drop := range []string{"Expire", "Disconnect", "Revoke"} {
			t.Run(drop, func(t *testing.T) {
				// Only the expiring search has a queue budget shorter than the writer's hold.
				queue := 10000
				if drop == "Expire" {
					queue = 500
				}
				var log auditLog
				q := newReadQueue(t, bridge.BoundsPatch{ReadSessions: bridge.Int(3), QueueTimeoutMs: bridge.Int(queue)}, log.Auditor(), 0)

				// The writer's checks run, then its STORE holds every session.
				releaseWriter := q.hold(&q.storeGate)
				written := make(chan error, 1)
				go func() {
					_, err := q.adapter.SetSeen(context.Background(), "INBOX", queueUIDValidity, []uint32{1}, true)
					written <- err
				}()
				receiveWithin(t, q.stored, "held STORE")
				for len(q.searched) > 0 {
					<-q.searched
				}

				ctx, disconnect := context.WithCancel(t.Context())
				defer disconnect()
				waiting := q.start(ctx, "waiting.test")
				q.dispatched(t, "waiting.test")
				switch drop {
				case "Expire":
					requireSearch(t, waiting, queuedSearch{status: http.StatusOK, code: errTimedOut})
				case "Disconnect":
					disconnect()
					requireSearch(t, waiting, queuedSearch{code: "disconnected"})
					waitAudit(t, &log, `"outcome":"canceled"`)
				case "Revoke":
					q.revoke("waiting.test")
				}

				releaseWriter()
				if err := receiveWithin(t, written, "writer"); err != nil {
					t.Fatalf("writer: %v", err)
				}
				if drop == "Revoke" {
					requireSearch(t, waiting, queuedSearch{status: http.StatusOK, code: errAccessDenied})
				}
				q.quiet(t, "a dropped search")

				requireSearch(t, q.start(t.Context(), "later.test"), ok)
				receiveWithin(t, q.searched, "later UID SEARCH")
			})
		}
	})

	t.Run("Config", func(t *testing.T) {
		q := newReadQueue(t, bridge.BoundsPatch{ReadSessions: bridge.Int(1), WaitingReads: bridge.Int(0)}, nil, 0)
		release := q.hold(&q.searchGate)
		holder := q.start(t.Context(), "holder.test")
		receiveWithin(t, q.searched, "holder UID SEARCH")
		if got := q.search(t.Context(), "overflow.test"); got != busy {
			t.Fatalf("overflow search = %+v, want HTTP 429", got)
		}
		release()
		requireSearch(t, holder, ok)

		for _, tc := range []struct {
			name  string
			patch bridge.BoundsPatch
			valid bool
		}{
			{"active four", bridge.BoundsPatch{ActiveReads: bridge.Int(4)}, true},
			{"active five", bridge.BoundsPatch{ActiveReads: bridge.Int(5)}, false},
			{"active zero", bridge.BoundsPatch{ActiveReads: bridge.Int(0)}, false},
			{"waiting zero", bridge.BoundsPatch{WaitingReads: bridge.Int(0)}, true},
			{"waiting eight", bridge.BoundsPatch{WaitingReads: bridge.Int(8)}, true},
			{"waiting nine", bridge.BoundsPatch{WaitingReads: bridge.Int(9)}, false},
			{"waiting negative", bridge.BoundsPatch{WaitingReads: bridge.Int(-1)}, false},
			{"queue one", bridge.BoundsPatch{QueueTimeoutMs: bridge.Int(1)}, true},
			{"queue 10000", bridge.BoundsPatch{QueueTimeoutMs: bridge.Int(10000)}, true},
			{"queue 10001", bridge.BoundsPatch{QueueTimeoutMs: bridge.Int(10001)}, false},
			{"queue zero", bridge.BoundsPatch{QueueTimeoutMs: bridge.Int(0)}, false},
			{"read one", bridge.BoundsPatch{ReadTimeoutMs: bridge.Int(1)}, true},
			{"read 10000", bridge.BoundsPatch{ReadTimeoutMs: bridge.Int(10000)}, true},
			{"read 10001", bridge.BoundsPatch{ReadTimeoutMs: bridge.Int(10001)}, false},
			{"read zero", bridge.BoundsPatch{ReadTimeoutMs: bridge.Int(0)}, false},
		} {
			config := bridge.Config{Bounds: tc.patch, IMAP: bridge.IMAPConfig{CredentialCommand: []string{"/bin/true"}, TLS: bridge.TLSConfig{SPKISHA256: strings.Repeat("0", 64)}}}
			_, err := bridge.ValidateConfig(config)
			if tc.valid && err != nil || !tc.valid && bridge.CodeOf(err) != bridge.CodeBoundsExceeded {
				t.Fatalf("%s: ValidateConfig = %v", tc.name, err)
			}
		}

		validated, err := bridge.ValidateConfig(bridge.Config{IMAP: bridge.IMAPConfig{CredentialCommand: []string{"/bin/true"}, TLS: bridge.TLSConfig{SPKISHA256: strings.Repeat("0", 64)}}})
		if err != nil {
			t.Fatal(err)
		}
		got := validated.Bounds
		if got.ReadSessions != publicReads.ReadSessions || got.ActiveReads != publicReads.ActiveReads || got.WaitingReads != publicReads.WaitingReads || got.QueueTimeoutMs != publicReads.QueueTimeoutMs || got.ReadTimeoutMs != publicReads.ReadTimeoutMs {
			t.Fatalf("default bounds = %+v, want the read queue of %+v", got, publicReads)
		}
	})

	t.Run("Audit", func(t *testing.T) {
		const queue = time.Second
		var log auditLog
		q := newReadQueue(t, bridge.BoundsPatch{ReadSessions: bridge.Int(1), QueueTimeoutMs: bridge.Int(int(queue.Milliseconds()))}, log.Auditor(), 0)

		// An expired search waited from its headers for the whole queue budget.
		release := q.hold(&q.searchGate)
		holder := q.start(t.Context(), "holder.test")
		receiveWithin(t, q.searched, "holder UID SEARCH")
		sent := time.Now()
		requireSearch(t, q.start(t.Context(), "expired.test"), queuedSearch{status: http.StatusOK, code: errTimedOut})
		expiredFor := time.Since(sent)
		release()
		requireSearch(t, holder, ok)

		// An acquired search's wait ends at the lease and its hold begins there.
		release = q.hold(&q.searchGate)
		holder = q.start(t.Context(), "holder-two.test")
		receiveWithin(t, q.searched, "second holder UID SEARCH")
		acquired := q.start(t.Context(), "acquired.test")
		q.dispatched(t, "acquired.test")
		dispatched := time.Now()
		time.Sleep(queue / 4)
		released := time.Now()
		release()
		requireSearch(t, holder, ok)
		requireSearch(t, acquired, ok)
		answered := time.Since(released)

		gate := `"event":"bridge_gate"`
		lines := waitAudit(t, &log, gate, gate, gate, gate)
		var gates []map[string]any
		for _, line := range lines {
			if line["event"] == "bridge_gate" {
				gates = append(gates, line)
			}
		}
		// Each search wrote one gate line, as its wait ended: the expired
		// one, the two holders and then the one queued behind the second.
		if len(gates) != 4 {
			t.Fatalf("gate lines = %v, want one per search", gates)
		}
		expired := gates[0]
		wait := time.Duration(expired["wait_us"].(float64)) * time.Microsecond
		if expired["outcome"] != "canceled" || wait < queue || wait > expiredFor || expired["hold_us"] != nil || expired["worker"] != nil {
			t.Fatalf("expired gate line = %v, want a canceled wait of the queue budget with no hold or worker", expired)
		}
		last := gates[3]
		wait = time.Duration(last["wait_us"].(float64)) * time.Microsecond
		hold := time.Duration(last["hold_us"].(float64)) * time.Microsecond
		if last["outcome"] != "acquired" || wait < released.Sub(dispatched) || hold > answered || last["worker"] != 1.0 {
			t.Fatalf("acquired gate line = %v, want the queue in wait_us, not hold_us, and worker 1", last)
		}
		for _, line := range gates {
			if line["outcome"] == "acquired" && line["worker"] != 1.0 {
				t.Fatalf("acquired gate line = %v, want worker 1", line)
			}
		}
		for _, fragment := range []string{"queued-argument", "INBOX", "holder", "expired.test", "acquired.test", "Bearer", `"queue.test"`} {
			if strings.Contains(log.String(), fragment) {
				t.Fatalf("audit names %q: %s", fragment, log.String())
			}
		}
	})
}

// waitAudit waits until the log holds a line with each fragment, a
// fragment listed n times needing n lines, and returns every line.
func waitAudit(t *testing.T, log *auditLog, fragments ...string) []map[string]any {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		text := log.String()
		complete := true
		need := map[string]int{}
		for _, fragment := range fragments {
			need[fragment]++
		}
		for fragment, count := range need {
			if strings.Count(text, fragment) < count {
				complete = false
			}
		}
		if complete {
			return auditLines(t, log)
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit = %s, want %v", text, fragments)
		}
	}
}
