package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// The burst workload: rounds of burstSearches search_mail calls sent at
// once, each over its own synthetic mailbox, whose every UID SEARCH the
// fixture holds for burstSearchDelay. A read may queue for burstQueue and
// then run for burstExecution.
const (
	burstSearches    = 4
	burstRounds      = 16
	burstMessages    = 3
	burstSearchDelay = 80 * time.Millisecond
	burstQueue       = 200 * time.Millisecond
	burstExecution   = time.Second
	// burstAbandon ends a request no budget has ended, so that it is
	// accounted as failed rather than left hanging.
	burstAbandon = 10 * time.Second
)

// BenchmarkReadPoolBurst measures bursts of public searches against read
// pools of one to four sessions, with activeReads matching each pool. It
// runs over the real HTTP handler and a synthetic TLS IMAP fixture, never
// Proton Mail Bridge, and asserts no elapsed time. One operation is
// burstRounds bursts. Every run is checked as Isolation and Synthetic
// describe; each reports what its name says.
func BenchmarkReadPoolBurst(b *testing.B) {
	for _, run := range []struct {
		name   string
		report func(*testing.B, int, burstTally)
	}{
		{"Metrics", reportBurstMetrics},
		{"Isolation", reportBurstOutcomes},
		{"Synthetic", reportBurstSynthetic},
	} {
		b.Run(run.name, func(b *testing.B) {
			for pool := 1; pool <= burstSearches; pool++ {
				b.Run("synthetic-pool="+strconv.Itoa(pool), func(b *testing.B) {
					tally := runBursts(b, pool)
					run.report(b, pool, tally)
					requireBurstIsolation(b, pool, tally)
					if tally.ok == 0 {
						b.Errorf("no synthetic search succeeded with a pool of %d", pool)
					}
				})
			}
		})
	}
}

// burstTally is every request's outcome in one benchmark run.
type burstTally struct {
	sent, ok, timeouts, busy int
	// unaccounted counts requests with no outcome, those the endpoint
	// authorized that have none and those answered that it never authorized.
	unaccounted int
	// failures describes each request that was neither ok, timed out nor
	// busy, crossed results included.
	failures []string
	// latencies holds each request's end-to-end time, whatever its outcome.
	latencies []time.Duration
	// elapsed is the bursts' wall time.
	elapsed time.Duration
	// peak is the most IMAP sessions the fixture ever had open at once.
	peak int
}

// burstMailbox names the synthetic mailbox that search index reads.
func burstMailbox(index int) string {
	return "Burst-" + strconv.Itoa(index+1)
}

func burstUIDValidity(index int) uint32 {
	return uint32(4101 + index)
}

func burstSubject(index, message int) string {
	return fmt.Sprintf("Synthetic burst %d message %d", index+1, message)
}

// runBursts serves a fresh fixture with readSessions and activeReads of pool
// and sends b.N times burstRounds bursts at it.
func runBursts(b *testing.B, pool int) burstTally {
	b.ReportAllocs()
	stateful := &testkit.StatefulOptions{BeforeUIDSearch: func() { time.Sleep(burstSearchDelay) }}
	for index := range burstSearches {
		mailbox := testkit.MailboxSeed{Name: burstMailbox(index), UIDValidity: burstUIDValidity(index)}
		for message := range burstMessages {
			mailbox.Messages = append(mailbox.Messages, testkit.MessageSeed{Body: "From: burst@example.test\r\nSubject: " + burstSubject(index, message+1) + "\r\n\r\nSynthetic\r\n"})
		}
		stateful.Mailboxes = append(stateful.Mailboxes, mailbox)
	}
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: stateful})
	if err != nil {
		b.Fatalf("start fake server: %v", err)
	}
	b.Cleanup(func() { _ = server.Close() })
	// Each request has its own token, which the endpoint authorizes before
	// any answer, and its own client, so no client's rate limit is reached.
	var mu sync.Mutex
	authorized := map[string]bool{}
	access := func(token string) (owneroauth.BearerAccess, bool) {
		mu.Lock()
		defer mu.Unlock()
		authorized[token] = true
		return owneroauth.BearerAccess{Client: token, Scopes: []string{owneroauth.ScopeRead}}, true
	}
	adapter, endpoint := serveReads(b, server, true, bridge.BoundsPatch{
		ReadSessions: bridge.Int(pool), ActiveReads: bridge.Int(pool),
		QueueTimeoutMs: bridge.Int(int(burstQueue.Milliseconds())), ReadTimeoutMs: bridge.Int(int(burstExecution.Milliseconds())),
	}, nil, 0, access)
	transport := endpoint.Client().Transport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = burstSearches
	client := &http.Client{Transport: transport}
	b.Cleanup(transport.CloseIdleConnections)

	// Log every session in first, outside the queue, so that bursts measure
	// searches rather than LOGINs.
	warmed := make(chan error, pool)
	for index := range pool {
		go func() {
			_, err := adapter.SearchMailPage(b.Context(), bridge.SearchQuery{Mailbox: burstMailbox(index)})
			warmed <- err
		}()
	}
	for range pool {
		if err := <-warmed; err != nil {
			b.Fatalf("warm-up search: %v", err)
		}
	}

	var tally burstTally
	// owners maps each result ID seen to the mailbox it was returned for.
	owners := map[string]int{}
	b.ResetTimer()
	answered := map[string]bool{}
	for range b.N {
		for range burstRounds {
			outcomes := burst(b.Context(), client, endpoint.URL, tally.sent)
			for index, outcome := range outcomes {
				token := burstToken(tally.sent)
				tally.sent++
				if outcome.code == "" && outcome.status == 0 {
					tally.unaccounted++
					continue
				}
				answered[token] = true
				mu.Lock()
				seen := authorized[token]
				mu.Unlock()
				if outcome.status != 0 && !seen {
					tally.unaccounted++
				}
				tally.latencies = append(tally.latencies, outcome.latency)
				switch {
				case outcome.status == http.StatusTooManyRequests:
					tally.busy++
				case outcome.status == http.StatusOK && outcome.code == errTimedOut:
					tally.timeouts++
				case outcome.status == http.StatusOK && outcome.code == "ok":
					if crossed := crossedResult(index, outcome.results, owners); crossed != "" {
						tally.failures = append(tally.failures, crossed)
						continue
					}
					tally.ok++
				default:
					tally.failures = append(tally.failures, fmt.Sprintf("%s: HTTP %d, %q", burstMailbox(index), outcome.status, outcome.code))
				}
			}
		}
	}
	b.StopTimer()
	mu.Lock()
	for token := range authorized {
		if !answered[token] {
			tally.unaccounted++
		}
	}
	mu.Unlock()
	tally.elapsed = b.Elapsed()
	tally.peak = server.PeakConnections()
	return tally
}

// burstOutcome is one search's end-to-end time, HTTP status and, for a 200,
// the tool error code or "ok" with its results.
type burstOutcome struct {
	latency time.Duration
	status  int
	code    string
	results []burstResult
}

type burstResult struct {
	ID          string `json:"id"`
	Mailbox     string `json:"mailbox"`
	UIDValidity uint32 `json:"uidvalidity"`
	UID         uint32 `json:"uid"`
	Subject     string `json:"subject"`
}

func burstToken(request int) string {
	return "burst-" + strconv.Itoa(request) + ".test"
}

// burst sends one search per synthetic mailbox at once, the first with
// request's token, and waits for all of them; outcomes are in mailbox order.
func burst(ctx context.Context, client *http.Client, endpoint string, request int) []burstOutcome {
	outcomes := make([]burstOutcome, burstSearches)
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	for index := range burstSearches {
		ready.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
				"name":"search_mail","arguments":{"mailbox":%q,"subject":"Synthetic burst"},"_meta":{
					"io.modelcontextprotocol/protocolVersion":"2026-07-28",
					"io.modelcontextprotocol/clientInfo":{"name":"burst.test","version":"1"},
					"io.modelcontextprotocol/clientCapabilities":{}
				}}}`, burstMailbox(index))
			ctx, cancel := context.WithTimeout(ctx, burstAbandon)
			defer cancel()
			ready.Done()
			<-start
			sent := time.Now()
			outcome := burstSearch(ctx, client, endpoint, burstToken(request+index), payload)
			outcome.latency = time.Since(sent)
			outcomes[index] = outcome
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()
	return outcomes
}

func burstSearch(ctx context.Context, client *http.Client, endpoint, token, payload string) burstOutcome {
	resp, err := postSearch(ctx, client, endpoint, token, strings.NewReader(payload))
	if err != nil {
		return burstOutcome{code: "disconnected"}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return burstOutcome{status: resp.StatusCode, code: "disconnected"}
	}
	if resp.StatusCode != http.StatusOK {
		return burstOutcome{status: resp.StatusCode}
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
		return burstOutcome{status: resp.StatusCode, code: "malformed"}
	}
	if rpc.Result.IsError {
		var failure struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal([]byte(rpc.Result.Content[0].Text), &failure)
		return burstOutcome{status: resp.StatusCode, code: failure.Error.Code}
	}
	var page struct {
		Results []burstResult `json:"results"`
	}
	if json.Unmarshal([]byte(rpc.Result.Content[0].Text), &page) != nil {
		return burstOutcome{status: resp.StatusCode, code: "malformed"}
	}
	return burstOutcome{status: resp.StatusCode, code: "ok", results: page.Results}
}

// crossedResult describes how a search of mailbox index returned anything
// but exactly that mailbox's own UIDs 1 to burstMessages under distinct,
// nonempty IDs, or is empty if it did. owners records each ID's mailbox
// across the run, so an ID is never another mailbox's.
func crossedResult(index int, results []burstResult, owners map[string]int) string {
	mailbox := burstMailbox(index)
	if len(results) != burstMessages {
		return fmt.Sprintf("%s: %d results, want %d", mailbox, len(results), burstMessages)
	}
	uids := map[uint32]bool{}
	ids := map[string]bool{}
	for _, result := range results {
		if result.Mailbox != mailbox || result.UIDValidity != burstUIDValidity(index) || result.Subject != burstSubject(index, int(result.UID)) {
			return fmt.Sprintf("%s: crossed result from %s, UIDVALIDITY %d", mailbox, result.Mailbox, result.UIDValidity)
		}
		if result.UID < 1 || result.UID > burstMessages || uids[result.UID] {
			return fmt.Sprintf("%s: UID %d unexpected or repeated, want each of 1 to %d once", mailbox, result.UID, burstMessages)
		}
		if result.ID == "" || ids[result.ID] {
			return fmt.Sprintf("%s: empty or repeated result ID for UID %d", mailbox, result.UID)
		}
		uids[result.UID] = true
		ids[result.ID] = true
		if owner, seen := owners[result.ID]; seen && owner != index {
			return fmt.Sprintf("%s: crossed result ID also returned for %s", mailbox, burstMailbox(owner))
		}
		owners[result.ID] = index
	}
	return ""
}

// reportBurstMetrics reports successful searches a second, end-to-end
// latency percentiles over every request, timeout and busy counts and the
// peak of open IMAP sessions; ReportAllocs adds bytes per operation.
func reportBurstMetrics(b *testing.B, _ int, tally burstTally) {
	b.ReportMetric(float64(tally.ok)/tally.elapsed.Seconds(), "searches/s")
	slices.Sort(tally.latencies)
	for _, percentile := range []int{50, 95, 99} {
		b.ReportMetric(float64(nearestRank(tally.latencies, percentile))/float64(time.Millisecond), "p"+strconv.Itoa(percentile)+"-ms")
	}
	b.ReportMetric(float64(tally.timeouts), "timeouts")
	b.ReportMetric(float64(tally.busy), "busy")
	b.ReportMetric(float64(tally.peak), "peak-sessions")
}

// nearestRank returns the percentile of sorted by the nearest-rank method.
func nearestRank(sorted []time.Duration, percentile int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	rank := (percentile*len(sorted) + 99) / 100
	return sorted[rank-1]
}

// reportBurstOutcomes reports every request's outcome, failed and
// unaccounted ones included.
func reportBurstOutcomes(b *testing.B, _ int, tally burstTally) {
	b.ReportMetric(float64(tally.sent), "requests")
	b.ReportMetric(float64(tally.ok), "ok")
	b.ReportMetric(float64(tally.timeouts), "timeouts")
	b.ReportMetric(float64(tally.busy), "busy")
	b.ReportMetric(float64(len(tally.failures)), "failed")
	b.ReportMetric(float64(tally.unaccounted), "unaccounted")
}

// requireBurstIsolation fails on crossed results, unexpected errors, more
// open IMAP sessions than the pool or an unaccounted request.
func requireBurstIsolation(b *testing.B, pool int, tally burstTally) {
	for _, failure := range tally.failures {
		b.Error(failure)
	}
	if tally.peak > pool {
		b.Errorf("%d IMAP sessions open at once, want at most readSessions %d", tally.peak, pool)
	}
	if tally.unaccounted != 0 {
		b.Errorf("%d of %d requests accounted for and %d unaccounted, want all %d accounted for", tally.ok+tally.timeouts+tally.busy+len(tally.failures), tally.sent, tally.unaccounted, tally.sent)
	}
}

// reportBurstSynthetic labels the measurement as synthetic.
func reportBurstSynthetic(b *testing.B, pool int, tally burstTally) {
	b.ReportMetric(float64(tally.ok), "ok")
	b.Logf("synthetic measurement: pool of %d over a loopback TLS IMAP fixture holding each UID SEARCH %v, not Proton Mail Bridge capacity", pool, burstSearchDelay)
}
