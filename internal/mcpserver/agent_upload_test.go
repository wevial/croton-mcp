//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// deskWhois is another of the owner's devices, not the one the Mac paired on.
const deskWhois = `{"Node":{"StableID":"nodeDesk.test","User":7},"UserProfile":{"ID":7}}`

// agentPost sends body to the private intake over client as the paired Mac
// would, with any token and header, and returns the status and the
// receipt's upload ID, or zero when the connection ended first.
func (x *uploadFixture) agentPost(t *testing.T, client *http.Client, token string, header http.Header, contentType string, body io.Reader) (int, string) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, x.origin+agentPath, body)
	requireForwardSetup(t, err)
	maps.Copy(r.Header, header)
	r.Header.Set("Content-Type", contentType)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(r)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	var receipt struct {
		ID string `json:"uploadId"`
	}
	if resp.StatusCode == http.StatusOK {
		requireForwardSetup(t, json.NewDecoder(resp.Body).Decode(&receipt))
	}
	return resp.StatusCode, receipt.ID
}

// revokeAll unpairs every client a has, as the owner does with clients and
// unpair while serve runs.
func revokeAll(t *testing.T, a *owneroauth.Authority, dir string) {
	t.Helper()
	stop, err := a.ListenOwner(t.Context())
	requireForwardSetup(t, err)
	defer stop()
	var listing bytes.Buffer
	requireForwardSetup(t, owneroauth.Admin(t.Context(), dir, "clients", "", &listing))
	for line := range strings.Lines(listing.String()) {
		id, _, _ := strings.Cut(line, "\t")
		requireForwardSetup(t, owneroauth.Admin(t.Context(), dir, "unpair", id, io.Discard))
	}
}

func TestAgentIntake(t *testing.T) {
	files := uploadBatch(3)
	contentType, body := batchForm(files)

	// A mail bearer, the paired grant from another of the owner's devices
	// or with a browser's Origin, and any bearer once writes are off, are
	// all refused before the slot is taken, so nothing is kept.
	t.Run("Denied", func(t *testing.T) {
		x, a, dir := storyAgentServer(t)
		token := storyAgentGrant(t, x, a, dir)
		mail := pairOwner(t, a, dir, "https://issuer.test", "mail.organize")
		refuse := func(label string, want int, client *http.Client, token string, header http.Header) {
			t.Helper()
			if status, id := x.agentPost(t, client, token, header, contentType, bytes.NewReader(body)); status != want || id != "" {
				t.Fatalf("%s: HTTP %d, want %d", label, status, want)
			}
			x.requireEmpty(t, label)
			x.requireNoBridge(t, label)
		}

		refuse("a mail bearer", http.StatusUnauthorized, x.private.Client(), mail, nil)
		x.write(t, "whois", deskWhois)
		refuse("another node", http.StatusUnauthorized, x.private.Client(), token, nil)
		x.write(t, "whois", ownerWhois)
		refuse("a browser Origin", http.StatusForbidden, x.private.Client(), token, http.Header{"Origin": {x.origin}})

		// The same bearer still stages files, so only those conditions refused it.
		status, id := x.agentPost(t, x.private.Client(), token, nil, contentType, bytes.NewReader(body))
		if status != http.StatusOK {
			t.Fatalf("the paired grant was refused: HTTP %d", status)
		}
		x.requireHeldBatch(t, id, files)
		x.takeLog()

		// Restart with writes off at the same private origin and state.
		requireForwardSetup(t, a.Close())
		off := x.settings
		off.SetWrites(bridge.WritesConfig{Enabled: new(false)})
		restarted, err := owneroauth.Open(dir, "https://issuer.test", off)
		requireForwardSetup(t, err)
		t.Cleanup(func() { _ = restarted.Close() })
		address := x.private.Listener.Addr().String()
		x.private.Close()
		listener, err := net.Listen("tcp", address)
		requireForwardSetup(t, err)
		private := httptest.NewUnstartedServer(restarted.PrivateHandler(x.uploads))
		_ = private.Listener.Close()
		private.Listener = listener
		private.StartTLS()
		t.Cleanup(private.Close)
		refuse("disabled writes", http.StatusNotFound, private.Client(), token, nil)
	})

	t.Run("Revoked", func(t *testing.T) {
		// Revoked while the files arrive, the grant keeps nothing and
		// publishes no handle.
		t.Run("Intake", func(t *testing.T) {
			x, a, dir := storyAgentServer(t)
			token := storyAgentGrant(t, x, a, dir)
			half := len(body) / 2
			reader, writer := io.Pipe()
			done := make(chan int, 1)
			go func() {
				status, _ := x.agentPost(t, x.private.Client(), token, nil, contentType, reader)
				done <- status
			}()
			go func() { _, _ = writer.Write(body[:half]) }()
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				x.uploads.mu.Lock()
				reserved := x.uploads.reserved
				x.uploads.mu.Unlock()
				if reserved {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the intake never took the slot")
				}
			}
			revokeAll(t, a, dir)
			go func() {
				_, _ = writer.Write(body[half:])
				_ = writer.Close()
			}()
			if status := <-done; status != http.StatusUnauthorized {
				t.Fatalf("intake across revocation: HTTP %d, want 401", status)
			}
			x.requireEmpty(t, "a revoked intake")
			x.requireNoBridge(t, "a revoked intake")
		})

		// Revoked before create_draft takes it, the handle saves nothing,
		// and the next upload gets the slot.
		t.Run("Redemption", func(t *testing.T) {
			x, a, dir := storyAgentServer(t)
			status, id := x.agentPost(t, x.private.Client(), storyAgentGrant(t, x, a, dir), nil, contentType, bytes.NewReader(body))
			if status != http.StatusOK {
				t.Fatalf("staging returned HTTP %d", status)
			}
			x.takeLog()
			revokeAll(t, a, dir)
			session := seenClient(t, x.endpoint(t, x.uploads, nil), "organize.test", "2026-07-28")
			requireToolError(t, callTool(t, session, createDraftTool, uploadArgs(id)), errNotFound)
			x.requireNoBridge(t, "a revoked handle")
			x.requireEmpty(t, "a revoked handle")

			status, id = x.agentPost(t, x.private.Client(), storyAgentGrant(t, x, a, dir), nil, contentType, bytes.NewReader(body))
			if status != http.StatusOK {
				t.Fatalf("staging again returned HTTP %d", status)
			}
			x.takeLog()
			revokeAll(t, a, dir)
			x.share(t, "report.pdf", uploadedReport(0))
			requireToolError(t, callTool(t, session, createDraftTool, uploadArgs(id)), errNotFound)
			x.requireNoBridge(t, "a handle revoked while unused")
		})
	})
}
