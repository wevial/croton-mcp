//go:build linux || darwin

package mcpserver

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"maps"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// statusText is the documented server_status result, with sendQuota only
// when quota is not empty.
func statusText(createDraft, sendDraft bool, quota string) string {
	text := fmt.Sprintf(`{"version":%q,"createDraft":%t,"sendDraft":%t`, version, createDraft, sendDraft)
	if quota != "" {
		text += `,"sendQuota":"` + quota + `"`
	}
	return text + "}"
}

// requireStatus requires session's tools/list to offer create_draft and
// send_draft exactly as wanted, server_status to report the same, and
// sendQuota to be quota.
func requireStatus(t *testing.T, session *mcp.ClientSession, createDraft, sendDraft bool, quota string) {
	t.Helper()
	list, err := session.ListTools(t.Context(), nil)
	requireForwardSetup(t, err)
	listed := func(name string) bool {
		return slices.ContainsFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == name })
	}
	if listed(createDraftTool) != createDraft || listed(sendDraftTool) != sendDraft {
		t.Fatalf("tools/list offers create_draft %t and send_draft %t, want %t and %t", listed(createDraftTool), listed(sendDraftTool), createDraft, sendDraft)
	}
	hints := listedTool(t, session, serverStatusTool).Annotations
	if !hints.ReadOnlyHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
		t.Fatalf("server_status hints = %+v, want read-only", hints)
	}
	result := callTool(t, session, serverStatusTool, map[string]any{})
	if want := statusText(createDraft, sendDraft, quota); result.IsError || resultText(t, result) != want {
		t.Fatalf("server_status = %s, want %s", resultText(t, result), want)
	}
}

// stateTree records every entry under root by mode, size, modification time
// and content.
func stateTree(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	requireForwardSetup(t, filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		var content []byte
		if info.Mode().IsRegular() {
			if content, err = os.ReadFile(path); err != nil {
				return err
			}
		}
		tree[path] = fmt.Sprintf("%v %d %d %x", info.Mode(), info.Size(), info.ModTime().UnixNano(), sha256.Sum256(content))
		return nil
	}))
	return tree
}

// statusAdapter opens an adapter on f's Bridge whose credential helper
// would create marker, so a helper launch is visible.
func statusAdapter(t *testing.T, f *forwardFixture, marker string) *bridge.Adapter {
	t.Helper()
	touch, err := exec.LookPath("touch")
	requireForwardSetup(t, err)
	cfg := f.config
	cfg.IMAP.CredentialCommand = []string{touch, marker}
	adapter, err := bridge.NewAdapter(cfg)
	requireForwardSetup(t, err)
	t.Cleanup(func() { _ = adapter.Close() })
	return adapter
}

// holdQuota takes dir's quota lock until the returned func runs.
func holdQuota(t *testing.T, dir string) func() {
	t.Helper()
	held, err := os.Open(dir)
	requireForwardSetup(t, err)
	requireForwardSetup(t, syscall.Flock(int(held.Fd()), syscall.LOCK_EX))
	return func() { _ = held.Close() }
}

func TestServerStatus(t *testing.T) {
	// Each stdio configuration reports exactly the draft tools its
	// tools/list offers, and quota status only beside send_draft.
	t.Run("Catalog", func(t *testing.T) {
		f := draftFixture(t)
		adapter := statusAdapter(t, f, filepath.Join(t.TempDir(), "helper"))
		p := newSMTPPeer(t, "", "")
		organize := bridge.WriteGroups{bridge.WriteGroupOrganize}
		send := bridge.WriteGroups{bridge.WriteGroupSend}
		for _, tc := range []struct {
			name                   string
			writes                 bool
			groups                 *bridge.WriteGroups
			submission             bridge.ForwardConfig
			createDraft, sendDraft bool
		}{
			{"read-only", false, nil, p.config, false, false},
			{"organize-only", true, &organize, p.config, true, false},
			{"send-only", true, &send, p.config, false, true},
			{"writers without SMTP", true, nil, bridge.ForwardConfig{}, true, false},
			{"every writer", true, nil, p.config, true, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := NewForwardPreviews(adapter)
				store.Submission = tc.submission
				session := connectTestClient(t, Options{Mail: adapter, Forward: store, Writes: tc.writes, WriteGroups: tc.groups})
				quota := ""
				if tc.sendDraft {
					quota = "checked"
				}
				requireStatus(t, session, tc.createDraft, tc.sendDraft, quota)
			})
		}

		// A server with no draft tools at all still reports.
		requireStatus(t, connectTestClient(t, Options{Mail: &fakeMail{}}), false, false, "")
	})

	// Initialized, missing and malformed quota state read as checked, missing
	// and unavailable. Nothing under the state's parent changes, no helper
	// runs and neither Bridge nor SMTP is reached.
	t.Run("Quota", func(t *testing.T) {
		f := draftFixture(t)
		marker := filepath.Join(t.TempDir(), "helper")
		adapter := statusAdapter(t, f, marker)
		p := newSMTPPeer(t, "", "")
		connections := bridgeConnections(f)
		parent := filepath.Dir(p.config.StateDir)
		malformed := filepath.Join(parent, "malformed")
		requireForwardSetup(t, os.Mkdir(malformed, 0o700))
		requireForwardSetup(t, os.WriteFile(filepath.Join(malformed, "quota.db"), []byte("not a quota database"), 0o600))

		for _, tc := range []struct{ dir, quota string }{
			{p.config.StateDir, "checked"},
			{filepath.Join(parent, "missing"), "missing"},
			{filepath.Join(parent, "empty"), "missing"},
			{malformed, "unavailable"},
		} {
			if strings.HasSuffix(tc.dir, "empty") {
				requireForwardSetup(t, os.Mkdir(tc.dir, 0o700))
			}
			before := stateTree(t, parent)
			store := NewForwardPreviews(adapter)
			store.Submission = p.config
			store.Submission.StateDir = tc.dir
			var audit auditLog
			session := connectTestClient(t, Options{Mail: adapter, Forward: store, Writes: true, Audit: audit.Auditor()})
			requireStatus(t, session, true, true, tc.quota)
			if after := stateTree(t, parent); !maps.Equal(before, after) {
				t.Fatalf("%s state changed: %v, then %v", tc.quota, before, after)
			}
			if strings.Contains(audit.String(), parent) || strings.Contains(audit.String(), "@") {
				t.Fatalf("audit names private state: %s", audit.String())
			}
			lines := auditLines(t, &audit)
			if len(lines) != 1 || lines[0]["tool"] != serverStatusTool || lines[0]["outcome"] != "ok" {
				t.Fatalf("audit = %v, want one ok server_status line", lines)
			}
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("a status check launched the credential helper: %v", err)
		}
		if bridgeConnections(f) != connections || p.connections.Load() != 0 {
			t.Fatal("a status check reached Bridge or SMTP")
		}
	})

	// Any argument is refused, and neither the refusal nor its audit line
	// names the private state path, an address or a raw diagnostic.
	t.Run("Errors", func(t *testing.T) {
		f := draftFixture(t)
		adapter := statusAdapter(t, f, filepath.Join(t.TempDir(), "helper"))
		p := newSMTPPeer(t, "", "")
		store := NewForwardPreviews(adapter)
		store.Submission = p.config
		var audit auditLog
		session := connectTestClient(t, Options{Mail: adapter, Forward: store, Writes: true, Audit: audit.Auditor()})
		connections := bridgeConnections(f)
		for _, args := range []any{
			map[string]any{"stateDir": p.config.StateDir},
			map[string]any{"login": forwardLogin},
			map[string]any{"verbose": true},
			map[string]any{"": nil},
		} {
			requireToolError(t, callTool(t, session, serverStatusTool, args), errInvalidArgument)
		}
		if strings.Contains(audit.String(), filepath.Dir(p.config.StateDir)) || strings.Contains(audit.String(), "@") {
			t.Fatalf("audit names private state: %s", audit.String())
		}
		for _, line := range auditLines(t, &audit) {
			if line["tool"] != serverStatusTool || line["outcome"] != "error" || line["code"] != errInvalidArgument {
				t.Fatalf("audit line = %v, want an invalid_argument refusal", line)
			}
		}
		if bridgeConnections(f) != connections || p.connections.Load() != 0 {
			t.Fatal("a refused status reached Bridge or SMTP")
		}
	})
}

func TestRemoteServerStatus(t *testing.T) {
	const reader, sender = "reader.test", "sender.test"
	grants := map[string]owneroauth.BearerAccess{
		reader: {Client: "r", Scopes: []string{owneroauth.ScopeRead}},
		sender: {Client: "s", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeSend}},
	}

	// A reader and a reader that may send query one service; only the
	// sender sees quota status, and a revoked grant sees none.
	t.Run("Grants", func(t *testing.T) {
		f := draftFixture(t)
		marker := filepath.Join(t.TempDir(), "helper")
		adapter := statusAdapter(t, f, marker)
		p := newSMTPPeer(t, "", "")
		connections := bridgeConnections(f)
		var revoked atomic.Bool
		var checks atomic.Int32
		access := func(token string) (owneroauth.BearerAccess, bool) {
			checks.Add(1)
			grant, ok := grants[token]
			return grant, ok && !(token == sender && revoked.Load())
		}
		var audit auditLog
		server := timedEndpoint(t, adapter, true, &p.config, audit.Auditor(), access, 10*time.Second)
		readSession := seenClient(t, server, reader, "2026-07-28")
		sendSession := seenClient(t, server, sender, "2026-07-28")
		requireStatus(t, readSession, false, false, "")
		requireStatus(t, sendSession, false, true, "checked")

		// A grant revoked while the quota check waits for its lock, after
		// dispatch passed, discloses nothing.
		release := holdQuota(t, p.config.StateDir)
		checks.Store(0)
		done := make(chan *mcp.CallToolResult, 1)
		go func() {
			result, err := sendSession.CallTool(t.Context(), &mcp.CallToolParams{Name: serverStatusTool, Arguments: map[string]any{}})
			if err != nil {
				result = &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}
			}
			done <- result
		}()
		// The listener, tool dispatch and the handler check the bearer.
		for deadline := time.Now().Add(5 * time.Second); checks.Load() < 3; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("server_status never reached its quota check")
			}
		}
		time.Sleep(100 * time.Millisecond)
		select {
		case result := <-done:
			t.Fatalf("server_status returned while the quota was held: %s", resultText(t, result))
		default:
		}
		revoked.Store(true)
		release()
		requireToolError(t, <-done, errAccessDenied)
		if result, err := sendSession.CallTool(t.Context(), &mcp.CallToolParams{Name: serverStatusTool, Arguments: map[string]any{}}); err == nil && !result.IsError {
			t.Fatalf("a revoked grant saw status: %s", resultText(t, result))
		}
		requireStatus(t, readSession, false, false, "")

		for _, private := range []string{reader, sender, filepath.Dir(p.config.StateDir), "@"} {
			if strings.Contains(audit.String(), private) {
				t.Fatalf("audit names %q: %s", private, audit.String())
			}
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("a status check launched the credential helper: %v", err)
		}
		if bridgeConnections(f) != connections || p.connections.Load() != 0 {
			t.Fatal("a status check reached Bridge or SMTP")
		}
	})

	// A sender whose writes are off or whose listener names no SMTP sees
	// what a reader sees.
	t.Run("Unconfigured", func(t *testing.T) {
		f := draftFixture(t)
		adapter := statusAdapter(t, f, filepath.Join(t.TempDir(), "helper"))
		p := newSMTPPeer(t, "", "")
		access := func(token string) (owneroauth.BearerAccess, bool) {
			grant, ok := grants[token]
			return grant, ok
		}
		for _, server := range []*httptest.Server{
			timedEndpoint(t, adapter, false, &p.config, nil, access, 10*time.Second),
			timedEndpoint(t, adapter, true, nil, nil, access, 10*time.Second),
		} {
			requireStatus(t, seenClient(t, server, reader, "2026-07-28"), false, false, "")
			requireStatus(t, seenClient(t, server, sender, "2026-07-28"), false, false, "")
		}
	})

	// A quota lock held past the request deadline reads as unavailable once
	// that deadline passes.
	t.Run("Deadline", func(t *testing.T) {
		f := draftFixture(t)
		adapter := statusAdapter(t, f, filepath.Join(t.TempDir(), "helper"))
		p := newSMTPPeer(t, "", "")
		access := func(token string) (owneroauth.BearerAccess, bool) {
			grant, ok := grants[token]
			return grant, ok
		}
		server := timedEndpoint(t, adapter, true, &p.config, nil, access, time.Second)
		session := seenClient(t, server, sender, "2026-07-28")
		defer holdQuota(t, p.config.StateDir)()
		started := time.Now()
		requireStatus(t, session, false, true, "unavailable")
		if elapsed := time.Since(started); elapsed > 4*time.Second {
			t.Fatalf("server_status waited %v past a one-second deadline", elapsed)
		}
	})
}
