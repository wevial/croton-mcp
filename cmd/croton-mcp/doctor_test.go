package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

func TestSendDoctor(t *testing.T) {
	root := canonicalTempDir(t)
	path := filepath.Join(root, "config.json")
	stateDir := filepath.Join(root, "forward")
	sentinel := filepath.Join(root, "helper-ran")
	touch, err := exec.LookPath("touch")
	if err != nil {
		t.Fatal(err)
	}

	// A reachable fake Bridge, so a doctor that dialed would run the helper.
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	host, port, err := net.SplitHostPort(server.Addr())
	if err != nil {
		t.Fatal(err)
	}

	const address = "owner@bridge.test"
	configure := func(writes map[string]any, forward map[string]any) {
		t.Helper()
		data, err := json.Marshal(map[string]any{
			"imap": map[string]any{
				"host": host, "port": json.RawMessage(port), "tlsMode": "implicit",
				"tls": map[string]string{"spkiSha256": server.SPKISHA256()}, "credentialCommand": []string{touch, sentinel},
			},
			"writes":  writes,
			"forward": forward,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	senders := []map[string]string{{"login": address, "address": "alias@bridge.test"}}
	send := map[string]any{"smtpPort": 1025, "stateDir": stateDir}
	doctor := func(want string, wantSuccess bool) {
		t.Helper()
		var stderr bytes.Buffer
		cmd := serverCommand(t, path, &stderr)
		cmd.Args = []string{cmd.Path, "doctor", "--config", path}
		stdout, err := cmd.Output()
		if (err == nil) != wantSuccess || stderr.String() != want || len(stdout) != 0 {
			t.Fatalf("doctor returned %v, stderr %q, stdout %q; want %q", err, stderr.String(), stdout, want)
		}
		if strings.Contains(stderr.String(), "bridge.test") || strings.Contains(stderr.String(), root) {
			t.Fatal("doctor printed configuration contents")
		}
		if _, err := os.Lstat(sentinel); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("doctor ran the credential helper")
		}
	}

	configure(map[string]any{"draftSenders": senders}, send)
	doctor("croton-mcp: quota_missing\n", false)
	if _, err := os.Lstat(stateDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("doctor created the state directory")
	}
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	doctor("croton-mcp: quota_missing\n", false)
	if entries, err := os.ReadDir(stateDir); err != nil || len(entries) != 0 {
		t.Fatalf("doctor created %d entries: %v", len(entries), err)
	}

	if err := os.Remove(stateDir); err != nil {
		t.Fatal(err)
	}
	cmd := serverCommand(t, path, new(bytes.Buffer))
	cmd.Args = []string{cmd.Path, "init-forward-state", "--config", path}
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(stateDir, "quota.db")
	before, err := os.ReadFile(database)
	if err != nil {
		t.Fatal(err)
	}
	doctor("send_setup_ok\n", true)
	configure(map[string]any{"draftSenders": senders}, map[string]any{"enabled": true, "smtpPort": 1025, "stateDir": stateDir})
	doctor("send_setup_ok\n", true)
	after, err := os.ReadFile(database)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("doctor changed the database: %v", err)
	}
	if entries, err := os.ReadDir(stateDir); err != nil || len(entries) != 1 {
		t.Fatalf("state directory has %d entries: %v", len(entries), err)
	}

	for _, flaw := range []struct {
		writes  map[string]any
		forward map[string]any
		code    string
	}{
		{map[string]any{"enabled": false, "draftSenders": senders}, send, "writes_off"},
		{map[string]any{"groups": []string{"mail.organize"}, "draftSenders": senders}, send, "send_not_granted"},
		{map[string]any{"draftSenders": senders}, map[string]any{"stateDir": stateDir}, "smtp_not_configured"},
		{map[string]any{"draftSenders": senders}, map[string]any{"smtpPort": 1025}, "smtp_not_configured"},
		// forward.enabled defers its SMTP settings to the ordered check.
		{map[string]any{"draftSenders": senders}, map[string]any{"enabled": true, "stateDir": stateDir}, "smtp_not_configured"},
		{map[string]any{"enabled": false}, map[string]any{"enabled": true}, "writes_off"},
		{map[string]any{"groups": []string{"mail.organize"}}, map[string]any{"enabled": true}, "send_not_granted"},
		// Earlier checks win over later ones.
		{map[string]any{"enabled": false, "groups": []string{}}, map[string]any{}, "writes_off"},
		{map[string]any{"groups": []string{}}, map[string]any{}, "send_not_granted"},
	} {
		configure(flaw.writes, flaw.forward)
		doctor("croton-mcp: "+flaw.code+"\n", false)
	}
}
