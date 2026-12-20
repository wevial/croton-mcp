//go:build linux || darwin

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/wevial/croton-mcp/internal/testkit"
)

func TestSetupSend(t *testing.T) {
	root := canonicalTempDir(t)
	path := filepath.Join(root, "config.json")
	stateDir := filepath.Join(root, "forward")
	sentinel := filepath.Join(root, "helper-ran")
	touch, err := exec.LookPath("touch")
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// A reachable fake Bridge, so a command that dialed would run the helper.
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	host, port, err := net.SplitHostPort(server.Addr())
	if err != nil {
		t.Fatal(err)
	}

	var configured []byte
	configure := func(writes, forward map[string]any) {
		t.Helper()
		configured, err = json.Marshal(map[string]any{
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
		if err := os.WriteFile(path, configured, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// snapshot records every entry under stateDir, or nil when it is absent.
	snapshot := func() map[string]string {
		t.Helper()
		if _, err := os.Lstat(stateDir); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		entries := map[string]string{}
		err := filepath.WalkDir(stateDir, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			data := []byte(nil)
			if info.Mode().IsRegular() {
				if data, err = os.ReadFile(name); err != nil {
					return err
				}
			}
			entries[name] = info.Mode().String() + " " + string(data)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return entries
	}
	// setupSend answers input on a private terminal, or runs with no
	// controlling terminal when input is nil. It returns the terminal
	// transcript and stderr, and checks what setup-send must never do.
	setupSend := func(input *string, wantSuccess bool) (string, string) {
		t.Helper()
		before := snapshot()
		var transcript, stdout, stderr string
		var err error
		if input == nil {
			cmd := exec.Command(executable, "setup-send", "--config", path)
			cmd.Env = append(os.Environ(), runMainEnv+"=1")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			var out, errOut bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errOut
			err = cmd.Run()
			stdout, stderr = out.String(), errOut.String()
		} else {
			transcript, stdout, stderr, err = ownerTerminal(t, os.Environ(), *input, "", "setup-send", "--config", path)
		}
		if (err == nil) != wantSuccess || stdout != "" {
			t.Fatalf("setup-send = %v, stdout %q, stderr %q, terminal %q", err, stdout, stderr, transcript)
		}
		if strings.Contains(stderr, root) || strings.Contains(stderr, "bridge.test") {
			t.Fatalf("setup-send printed configuration contents: %q", stderr)
		}
		if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, configured) {
			t.Fatalf("setup-send changed the configuration: %v", err)
		}
		if _, err := os.Lstat(sentinel); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("setup-send ran the credential helper")
		}
		if !wantSuccess && !maps.Equal(snapshot(), before) {
			t.Fatal("a refused setup-send changed forward.stateDir")
		}
		return transcript, stderr
	}
	doctor := func(want string) {
		t.Helper()
		var stderr bytes.Buffer
		cmd := serverCommand(t, path, &stderr)
		cmd.Args = []string{cmd.Path, "doctor", "--config", path}
		if err := cmd.Run(); (err == nil) != (want == "send_setup_ok\n") || stderr.String() != want {
			t.Fatalf("doctor = %v, stderr %q; want %q", err, stderr.String(), want)
		}
	}
	answer := func(s string) *string { return &s }
	const prompt = "Type yes to confirm"

	senders := []map[string]string{{"login": "owner@bridge.test", "address": "alias@bridge.test"}}
	send := map[string]any{"smtpPort": 1025, "stateDir": stateDir, "dailyLimit": 7}

	// Missing prerequisites are explained before any prompt, even to a yes.
	for _, missing := range []struct {
		writes, forward map[string]any
		code            string
	}{
		{map[string]any{"enabled": false}, send, "writes_off"},
		{map[string]any{"groups": []string{"mail.organize"}}, send, "send_not_granted"},
		{map[string]any{}, map[string]any{"stateDir": stateDir}, "smtp_not_configured"},
		{map[string]any{}, map[string]any{"smtpPort": 1025}, "smtp_not_configured"},
		{map[string]any{}, map[string]any{"enabled": true}, "smtp_not_configured"},
	} {
		configure(missing.writes, missing.forward)
		transcript, stderr := setupSend(answer("yes\n"), false)
		if !strings.HasPrefix(stderr, "croton-mcp: "+missing.code+": ") || !strings.HasSuffix(stderr, "Nothing was created\n") ||
			strings.Contains(transcript, prompt) {
			t.Fatalf("missing %s: stderr %q, terminal %q", missing.code, stderr, transcript)
		}
		if snapshot() != nil {
			t.Fatalf("missing %s: setup-send created forward.stateDir", missing.code)
		}
	}

	configure(map[string]any{"draftSenders": senders}, send)
	doctor("croton-mcp: quota_missing\n")

	// Without an explicit yes on a terminal, nothing is created.
	if _, stderr := setupSend(nil, false); stderr != "croton-mcp: owner terminal unavailable; nothing was created\n" {
		t.Fatalf("no terminal: stderr %q", stderr)
	}
	for _, input := range []string{"\x04", "no\n", "y\n", "YES\n", "yes\x04\x04"} {
		transcript, stderr := setupSend(answer(input), false)
		if stderr != "croton-mcp: setup-send cancelled; nothing was created\n" ||
			!strings.Contains(transcript, "7 per rolling 24 hours") || !strings.Contains(transcript, prompt) {
			t.Fatalf("answer %q: stderr %q, terminal %q", input, stderr, transcript)
		}
		if snapshot() != nil {
			t.Fatalf("answer %q created forward.stateDir", input)
		}
	}

	// An attested first use creates private state that doctor accepts.
	if transcript, stderr := setupSend(answer("yes\n"), true); stderr != "" || !strings.Contains(transcript, "Initialized forward.stateDir") {
		t.Fatalf("yes: stderr %q, terminal %q", stderr, transcript)
	}
	assertPrivate(t, stateDir, fs.ModeDir|0o700)
	assertPrivate(t, filepath.Join(stateDir, "quota.db"), 0o600)
	if entries, err := os.ReadDir(stateDir); err != nil || len(entries) != 1 {
		t.Fatalf("state directory has %d entries: %v", len(entries), err)
	}
	doctor("send_setup_ok\n")

	// Existing state stays byte-identical whatever the answer.
	initialized := snapshot()
	for _, input := range []*string{nil, answer("yes\n")} {
		transcript, stderr := setupSend(input, true)
		if stderr != "send_setup_ok: forward.stateDir is already initialized; setup-send changed nothing\n" || strings.Contains(transcript, prompt) {
			t.Fatalf("initialized: stderr %q, terminal %q", stderr, transcript)
		}
		if !maps.Equal(snapshot(), initialized) {
			t.Fatal("setup-send changed initialized state")
		}
	}

	if err := os.RemoveAll(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, input := range []*string{nil, answer("yes\n")} {
		transcript, stderr := setupSend(input, false)
		if !strings.HasPrefix(stderr, "croton-mcp: quota_missing: ") || !strings.Contains(stderr, "recovery") || strings.Contains(transcript, prompt) {
			t.Fatalf("empty: stderr %q, terminal %q", stderr, transcript)
		}
	}

	if err := os.WriteFile(filepath.Join(stateDir, "quota.db"), []byte("not a quota database"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []*string{nil, answer("yes\n")} {
		transcript, stderr := setupSend(input, false)
		if !strings.HasPrefix(stderr, "croton-mcp: quota_unavailable: ") || !strings.Contains(stderr, "recovery") || strings.Contains(transcript, prompt) {
			t.Fatalf("corrupt: stderr %q, terminal %q", stderr, transcript)
		}
	}
}
