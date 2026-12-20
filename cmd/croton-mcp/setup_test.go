//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/config"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// ownerTerminal runs croton-mcp under a private controlling terminal that
// receives input, keeping the process's stdin, stdout and stderr apart from
// it. The terminal transcript is returned with stdout and stderr.
func ownerTerminal(t *testing.T, env []string, input, stdin string, args ...string) (transcript, stdout, stderr string, err error) {
	t.Helper()
	const driver = `
import errno, fcntl, os, sys, termios
master, slave = os.openpty()
pid = os.fork()
if pid == 0:
    os.close(master)
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
    os.dup2(3, 0)
    os.close(3)
    os.close(4)
    os.set_inheritable(slave, True)
    os.execv(sys.argv[1], sys.argv[1:])
os.close(slave)
os.write(master, sys.stdin.buffer.read())
try:
    while data := os.read(master, 4096):
        os.write(4, data)
except OSError as err:
    if err.errno != errno.EIO:
        raise
_, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
`
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	clientStdin := filepath.Join(dir, "stdin")
	if err := os.WriteFile(clientStdin, []byte(stdin), 0o600); err != nil {
		t.Fatal(err)
	}
	stdinFile, err := os.Open(clientStdin)
	if err != nil {
		t.Fatal(err)
	}
	defer stdinFile.Close()
	terminalFile, err := os.Create(filepath.Join(dir, "terminal"))
	if err != nil {
		t.Fatal(err)
	}
	defer terminalFile.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", append([]string{"-I", "-c", driver, executable}, args...)...)
	cmd.Env = append(env, runMainEnv+"=1")
	cmd.Stdin = strings.NewReader(input)
	cmd.ExtraFiles = []*os.File{stdinFile, terminalFile}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()

	recorded, readErr := os.ReadFile(terminalFile.Name())
	if readErr != nil {
		t.Fatal(readErr)
	}
	return string(recorded), out.String(), errOut.String(), err
}

// setupFixture holds a leaf and a CA certificate, an SPKI pin and an owner
// helper that would leave a sentinel behind if anything ran it.
type setupFixture struct {
	root, leaf, ca, spki, helper, sentinel string
}

func newSetupFixture(t *testing.T) setupFixture {
	t.Helper()
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS})
	if err != nil {
		t.Fatal(err)
	}
	_ = server.Close()

	root := canonicalTempDir(t)
	f := setupFixture{
		root: root, leaf: filepath.Join(root, "bridge-leaf.pem"), ca: filepath.Join(root, "bridge-ca.pem"),
		spki: server.SPKISHA256(), sentinel: filepath.Join(root, "helper-ran"),
	}
	if err := os.WriteFile(f.leaf, server.LeafPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.ca, server.CAPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	f.helper = f.writeHelper(t, "helper", 0o700)
	return f
}

func (f setupFixture) writeHelper(t *testing.T, name string, mode fs.FileMode) string {
	t.Helper()
	path := filepath.Join(f.root, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n: > '"+f.sentinel+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func (f setupFixture) assertHelperNeverRan(t *testing.T) {
	t.Helper()
	if _, err := os.Lstat(f.sentinel); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("setup ran the credential helper")
	}
}

// setupAnswers answers every prompt, taking the defaults where it can.
func (f setupFixture) setupAnswers() []string {
	return []string{"", "", "", "", f.leaf, f.helper}
}

func runSetupWith(t *testing.T, reader io.Reader, args ...string) (string, error) {
	t.Helper()
	var terminal bytes.Buffer
	err := runSetup(args, struct {
		io.Reader
		io.Writer
	}{reader, &terminal})
	return terminal.String(), err
}

func answerLines(answers []string) string {
	return strings.Join(answers, "\n") + "\n"
}

func assertPrivate(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != want {
		t.Fatalf("%s mode = %v (%v), want %v", filepath.Base(path), info.Mode(), err, want)
	}
}

func TestSetupGuided(t *testing.T) {
	t.Run("TrustAnchor", func(t *testing.T) {
		f := newSetupFixture(t)
		// A quote and a space prove the shown command survives a real shell.
		path := filepath.Join(f.root, "it's new", "mail.json")

		// Anything dialing Bridge at the default endpoint would land here.
		var dials atomic.Int32
		listener, err := net.Listen("tcp", "127.0.0.1:1143")
		if err != nil {
			t.Fatalf("cannot watch the default Bridge endpoint for dials: %v", err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				dials.Add(1)
				_ = conn.Close()
			}
		}()

		// Client stdin carries answers setup would refuse, so reading it fails.
		transcript, stdout, stderr, err := ownerTerminal(t, os.Environ(), answerLines(f.setupAnswers()), "192.0.2.1\nplain\n", "setup", "--config", path)
		if err != nil || stdout != "" || stderr != "" {
			t.Fatalf("setup = %v, stdout %q, stderr %q, terminal %q", err, stdout, stderr, transcript)
		}
		assertPrivate(t, filepath.Dir(path), fs.ModeDir|0o700)
		assertPrivate(t, path, 0o600)

		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var written struct {
			IMAP struct {
				Host              string
				Port              int
				TLSMode           string
				CredentialCommand []string
				TLS               map[string]string
			}
			Audit  map[string]bool
			Writes map[string]bool
		}
		if err := json.Unmarshal(data, &written); err != nil {
			t.Fatal(err)
		}
		if written.IMAP.Host != "127.0.0.1" || written.IMAP.Port != 1143 || written.IMAP.TLSMode != "starttls" ||
			!slices.Equal(written.IMAP.CredentialCommand, []string{f.helper}) ||
			len(written.IMAP.TLS) != 1 || written.IMAP.TLS["trustAnchorFile"] != f.leaf ||
			!maps.Equal(written.Writes, map[string]bool{"enabled": false}) || !maps.Equal(written.Audit, map[string]bool{"enabled": true}) {
			t.Fatalf("unexpected configuration %s", data)
		}

		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		want := "'" + executable + "' --config '" + filepath.Join(f.root, `it'\''s new`, "mail.json") + "'"
		var shown string
		for line := range strings.SplitSeq(transcript, "\n") {
			if line = strings.TrimSpace(line); strings.Contains(line, " --config ") {
				shown = line
			}
		}
		if shown != want {
			t.Fatalf("terminal shows %q, want %q", shown, want)
		}

		// Serve exactly what the terminal showed, through a shell.
		var serverErr bytes.Buffer
		command := exec.Command("/bin/sh", "-c", "exec "+shown)
		command.Env = append(os.Environ(), runMainEnv+"=1")
		command.Stderr = &serverErr
		client := mcp.NewClient(&mcp.Implementation{Name: "setup.test", Version: "0.0.0"}, nil)
		session, err := client.Connect(t.Context(), &mcp.CommandTransport{Command: command}, nil)
		if err != nil {
			t.Fatalf("connect: %v (stderr %q)", err, serverErr.String())
		}
		listed, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, tool := range listed.Tools {
			if !tool.Annotations.ReadOnlyHint {
				t.Errorf("tool %q is not read-only", tool.Name)
			}
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		if catalog := []string{"get_message", "get_thread", "list_attachments", "list_folders", "prepare_forward", "search_mail", "select_digest_candidates"}; !slices.Equal(names, catalog) {
			t.Fatalf("catalog = %v, want %v", names, catalog)
		}
		if err := session.Close(); err != nil {
			t.Fatal(err)
		}
		f.assertHelperNeverRan(t)
		if dials.Load() != 0 {
			t.Fatal("setup or tool listing dialed Bridge")
		}
	})

	t.Run("SPKIDefaultPath", func(t *testing.T) {
		f := newSetupFixture(t)
		home := filepath.Join(f.root, "home")
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
		answers := answerLines([]string{"", "", "implicit", "spkiSha256", f.spki, f.helper})
		transcript, stdout, stderr, err := ownerTerminal(t, append(os.Environ(), "HOME="+home), answers, "", "setup")
		if err != nil || stdout != "" || stderr != "" {
			t.Fatalf("setup = %v, stdout %q, stderr %q, terminal %q", err, stdout, stderr, transcript)
		}

		path := filepath.Join(home, ".config", "croton", "mail.json")
		assertPrivate(t, filepath.Join(home, ".config"), fs.ModeDir|0o700)
		assertPrivate(t, filepath.Dir(path), fs.ModeDir|0o700)
		assertPrivate(t, path, 0o600)
		loaded, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		adapter, err := bridge.NewAdapter(loaded)
		if err != nil {
			t.Fatal(err)
		}
		_ = adapter.Close()
		if loaded.Writes.On() || !loaded.Audit.Enabled || loaded.IMAP.TLSMode != "implicit" ||
			loaded.IMAP.TLS != (bridge.TLSConfig{SPKISHA256: f.spki}) {
			t.Fatalf("unexpected configuration %+v", loaded)
		}

		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		if _, ok := fields["forward"]; ok {
			t.Fatal("setup wrote forward settings")
		}
		if _, ok := fields["attachments"]; ok {
			t.Fatal("setup wrote attachment settings")
		}
		f.assertHelperNeverRan(t)
	})

	t.Run("NoOverwriteAndSymlinks", func(t *testing.T) {
		f := newSetupFixture(t)
		answers := answerLines(f.setupAnswers())
		assertUnchanged := func(t *testing.T, path, want string) {
			t.Helper()
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() {
				t.Fatalf("%s is no longer a regular file: %v", path, err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != want {
				t.Fatalf("%s changed: %q, %v", path, data, err)
			}
		}
		assertEntries := func(t *testing.T, dir string, want ...string) {
			t.Helper()
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			if !slices.Equal(names, want) {
				t.Fatalf("%s holds %v, want %v", dir, names, want)
			}
		}

		t.Run("existing", func(t *testing.T) {
			dir := filepath.Join(f.root, "existing")
			path := filepath.Join(dir, "mail.json")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("owner"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := runSetupWith(t, strings.NewReader(answers), "--config", path); err == nil {
				t.Fatal("setup replaced an existing configuration")
			}
			assertUnchanged(t, path, "owner")
			assertEntries(t, dir, "mail.json")
		})

		// A file or link appears at the target while the owner answers.
		for _, competitor := range []string{"file", "link"} {
			t.Run("competing "+competitor, func(t *testing.T) {
				dir := filepath.Join(f.root, "race-"+competitor)
				path := filepath.Join(dir, "mail.json")
				victim := filepath.Join(f.root, "victim-"+competitor)
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				last := strings.LastIndex(answers[:len(answers)-1], "\n") + 1
				compete := readerFunc(func(p []byte) (int, error) {
					var err error
					if competitor == "file" {
						err = os.WriteFile(path, []byte("winner"), 0o600)
					} else {
						err = os.Symlink(victim, path)
					}
					if err != nil {
						t.Fatal(err)
					}
					return copy(p, answers[last:]), io.EOF
				})
				_, err := runSetupWith(t, io.MultiReader(strings.NewReader(answers[:last]), compete), "--config", path)
				if err == nil {
					t.Fatal("setup replaced a racing creator's file")
				}
				if competitor == "file" {
					assertUnchanged(t, path, "winner")
				} else if target, err := os.Readlink(path); err != nil || target != victim {
					t.Fatal("setup replaced a racing symlink")
				}
				if _, err := os.Lstat(victim); !errors.Is(err, fs.ErrNotExist) {
					t.Fatal("setup followed a racing symlink")
				}
				assertEntries(t, dir, "mail.json")
			})
		}

		t.Run("symlinked parent", func(t *testing.T) {
			real := filepath.Join(f.root, "real")
			if err := os.Mkdir(real, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(real, "existing.json"), []byte("owner"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(f.root, "linked")
			if err := os.Symlink(real, link); err != nil {
				t.Fatal(err)
			}
			// Refusing the link itself, not finding the file behind it,
			// proves setup never looked through it.
			for _, name := range []string{"existing.json", "mail.json", filepath.Join("new", "mail.json")} {
				if _, err := runSetupWith(t, strings.NewReader(answers), "--config", filepath.Join(link, name)); !errors.Is(err, errSetupPath) {
					t.Fatalf("setup with symlinked parent of %s = %v, want %v", name, err, errSetupPath)
				}
			}
			assertUnchanged(t, filepath.Join(real, "existing.json"), "owner")
			assertEntries(t, real, "existing.json")
		})

		t.Run("untrusted parent", func(t *testing.T) {
			shared := filepath.Join(f.root, "shared")
			if err := os.Mkdir(shared, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(shared, 0o770); err != nil {
				t.Fatal(err)
			}
			untrusted := []string{shared}
			// On macOS, mode 0700 does not stop an allow ACL entry that new
			// files and directories inherit.
			if runtime.GOOS == "darwin" {
				granted := filepath.Join(f.root, "granted")
				if err := os.Mkdir(granted, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := exec.Command("/bin/chmod", "+a", "everyone allow list,add_file,search,add_subdirectory,file_inherit,directory_inherit", granted).Run(); err != nil {
					t.Fatal(err)
				}
				untrusted = append(untrusted, granted)
			}
			for _, dir := range untrusted {
				for _, path := range []string{filepath.Join(dir, "mail.json"), filepath.Join(dir, "new", "mail.json")} {
					if _, err := runSetupWith(t, strings.NewReader(answers), "--config", path); err == nil {
						t.Fatalf("setup wrote under an untrusted parent of %s", path)
					}
				}
				assertEntries(t, dir)
			}
		})

		t.Run("target symlink", func(t *testing.T) {
			dir := filepath.Join(f.root, "target")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			existing := filepath.Join(f.root, "pointed-at")
			if err := os.WriteFile(existing, []byte("owner"), 0o600); err != nil {
				t.Fatal(err)
			}
			dangling := filepath.Join(f.root, "dangling")
			for name, target := range map[string]string{"existing.json": existing, "dangling.json": dangling} {
				path := filepath.Join(dir, name)
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
				if _, err := runSetupWith(t, strings.NewReader(answers), "--config", path); err == nil {
					t.Fatalf("setup wrote through target symlink %s", name)
				}
				if got, err := os.Readlink(path); err != nil || got != target {
					t.Fatalf("setup replaced target symlink %s", name)
				}
			}
			assertUnchanged(t, existing, "owner")
			if _, err := os.Lstat(dangling); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("setup followed a dangling target symlink")
			}
			assertEntries(t, dir, "dangling.json", "existing.json")
		})
		f.assertHelperNeverRan(t)
	})

	t.Run("Validation", func(t *testing.T) {
		f := newSetupFixture(t)
		link := func(name, target string) string {
			path := filepath.Join(f.root, name)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			return path
		}
		anchorLink := link("anchor-link.pem", f.leaf)
		helperLink := link("helper-link", f.helper)
		readable := f.writeHelper(t, "readable-helper", 0o600)
		groupWritable := f.writeHelper(t, "group-helper", 0o720)
		worldWritable := f.writeHelper(t, "world-helper", 0o702)

		spki := []string{"", "", "", "spkiSha256", f.spki, f.helper}
		cases := map[string][]string{
			"documentation host":    {"192.0.2.1", "", "", "", f.leaf, f.helper},
			"hostname":              {"localhost", "", "", "", f.leaf, f.helper},
			"plain":                 {"", "", "plain", "", f.leaf, f.helper},
			"missing anchor":        {"", "", "", "", filepath.Join(f.root, "missing.pem"), f.helper},
			"CA anchor":             {"", "", "", "", f.ca, f.helper},
			"symlinked anchor":      {"", "", "", "", anchorLink, f.helper},
			"uppercase SPKI":        append(spki[:4:4], strings.ToUpper(f.spki), f.helper),
			"short SPKI":            append(spki[:4:4], f.spki[:62], f.helper),
			"relative helper":       {"", "", "", "", f.leaf, "helper"},
			"missing helper":        {"", "", "", "", f.leaf, filepath.Join(f.root, "missing-helper")},
			"directory helper":      {"", "", "", "", f.leaf, f.root},
			"symlinked helper":      {"", "", "", "", f.leaf, helperLink},
			"non-executable helper": {"", "", "", "", f.leaf, readable},
			"group-writable helper": {"", "", "", "", f.leaf, groupWritable},
			"world-writable helper": {"", "", "", "", f.leaf, worldWritable},
			"unknown pin":           {"", "", "", "tofu", f.leaf, f.helper},
			"port out of range":     {"", "65536", "", "", f.leaf, f.helper},
			"non-numeric port":      {"", "imap", "", "", f.leaf, f.helper},
		}
		// JSON cannot hold these names, so setup would save a different path.
		// Filesystems that refuse such names cannot hold the case either.
		if leaf := filepath.Join(f.root, "leaf-\xff.pem"); os.Link(f.leaf, leaf) == nil {
			cases["non-UTF-8 anchor"] = []string{"", "", "", "", leaf, f.helper}
		}
		if helper := filepath.Join(f.root, "helper-\xff"); os.Link(f.helper, helper) == nil {
			cases["non-UTF-8 helper"] = []string{"", "", "", "", f.leaf, helper}
		}
		if runtime.GOOS == "darwin" {
			granted := f.writeHelper(t, "granted-helper", 0o700)
			if err := exec.Command("/bin/chmod", "+a", "everyone allow write", granted).Run(); err != nil {
				t.Fatal(err)
			}
			cases["ACL-writable helper"] = []string{"", "", "", "", f.leaf, granted}
			// A deny-only ACL passes the ACL rule, yet still stops the owner
			// executing a mode 0700 helper.
			denied := f.writeHelper(t, "denied-helper", 0o700)
			if err := exec.Command("/bin/chmod", "+a", "everyone deny execute", denied).Run(); err != nil {
				t.Fatal(err)
			}
			cases["ACL-non-executable helper"] = []string{"", "", "", "", f.leaf, denied}
		}
		for name, answers := range cases {
			t.Run(name, func(t *testing.T) {
				dir := filepath.Join(f.root, "config-"+strings.ReplaceAll(name, " ", "-"))
				_, err := runSetupWith(t, strings.NewReader(answerLines(answers)), "--config", filepath.Join(dir, "mail.json"))
				if err == nil {
					t.Fatal("setup accepted invalid settings")
				}
				for _, input := range []string{f.root, "192.0.2.1", "localhost", "plain", "tofu", "65536", f.spki[:16], strings.ToUpper(f.spki[:16])} {
					if strings.Contains(err.Error(), input) {
						t.Fatalf("setup echoed input: %v", err)
					}
				}
				if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
					t.Fatal("setup created files before refusing")
				}
			})
		}
		if _, err := runSetupWith(t, strings.NewReader(answerLines(spki)), "--config", filepath.Join(f.root, "valid", "mail.json")); err != nil {
			t.Fatalf("setup refused a valid SPKI pin: %v", err)
		}
		f.assertHelperNeverRan(t)
	})

	t.Run("TerminalAndArgs", func(t *testing.T) {
		f := newSetupFixture(t)
		const secret = "secret-user@mail.test-hunter2"
		path := filepath.Join(f.root, "new", "mail.json")
		assertRefused := func(t *testing.T, err error, stdout, stderr, want string) {
			t.Helper()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || stdout != "" || stderr != "croton-mcp: "+want+"\n" {
				t.Fatalf("setup = %v, stdout %q, stderr %q; want exit 1 with %q", err, stdout, stderr, want)
			}
			if _, err := os.Lstat(filepath.Dir(path)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("setup wrote files")
			}
		}

		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"setup", "--config", path}, {"setup", "--" + secret, "--config", path}} {
			// A new session has no controlling terminal, even with answers on stdin.
			cmd := exec.Command(executable, args...)
			cmd.Env = append(os.Environ(), runMainEnv+"=1")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			cmd.Stdin = strings.NewReader(answerLines(f.setupAnswers()))
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			assertRefused(t, cmd.Run(), stdout.String(), stderr.String(), "owner terminal unavailable")
		}

		for _, input := range []string{"\x04", "\n\n\x04", strings.Join(f.setupAnswers()[:5], "\n") + "\n\x04"} {
			_, stdout, stderr, err := ownerTerminal(t, os.Environ(), input, "", "setup", "--config", path)
			assertRefused(t, err, stdout, stderr, "setup cancelled")
		}

		transcript, stdout, stderr, err := ownerTerminal(t, os.Environ(), answerLines(f.setupAnswers()), "", "setup", "--config", path, "--token="+secret)
		assertRefused(t, err, stdout, stderr, "invalid arguments")
		if strings.Contains(transcript, secret) {
			t.Fatal("setup showed the secret argument")
		}

		// An empty --config, say from an unset variable, is not the default.
		home := filepath.Join(f.root, "home")
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		if _, err := runSetupWith(t, strings.NewReader(answerLines(f.setupAnswers())), "--config", ""); err == nil || err.Error() != "--config must be a clean absolute path" {
			t.Fatalf("setup --config \"\" = %v", err)
		}
		if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
			t.Fatalf("setup --config \"\" wrote under HOME: %v %v", entries, err)
		}
		f.assertHelperNeverRan(t)
	})
}

type readerFunc func([]byte) (int, error)

func (read readerFunc) Read(p []byte) (int, error) { return read(p) }
