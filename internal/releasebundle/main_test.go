package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const fixtureEnv = "CROTON_RELEASEBUNDLE_FIXTURE"

// TestMain doubles as the native build the launcher runs in TestLaunch: it
// reports its arguments, then echoes stdin to stdout and marks stderr.
func TestMain(m *testing.M) {
	if os.Getenv(fixtureEnv) == "1" {
		arguments, _ := json.Marshal(os.Args[1:])
		fmt.Printf("%s\n", arguments)
		io.Copy(os.Stdout, os.Stdin)
		fmt.Fprint(os.Stderr, "fixture stderr")
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const testTag = "v1.2.3-rc.1"

// builds writes four distinct synthetic builds, plus decoy configurations the
// packager must leave out.
func builds(t *testing.T, native []byte) (dist, license string) {
	t.Helper()
	dir := t.TempDir()
	dist = filepath.Join(dir, "dist")
	license = filepath.Join(dir, "LICENSE")
	if err := os.Mkdir(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, license, "synthetic license\n", 0o644)
	for _, target := range targets {
		build := fmt.Sprintf("#!/bin/sh\necho wrong build %s\nexit 97\n", target)
		if native != nil && target == runtime.GOOS+"-"+runtime.GOARCH {
			build = string(native)
		}
		write(t, filepath.Join(dist, "croton-mcp-"+testTag+"-"+target), build, 0o755)
	}
	decoy := `{"imap":{"credentialCommand":["/home/owner.test/bin/creds"]}}`
	write(t, filepath.Join(dist, "mail.json"), decoy, 0o600)
	write(t, filepath.Join(dist, "croton-mcp-"+testTag+"-linux-amd64.json"), decoy, 0o600)
	return dist, license
}

func write(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func pack(t *testing.T, dist, license string) string {
	t.Helper()
	if err := run([]string{"-tag", testTag, "-dist", dist, "-license", license}); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dist, "croton-mcp-"+testTag+".mcpb")
}

func TestBundle(t *testing.T) {
	dist, license := builds(t, nil)
	bundle := pack(t, dist, license)

	r, err := zip.OpenReader(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	want := map[string]os.FileMode{"manifest.json": 0o644, "LICENSE": 0o644, "server/croton-mcp": 0o755}
	for _, target := range targets {
		want["server/croton-mcp-"+target] = 0o755
	}
	got := map[string][]byte{}
	for _, f := range r.File {
		mode, ok := want[f.Name]
		if !ok {
			t.Fatalf("unexpected entry %q", f.Name)
		}
		if f.Mode() != mode {
			t.Errorf("%s mode = %v, want %v", f.Name, f.Mode(), mode)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		got[f.Name] = data
	}
	if len(got) != len(want) || len(r.File) != len(want) {
		t.Fatalf("entries = %d unique of %d, want %d", len(got), len(r.File), len(want))
	}
	for _, target := range targets {
		build, err := os.ReadFile(filepath.Join(dist, "croton-mcp-"+testTag+"-"+target))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got["server/croton-mcp-"+target], build) {
			t.Errorf("%s bytes differ from its build", target)
		}
	}
	if !bytes.Equal(got["server/croton-mcp"], launcher) || string(got["LICENSE"]) != "synthetic license\n" {
		t.Error("launcher or license bytes differ")
	}

	var manifest struct {
		ManifestVersion string `json:"manifest_version"`
		Name            string `json:"name"`
		Version         string `json:"version"`
		Server          struct {
			Type       string `json:"type"`
			EntryPoint string `json:"entry_point"`
			MCPConfig  struct {
				Command string            `json:"command"`
				Args    []string          `json:"args"`
				Env     map[string]string `json:"env"`
			} `json:"mcp_config"`
		} `json:"server"`
		Compatibility struct {
			Platforms []string `json:"platforms"`
		} `json:"compatibility"`
		UserConfig map[string]map[string]any `json:"user_config"`
	}
	if err := json.Unmarshal(got["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.ManifestVersion != "0.3" || manifest.Name != "croton-mcp" || manifest.Version != "1.2.3-rc.1" ||
		manifest.Server.Type != "binary" || manifest.Server.EntryPoint != "server/croton-mcp" ||
		manifest.Server.MCPConfig.Command != "${__dirname}/server/croton-mcp" ||
		!reflect.DeepEqual(manifest.Server.MCPConfig.Args, []string{"--config", "${user_config.config_file}"}) ||
		manifest.Server.MCPConfig.Env != nil ||
		!reflect.DeepEqual(manifest.Compatibility.Platforms, []string{"darwin", "linux"}) {
		t.Errorf("manifest = %+v", manifest)
	}
	option := map[string]any{
		"type":        "file",
		"title":       "Croton configuration file",
		"description": "Your existing Croton configuration, such as ~/.config/croton/mail.json.",
		"required":    true,
	}
	if !reflect.DeepEqual(manifest.UserConfig, map[string]map[string]any{"config_file": option}) {
		t.Errorf("user_config = %v", manifest.UserConfig)
	}
}

func TestLaunch(t *testing.T) {
	if !slices.Contains(targets, runtime.GOOS+"-"+runtime.GOARCH) {
		t.Skip("no release build for this system")
	}
	native, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(native)
	if err != nil {
		t.Fatal(err)
	}
	dist, license := builds(t, fixture)
	bundle := extract(t, pack(t, dist, license))
	entry := filepath.Join(bundle, "server", "croton-mcp")

	configDir := filepath.Join(t.TempDir(), "owner config")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(configDir, "mail config.json")
	write(t, config, "{}", 0o600)

	t.Run("native", func(t *testing.T) {
		cmd := exec.Command(entry, "--config", config)
		cmd.Env = append(os.Environ(), fixtureEnv+"=1")
		cmd.Stdin = strings.NewReader("{\"jsonrpc\":\"2.0\"}\n")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("%v: %s", err, stderr.String())
		}
		arguments, _ := json.Marshal([]string{"--config", config})
		if want := string(arguments) + "\n{\"jsonrpc\":\"2.0\"}\n"; stdout.String() != want {
			t.Errorf("stdout = %q, want %q", stdout.String(), want)
		}
		if stderr.String() != "fixture stderr" {
			t.Errorf("stderr = %q", stderr.String())
		}
	})

	// A fake uname picks each build; the others print "wrong build".
	unames := map[string]string{
		"Linux x86_64":  "linux-amd64",
		"Linux aarch64": "linux-arm64",
		"Darwin x86_64": "darwin-amd64",
		"Darwin arm64":  "darwin-arm64",
	}
	for uname, target := range unames {
		t.Run(uname, func(t *testing.T) {
			stdout, _, err := launch(t, entry, uname, "--config", config)
			if target == runtime.GOOS+"-"+runtime.GOARCH {
				if err != nil || !strings.HasPrefix(stdout, "[\"--config\"") {
					t.Errorf("native fixture not run: %v %q", err, stdout)
				}
				return
			}
			if want := "wrong build " + target + "\n"; stdout != want {
				t.Errorf("stdout = %q, want %q", stdout, want)
			}
		})
	}

	refused := []struct {
		name, uname string
		arguments   []string
		want        string
	}{
		{"no config", "Linux x86_64", nil, "usage"},
		{"empty config", "Linux x86_64", []string{"--config", ""}, "existing"},
		{"relative config", "Linux x86_64", []string{"--config", "mail.json"}, "existing"},
		{"absent config", "Linux x86_64", []string{"--config", filepath.Join(configDir, "absent.json")}, "existing"},
		{"unexpanded config", "Linux x86_64", []string{"--config", "${user_config.config_file}"}, "existing"},
		{"extra argument", "Linux x86_64", []string{"--config", config, "serve"}, "usage"},
		{"unsupported CPU", "Linux riscv64", []string{"--config", config}, "unsupported CPU"},
		{"32-bit ARM", "Linux armv7l", []string{"--config", config}, "unsupported CPU"},
		{"unsupported OS", "FreeBSD amd64", []string{"--config", config}, "unsupported operating system"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, err := launch(t, entry, tc.uname, tc.arguments...)
			if err == nil || stdout != "" || !strings.HasPrefix(stderr, "croton-mcp: ") || !strings.Contains(stderr, tc.want) {
				t.Errorf("err = %v, stdout = %q, stderr = %q", err, stdout, stderr)
			}
		})
	}
}

// launch runs the launcher with a fake uname reporting "<system> <machine>".
func launch(t *testing.T, entry, uname string, arguments ...string) (string, string, error) {
	t.Helper()
	system, machine, _ := strings.Cut(uname, " ")
	bin := t.TempDir()
	write(t, filepath.Join(bin, "uname"), fmt.Sprintf("#!/bin/sh\ncase \"$1\" in -s) echo %s ;; -m) echo %s ;; *) exit 1 ;; esac\n", system, machine), 0o755)
	cmd := exec.Command(entry, arguments...)
	cmd.Env = append(os.Environ(), fixtureEnv+"=1", "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// extract unpacks the bundle into a path with spaces, as clients do under
// "Application Support", keeping each entry's stored mode.
func extract(t *testing.T, bundle string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "Claude Extensions", "croton mcp")
	r, err := zip.OpenReader(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, f := range r.File {
		path := filepath.Join(dir, filepath.FromSlash(f.Name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, f.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestListing(t *testing.T) {
	dist, license := builds(t, nil)
	bundle, err := os.ReadFile(pack(t, dist, license))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dist, "server.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bundle)
	want := map[string]any{
		"$schema":     "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
		"name":        "io.github.wevial/croton-mcp",
		"title":       "Croton: unofficial Proton Mail MCP server",
		"description": "Unofficial MCP server for Proton Mail through a local, logged-in Proton Mail Bridge.",
		"repository":  map[string]any{"url": "https://github.com/wevial/croton-mcp", "source": "github"},
		"version":     "1.2.3-rc.1",
		"packages": []any{map[string]any{
			"registryType": "mcpb",
			"identifier":   "https://github.com/wevial/croton-mcp/releases/download/v1.2.3-rc.1/croton-mcp-v1.2.3-rc.1.mcpb",
			"fileSha256":   hex.EncodeToString(sum[:]),
			"transport":    map[string]any{"type": "stdio"},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("server.json = %s", data)
	}
	if len(description) > 100 || len(title) > 100 {
		t.Error("registry limits description and title to 100 characters")
	}
}

func TestIncomplete(t *testing.T) {
	for _, target := range []string{"linux-arm64", "darwin-arm64"} {
		t.Run(target, func(t *testing.T) {
			dist, license := builds(t, nil)
			if err := os.Remove(filepath.Join(dist, "croton-mcp-"+testTag+"-"+target)); err != nil {
				t.Fatal(err)
			}
			err := run([]string{"-tag", testTag, "-dist", dist, "-license", license})
			if err == nil || !strings.Contains(err.Error(), target+" build") {
				t.Fatalf("err = %v, want missing %s build", err, target)
			}
			for _, name := range []string{"croton-mcp-" + testTag + ".mcpb", "server.json"} {
				if _, err := os.Lstat(filepath.Join(dist, name)); !os.IsNotExist(err) {
					t.Errorf("%s written: %v", name, err)
				}
			}
		})
	}
}
