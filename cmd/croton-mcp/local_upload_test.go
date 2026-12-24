//go:build linux

package main

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

func startLocalUpload(t *testing.T, config string, extra ...string) *httpProcess {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address, dir := l.Addr().String(), httpStateDir(t)
	l.Close()
	transport := &http.Transport{TLSClientConfig: testTLS(t, dir)}
	args := []string{"serve", "--config", config, "--authorizer", "owner", "--bind", address, "--state-dir", dir,
		"--tls-cert", filepath.Join(dir, "cert.pem"), "--tls-key", filepath.Join(dir, "key.pem")}
	return launchHTTP(t, dir, "https://"+address, append(args, extra...), transport, nil)
}

// uploadLocal runs upload-local as its own process, as an agent does.
func uploadLocal(t *testing.T, dir string, paths ...string) (stdout, stderr string, err error) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), executable, append([]string{"upload-local", "--state-dir", dir, "--"}, paths...)...)
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var out, diagnostics bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &diagnostics
	err = cmd.Run()
	return out.String(), diagnostics.String(), err
}

// stageLocal stages the files and returns the handle, the only output.
func stageLocal(t *testing.T, dir string, paths ...string) string {
	t.Helper()
	stdout, stderr, err := uploadLocal(t, dir, paths...)
	if err != nil || stderr != "" || !regexp.MustCompile(`^[A-Za-z0-9_-]{22}\n$`).MatchString(stdout) {
		t.Fatalf("upload-local: %v, stdout %q, stderr %q, want only the handle", err, stdout, stderr)
	}
	return strings.TrimSuffix(stdout, "\n")
}

func uploadForm(t *testing.T, field string, files ...draftFile) (string, []byte) {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for _, file := range files {
		part, err := form.CreateFormFile(field, file.name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write(file.content)
	}
	form.Close()
	return form.FormDataContentType(), body.Bytes()
}

func TestLocalUpload(t *testing.T) {
	files := []draftFile{
		{"report.pdf", append([]byte("%PDF-1.4\n"), bytes.Repeat([]byte{0, 1, 2, 0xfe}, 50000)...)},
		{"notes.txt", bytes.Repeat([]byte("synthetic notes line\n"), 900)},
		{"photo.jpg", append([]byte{0xff, 0xd8, 0xff, 0xe0}, bytes.Repeat([]byte("synthetic photo "), 1500)...)},
	}

	t.Run("Lifecycle", func(t *testing.T) {
		_, on := draftBridge(t)
		_, off := draftBridge(t)
		editConfig(t, off, func(cfg map[string]any) { cfg["writes"] = map[string]bool{"enabled": false} })
		for _, test := range []struct {
			name, config string
			flags        []string
			socket       bool
		}{
			{"default", on, nil, false},
			{"writes disabled", off, []string{"--local-upload"}, false},
			{"opt-in with writes", on, []string{"--local-upload"}, true},
		} {
			t.Run(test.name, func(t *testing.T) {
				p := startLocalUpload(t, test.config, test.flags...)
				path := filepath.Join(p.dir, "upload.sock")
				// The owner socket opens after the upload socket.
				waitForMarker(t, filepath.Join(p.dir, "owner.sock"))
				info, err := os.Lstat(path)
				if test.socket {
					if err != nil || info.Mode() != os.ModeSocket|0600 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
						t.Fatalf("upload socket is %v: %v", info, err)
					}
				} else {
					if !os.IsNotExist(err) {
						t.Fatal("upload socket exists without the opt-in and writes")
					}
					stdout, stderr, err := uploadLocal(t, p.dir, writeDraftFiles(t, files)...)
					if err == nil || stdout != "" || !strings.Contains(stderr, "local upload unavailable") {
						t.Fatalf("upload-local: %v, stdout %q, stderr %q", err, stdout, stderr)
					}
				}
				p.stop(t)
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("upload socket outlived the server")
				}
			})
		}
	})

	// With only the upload socket, status and create_draft name no other way
	// to stage files.
	t.Run("Discovery", func(t *testing.T) {
		_, config := draftBridge(t)
		p := startLocalUpload(t, config, "--local-upload")
		waitForMarker(t, filepath.Join(p.dir, "owner.sock"))
		client := approveClient(t, p, owneroauth.ScopeRead, owneroauth.ScopeOrganize)
		client.tokens(t, p, client.exchangeForm(t, p))
		session := p.session(t, client.Access, "2026-07-28")

		if status := call(t, session, "server_status", map[string]any{}); !strings.Contains(status, `"createDraft":true,"draftUploadRoutes":["localHost"]`) {
			t.Fatalf("server_status = %s, want the localHost route alone", status)
		}
		listed, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(listed.Tools, func(tool *mcp.Tool) bool { return tool.Name == "create_draft" })
		if i < 0 {
			t.Fatal("create_draft not listed")
		}
		tool := listed.Tools[i]
		if _, ok := tool.InputSchema.(map[string]any)["properties"].(map[string]any)["uploadId"]; !ok || !strings.Contains(tool.Description, "croton-mcp upload-local") {
			t.Fatal("create_draft does not offer uploadId through upload-local")
		}
		for _, other := range []string{"Mac", "Picker", "upload page"} {
			if strings.Contains(tool.Description, other) {
				t.Errorf("create_draft names %q, which is not configured", other)
			}
		}
	})

	t.Run("Bounds", func(t *testing.T) {
		_, config := draftBridge(t)
		p := startLocalUpload(t, config, "--local-upload")
		waitForMarker(t, filepath.Join(p.dir, "owner.sock"))
		client := &http.Client{Timeout: uploadClient.Timeout, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return owneroauth.DialUpload(ctx, p.dir)
		}}}
		send := func(method, target, media string, body []byte) (int, string) {
			t.Helper()
			request, err := http.NewRequestWithContext(t.Context(), method, "http://localhost"+target, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", media)
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			reply, _ := io.ReadAll(response.Body)
			if !response.Close {
				t.Error("the connection stayed open for another request")
			}
			return response.StatusCode, string(reply)
		}

		form := func(field string, files ...draftFile) func() (string, []byte) {
			return func() (string, []byte) { return uploadForm(t, field, files...) }
		}
		valid := form("file", files...)
		half := make([]byte, owneroauth.MaxUploadBytes/2)
		for _, test := range []struct {
			name, method, target string
			body                 func() (string, []byte)
			status               int
		}{
			{"path-shaped second name", "POST", "/upload", form("file", files[0], draftFile{"../notes.txt", files[1].content}), 400},
			{"18,000,001 bytes", "POST", "/upload", form("file", draftFile{"one.bin", half}, draftFile{"two.bin", append(half, 'x')}), 413},
			{"another field", "POST", "/upload", form("path", files[0]), 400},
			{"JSON", "POST", "/upload", func() (string, []byte) { return "application/json", []byte(`{"file":"notes.txt"}`) }, 400},
			{"a query", "POST", "/upload?name=notes.txt", valid, 400},
			{"another method", "PUT", "/upload", valid, 404},
			{"another path", "POST", "/owner/draft-upload", valid, 404},
		} {
			media, body := test.body()
			if status, reply := send(test.method, test.target, media, body); status != test.status || reply != "" {
				t.Fatalf("%s returned %d %q, want %d", test.name, status, reply, test.status)
			}
		}
		// No refusal held the slot or kept a file.
		media, body := valid()
		if status, reply := send("POST", "/upload", media, body); status != 200 || !regexp.MustCompile(`^\{"uploadId":"[A-Za-z0-9_-]{22}"\}\s*$`).MatchString(reply) {
			t.Fatalf("valid upload after refusals returned %d %q", status, reply)
		}
	})

	t.Run("Once", func(t *testing.T) {
		c := newUploadCroton(t)
		socket, err := c.authority.ListenUpload()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		served := make(chan error, 1)
		go func() { served <- runHTTP(ctx, socket, c.authority.LocalHandler(c.uploads)) }()
		t.Cleanup(func() { cancel(); <-served })

		paths := writeDraftFiles(t, files)
		id := stageLocal(t, c.dir, paths...)

		if stdout, stderr, err := uploadLocal(t, c.dir, paths...); err == nil || stdout != "" || !strings.Contains(stderr, "another upload is waiting") {
			t.Fatalf("repeat local upload: %v, stdout %q, stderr %q", err, stdout, stderr)
		}
		origin := strings.TrimSuffix(c.destination, uploadPath)
		media, body := uploadForm(t, "file", files...)
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/owner/draft-upload", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", media)
		response, err := c.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusConflict {
			t.Fatalf("repeat browser upload returned HTTP %d", response.StatusCode)
		}

		session := c.session(t)
		draft := map[string]any{"to": []string{"a@example.test"}, "subject": "Synthetic files", "text": "Three synthetic files.", "uploadId": id}
		if result := call(t, session, "create_draft", draft); result != `{"outcome":"accepted"}` {
			t.Fatalf("create_draft = %s", result)
		}
		replay, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "create_draft", Arguments: draft})
		if err != nil || !replay.IsError || !strings.Contains(replay.Content[0].(*mcp.TextContent).Text, "not_found") {
			t.Fatalf("replay = %+v, %v, want not_found", replay, err)
		}
		if appended := c.bridge.Appended(); len(appended) != 1 {
			t.Fatalf("Bridge got %d APPENDs, want one", len(appended))
		}
	})

	// Three staged files, four recipients and an approved alternate sender
	// reach one draft that reads back the same.
	roundTrip := func(t *testing.T, write string) {
		bridge, config := draftBridge(t)
		editConfig(t, config, func(cfg map[string]any) {
			cfg["writes"] = map[string]any{"draftSenders": []map[string]string{{"login": "owner@example.test", "address": "Alias@example.test"}}}
		})
		p := startLocalUpload(t, config, "--local-upload")
		id := stageLocal(t, p.dir, writeDraftFiles(t, files)...)

		// Staging grants nothing: a client that may only read cannot use the ID.
		connect := func(scopes ...string) *mcp.ClientSession {
			client := approveClient(t, p, scopes...)
			client.tokens(t, p, client.exchangeForm(t, p))
			return p.session(t, client.Access, "2026-07-28")
		}
		to := []string{"d@example.test", "b@example.test", "a@example.test", "c@example.test"}
		draft := map[string]any{"from": "Alias@example.test", "to": to, "subject": "Synthetic files", "text": "Three synthetic files.", "uploadId": id}
		if result, err := connect("mail.read").CallTool(t.Context(), &mcp.CallToolParams{Name: "create_draft", Arguments: draft}); err == nil && !result.IsError || len(bridge.Appended()) != 0 {
			t.Fatal("a read-only client saved the draft")
		}

		session := connect("mail.read", write)
		if result := call(t, session, "create_draft", draft); result != `{"outcome":"accepted"}` {
			t.Fatalf("create_draft = %s", result)
		}
		got := reopenDraft(t, session)
		if got.from != "Alias@example.test" || got.to != strings.Join(to, ", ") || !slices.Equal(got.files, listing(files)) {
			t.Fatalf("reopened draft = %+v", got)
		}
		if appended := bridge.Appended(); len(appended) != 1 {
			t.Fatalf("Bridge got %d APPENDs, want one", len(appended))
		}
		p.stop(t)
	}
	t.Run("RoundTrip", func(t *testing.T) { roundTrip(t, "mail.organize") })
	t.Run("Narrow", func(t *testing.T) { roundTrip(t, "mail.draft") })
}
