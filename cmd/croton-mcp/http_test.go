//go:build linux || darwin

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
	"golang.org/x/oauth2"
	"golang.org/x/sys/unix"
)

func fixtureBridge(t *testing.T) *testkit.Server {
	t.Helper()
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server
}

func editConfig(t *testing.T, path string, edit func(map[string]any)) {
	t.Helper()
	var cfg map[string]any
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	edit(cfg)
	b, err = json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPTransportStartup(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))
	dir := httpStateDir(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"invalid.test"}, "invalid command"},
		{[]string{"serve", "--config", config}, "HTTP authorizer unavailable"},
		{[]string{"serve", "--authorizer", "other", "--config", config}, "HTTP authorizer unavailable"},
		{[]string{"serve", "--config", config, "--authorizer", "owner", "--bind", l.Addr().String()}, "HTTP listener unavailable"},
	} {
		if err := run(t.Context(), append(test.args, "--state-dir", dir), io.Discard, owneroauth.Defaults()); err == nil || err.Error() != test.want {
			t.Fatalf("startup error = %v, want %s", err, test.want)
		}
	}
	for _, bad := range []string{":8787", "0.0.0.0:8787", "[::]:8787", "192.0.2.1:8787", "localhost:8787"} {
		if err := run(t.Context(), []string{"serve", "--config", config, "--authorizer", "owner", "--bind", bad}, io.Discard, owneroauth.Defaults()); err == nil || err.Error() != "invalid loopback bind" {
			t.Fatal("accepted invalid bind")
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "owner.sock")); !os.IsNotExist(err) {
		t.Fatal("IPC listener after startup failure")
	}
}

func testTLS(t *testing.T, dir string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err = os.WriteFile(filepath.Join(dir, "cert.pem"), certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private}), 0600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	return &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
}

type httpProcess struct {
	cmd                   *exec.Cmd
	done                  chan struct{}
	err                   error
	stdout, stderr        bytes.Buffer
	dir, origin, basePath string
	client                *http.Client
}

func startHTTP(t *testing.T, config string, stderr *os.File, env ...string) *httpProcess {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()

	return startHTTPAt(t, config, address, "https://"+address, stderr, env...)
}

func httpStateDir(t *testing.T) string {
	t.Helper()

	// The state needs trusted ancestors and a short Unix socket path.
	parent, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}

	dir, err := os.MkdirTemp(parent, "croton-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})

	return dir
}

func startHTTPAt(t *testing.T, config, address, origin string, stderr *os.File, env ...string) *httpProcess {
	t.Helper()

	dir := httpStateDir(t)
	args := []string{"serve", "--config", config, "--authorizer", "owner", "--bind", address, "--state-dir", dir}
	transport := &http.Transport{}
	if strings.HasPrefix(origin, "https://") {
		transport.TLSClientConfig = testTLS(t, dir)
		args = append(args, "--tls-cert", filepath.Join(dir, "cert.pem"), "--tls-key", filepath.Join(dir, "key.pem"))
	}
	return launchHTTP(t, dir, origin, args, transport, stderr, env...)
}

func launchHTTP(t *testing.T, dir, origin string, args []string, transport *http.Transport, stderr *os.File, env ...string) *httpProcess {
	t.Helper()
	t.Cleanup(transport.CloseIdleConnections)
	jar, _ := cookiejar.New(nil)
	p := &httpProcess{dir: dir, origin: origin, done: make(chan struct{}), client: &http.Client{Transport: transport, Jar: jar, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p.cmd = exec.Command(executable, args...)
	p.cmd.Env = append(os.Environ(), runMainEnv+"=1")
	p.cmd.Env = append(p.cmd.Env, env...)
	p.cmd.Stdout, p.cmd.Stderr = &p.stdout, &p.stderr
	if stderr != nil {
		p.cmd.Stderr = stderr
	}
	if err = p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.err = p.cmd.Wait(); close(p.done) }()
	t.Cleanup(func() { _ = p.cmd.Process.Kill(); <-p.done })
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-p.done:
			t.Fatal("HTTP process failed to start", p.err)
		default:
		}
		if resp, err := p.client.Get(p.origin + "/.well-known/oauth-authorization-server"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return p
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("HTTP startup timed out")
	return nil
}

func (p *httpProcess) stop(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.done:
		if p.err != nil || p.stdout.Len() != 0 {
			t.Fatal("HTTP process exit or stdout", p.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP shutdown exceeded five seconds")
	}
}

func (p *httpProcess) request(t *testing.T, method, path, media, body string, status int) (http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, p.origin+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if media != "" {
		req.Header.Set("Content-Type", media)
	}
	req.Header.Set("Origin", p.origin)
	resp, err := p.client.Do(req)
	if err != nil {
		t.Fatal("HTTP request failed")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != status {
		t.Fatalf("%s returned %d, want %d", strings.Split(path, "?")[0], resp.StatusCode, status)
	}
	return resp.Header, b
}

func TestBasePath(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))

	t.Run("Validate", func(t *testing.T) {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}

		for _, bad := range []string{
			"", "/", "/croton/", "/a/../b", "/a/.", "/croton?", "/croton?q=1", "/croton#",
			"/cr%6fton", "croton", "//host.test/path", "/croton[prod", "/croton]prod",
		} {
			cmd := exec.CommandContext(t.Context(), executable, "serve", "--base-path", bad)
			cmd.Env = append(os.Environ(), runMainEnv+"=1")
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !isExitCode(err, 1, &exit) || string(output) != "croton-mcp: invalid arguments\n" {
				t.Fatalf("base path %q did not exit during argument parsing", bad)
			}
		}

		p := startHTTP(t, config, nil)
		p.checkDiscovery(t)
		p.stop(t)
	})

	const base = "/croton"
	f := newFunnelFixture(t, config)
	f.write(t, "base-path", base)
	transport := funnelProbeTransport
	funnelProbeTransport = recordingFunnelTransport{transport, filepath.Join(f.dir, "probe-response")}
	defer func() { funnelProbeTransport = transport }()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- runCLI(ctx, append(f.args, "--base-path", base), io.Discard, owneroauth.Defaults(), acceptFunnel)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	waitForMarker(t, filepath.Join(f.dir, "readback"))
	if slices.Contains(f.calls(t), "publication started before Croton received the expected bearer challenge") {
		t.Fatal("Funnel did not probe the prefixed MCP route before publication")
	}

	p := setupProxyClient(t, f.target)
	p.dir, p.basePath = f.state, base
	t.Run("Discovery", func(t *testing.T) {
		p.checkDiscovery(t)
		for _, path := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server",
			base + "/.well-known/oauth-protected-resource/mcp", base + "/.well-known/oauth-authorization-server"} {
			p.request(t, "GET", path, "", "", http.StatusNotFound)
		}
	})

	t.Run("Flow", func(t *testing.T) {
		token := p.pair(t)
		setupFolderRead(t, p, p.origin+base+"/mcp", token, http.StatusOK)

		p.request(t, "GET", "/mcp", "", "", http.StatusNotFound)
		p.request(t, "GET", "/authorize", "", "", http.StatusNotFound)
		p.request(t, "POST", "/token", "", "", http.StatusNotFound)
	})
}

func TestHTTPTransportDefaultPortOrigin(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))
	for _, tc := range []struct{ address, origin string }{
		{"127.0.0.1:80", "http://127.0.0.1"},
		{"127.0.0.1:443", "https://127.0.0.1"},
	} {
		t.Run(tc.origin, func(t *testing.T) {
			probe, err := net.Listen("tcp", tc.address)
			if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EADDRINUSE) {
				t.Skipf("default port unavailable: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			probe.Close()

			p := startHTTPAt(t, config, tc.address, tc.origin, nil)
			p.checkDiscovery(t)
			p.stop(t)
		})
	}
}

func (p *httpProcess) checkDiscovery(t *testing.T) {
	t.Helper()

	issuer := p.origin + p.basePath
	metadataPath := "/.well-known/oauth-protected-resource" + p.basePath + "/mcp"
	headers, _ := p.request(t, "GET", p.basePath+"/mcp", "", "", http.StatusUnauthorized)
	if headers.Get("WWW-Authenticate") != `Bearer resource_metadata="`+p.origin+metadataPath+`", scope="mail.read mail.seen mail.move mail.draft mail.star mail.restore mail.spam mail.label_apply mail.label_remove mail.draft_edit mail.draft_discard"` {
		t.Fatal("incorrect resource metadata URL in bearer challenge")
	}

	_, body := p.request(t, "GET", metadataPath, "", "", http.StatusOK)
	var metadata struct {
		Resource string   `json:"resource"`
		Issuers  []string `json:"authorization_servers"`
	}
	if json.Unmarshal(body, &metadata) != nil || metadata.Resource != issuer+"/mcp" || !slices.Equal(metadata.Issuers, []string{issuer}) {
		t.Fatal("incorrect protected resource metadata")
	}

	_, body = p.request(t, "GET", "/.well-known/oauth-authorization-server"+p.basePath, "", "", http.StatusOK)
	var server struct {
		Issuer    string
		Authorize string `json:"authorization_endpoint"`
		Token     string `json:"token_endpoint"`
		Register  string `json:"registration_endpoint"`
	}
	if json.Unmarshal(body, &server) != nil || server.Issuer != issuer || server.Authorize != issuer+"/authorize" ||
		server.Token != issuer+"/token" || server.Register != issuer+"/register" {
		t.Fatal("incorrect authorization server endpoints")
	}
}

func TestHTTPTransportMappedLoopbackOrigin(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	bind := fmt.Sprintf("[::ffff:127.0.0.1]:%d", port)
	origin := fmt.Sprintf("https://[::ffff:7f00:1]:%d", port)
	p := startHTTPAt(t, config, bind, origin, nil)
	p.checkDiscovery(t)
	p.stop(t)
}

type terminalIO struct {
	io.Reader
	io.Writer
}

func (p *httpProcess) pair(t *testing.T) string {
	t.Helper()
	var display bytes.Buffer
	if err := owneroauth.Terminal(t.Context(), p.dir, "pair", &display); err != nil {
		t.Fatal(err)
	}
	link, err := url.Parse(strings.TrimSpace(display.String()))
	if err != nil || link.Fragment == "" || link.Scheme+"://"+link.Host != p.origin || link.Path != p.basePath+"/owner/pair" {
		t.Fatal("missing owner handoff")
	}
	const form = "application/x-www-form-urlencoded"
	p.request(t, "GET", link.Path, "", "", 200)
	_, b := p.request(t, "POST", link.Path, form, url.Values{"handoff": {link.Fragment}}.Encode(), 200)
	proof := regexp.MustCompile(`data-owner="([A-Za-z0-9_-]+)"`).FindSubmatch(b)
	if proof == nil {
		t.Fatal("missing origin-scoped pairing proof")
	}

	_, b = p.request(t, "POST", p.basePath+"/register", "application/json", `{"client_name":"Client\u001b\n.test","redirect_uris":["https://client.test/callback?tag=fixture"],"token_endpoint_auth_method":"none"}`, 201)
	var dcr struct {
		ID string `json:"client_id"`
	}
	if json.Unmarshal(b, &dcr) != nil || dcr.ID == "" {
		t.Fatal("registration response")
	}
	issuer := p.origin + p.basePath
	params := url.Values{"client_id": {dcr.ID}, "redirect_uri": {"https://client.test/callback?tag=fixture"}, "response_type": {"code"}, "code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(clientVerifier)}, "resource": {issuer + "/mcp"}}
	h, b := p.request(t, "GET", p.basePath+"/authorize?"+params.Encode(), "", "", 200)
	cookies := (&http.Response{Header: h}).Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != p.basePath+"/owner/" {
		t.Fatal("insecure request cookie")
	}
	signinURL, signin := setupPostForm(t, issuer+"/authorize", setupDocument(t, b), "")
	if !regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(signin.Get("request")) {
		t.Fatal("missing sign-in form")
	}
	if signinURL != issuer+"/owner/signin" {
		t.Fatal("incorrect owner sign-in form action")
	}
	signin.Set("owner", string(proof[1]))
	_, b = p.request(t, "POST", p.basePath+"/owner/signin", form, signin.Encode(), 200)
	match := regexp.MustCompile(`<strong>([A-Z0-9_-]+)</strong>`).FindSubmatch(b)
	if match == nil {
		t.Fatal("missing comparison code")
	}
	display.Reset()
	if err := owneroauth.Terminal(t.Context(), p.dir, "approve", terminalIO{strings.NewReader(string(match[1]) + "\n"), &display}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{params.Get("redirect_uri"), params.Get("resource"), params.Get("client_id"), params.Get("code_challenge"), `Client\x1b\n.test`, string(match[1])} {
		if !strings.Contains(display.String(), want) {
			t.Fatal("incomplete terminal review")
		}
	}
	finishURL, finish := setupPostForm(t, signinURL, setupDocument(t, b), "Continue after approval")
	if finishURL != issuer+"/owner/finish" {
		t.Fatal("incorrect owner approval form action")
	}
	h, _ = p.request(t, "POST", p.basePath+"/owner/finish", form, finish.Encode(), 303)
	redirect, err := url.Parse(h.Get("Location"))
	if err != nil || redirect.Host != "client.test" || redirect.Query().Get("iss") != issuer {
		t.Fatal("wrong callback")
	}
	exchange := url.Values{"grant_type": {"authorization_code"}, "client_id": {dcr.ID}, "redirect_uri": {params.Get("redirect_uri")}, "resource": {params.Get("resource")}, "code_verifier": {clientVerifier}, "code": {redirect.Query().Get("code")}}
	_, b = p.request(t, "POST", p.basePath+"/token", form, exchange.Encode(), 200)
	var token struct {
		Access   string `json:"access_token"`
		Lifetime int    `json:"expires_in"`
	}
	if json.Unmarshal(b, &token) != nil || token.Access == "" || token.Lifetime != 600 {
		t.Fatal("access response")
	}
	return token.Access
}

func (p *httpProcess) session(t *testing.T, token, version string) *mcp.ClientSession {
	t.Helper()
	httpClient := &http.Client{Transport: &oauth2.Transport{Base: p.client.Transport, Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token})}}
	client := mcp.NewClient(&mcp.Implementation{Name: "client.test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: p.origin + "/mcp", HTTPClient: httpClient, DisableStandaloneSSE: true}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatal("MCP connection failed", err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func TestHTTPTransportPairedReads(t *testing.T) {
	server := fixtureBridge(t)
	p := startHTTP(t, writeServerConfig(t, server), nil)
	token := p.pair(t)
	session := p.session(t, token, "2026-07-28")
	listed, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range listed.Tools {
		if !tool.Annotations.ReadOnlyHint {
			t.Fatal("write-capable catalog")
		}
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"get_message", "get_thread", "list_attachments", "list_folders", "search_mail", "select_digest_candidates"}) {
		t.Fatal("wrong HTTP catalog")
	}
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_folders", Arguments: map[string]any{}})
	if err != nil || result.IsError || !strings.Contains(result.Content[0].(*mcp.TextContent).Text, "INBOX") {
		t.Fatal("folder call failed", err)
	}
	if err := server.AssertReadOnlyCommands(); err != nil {
		t.Fatal(err)
	}
	p.stop(t)
	if strings.Contains(p.stderr.String(), token) || strings.Contains(p.stderr.String(), "INBOX") {
		t.Fatal("unsafe HTTP diagnostics")
	}
}

func waitForMarker(t *testing.T, marker string) {
	t.Helper()

	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		if _, err := os.Stat(marker); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", filepath.Base(marker))
}

func stalledBridgeConfig(t *testing.T, budget time.Duration) (config, marker string) {
	t.Helper()

	config = writeServerConfig(t, fixtureBridge(t))
	marker = filepath.Join(canonicalTempDir(t), "active")
	editConfig(t, config, func(cfg map[string]any) {
		imap := cfg["imap"].(map[string]any)
		imap["commandTimeoutMs"] = budget.Milliseconds()
		imap["credentialCommand"] = []string{"/bin/sh", "-c", `echo started >> "$1"; exec /bin/sleep 45`, "fixture.test", marker}
	})

	return config, marker
}

func TestHTTPTransportBridgeQueue(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(fmt.Sprintf("shutdown=%t", shutdown), func(t *testing.T) {
			budget := 2 * time.Second
			version := "2025-11-25"
			if shutdown {
				budget = 30 * time.Second
				version = "2026-07-28"
			}
			config, marker := stalledBridgeConfig(t, budget)
			p := startHTTP(t, config, nil, "CROTON_TEST_BRIDGE_GATE="+marker)
			session := p.session(t, p.pair(t), version)
			results := make(chan bool, 2)
			call := func() {
				result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_folders", Arguments: map[string]any{}})
				results <- err != nil || result.IsError
			}
			go call()
			waitForMarker(t, marker)
			go call()
			waitForMarker(t, marker+".queued")
			if shutdown {
				// Establish an idle keep-alive independently of the active calls.
				conn, err := tls.Dial("tcp", strings.TrimPrefix(p.origin, "https://"), p.client.Transport.(*http.Transport).TLSClientConfig)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				req, err := http.NewRequest("GET", p.origin+"/.well-known/oauth-authorization-server", nil)
				if err != nil || req.Write(conn) != nil {
					t.Fatal("idle request")
				}
				reader := bufio.NewReader(conn)
				response, err := http.ReadResponse(reader, req)
				if err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, response.Body)
				response.Body.Close()
				p.stop(t)
				// Audit events are emitted as the server-side calls return.
				if strings.Count(p.stderr.String(), `"code":"canceled"`) != 2 {
					t.Fatal("active and queued calls did not both report cancellation")
				}
				conn.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := reader.ReadByte(); err != io.EOF {
					t.Fatalf("idle connection not closed: %v", err)
				}
			}
			// A fresh timeout after acquiring the gate would take two budgets.
			timer := time.NewTimer(3 * time.Second)
			defer timer.Stop()
			for range 2 {
				select {
				case failed := <-results:
					if !failed {
						t.Fatal("stalled request unexpectedly succeeded")
					}
				case <-timer.C:
					t.Fatal("queued work outlived its request budget")
				}
			}
			if !shutdown {
				p.stop(t)
			}
		})
	}
}

func TestHTTPTransportBlockedAuditShutdown(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))
	marker := filepath.Join(canonicalTempDir(t), "active")
	editConfig(t, config, func(cfg map[string]any) {
		imap := cfg["imap"].(map[string]any)
		imap["commandTimeoutMs"] = 30000
		imap["credentialCommand"] = []string{"/bin/sh", "-c", `touch "$1"; exec /bin/sleep 45`, "fixture.test", marker}
	})

	reader, stderr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer stderr.Close()

	// Fill the pipe before passing its blocking write end to the subprocess.
	fd := int(stderr.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	for {
		_, err := unix.Write(fd, []byte{'x'})
		if errors.Is(err, unix.EAGAIN) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		t.Fatal(err)
	}

	p := startHTTP(t, config, stderr)
	session := p.session(t, p.pair(t), "2026-07-28")
	go session.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_folders", Arguments: map[string]any{}})
	waitForMarker(t, marker)

	p.stop(t)
}

func TestHTTPTransportBlockedOwnerShutdown(t *testing.T) {
	config := writeServerConfig(t, fixtureBridge(t))
	for _, operation := range []string{"token", "pair"} {
		t.Run(operation, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "owner-operation")
			p := startHTTP(t, config, nil, "CROTON_TEST_STALL_OWNER="+marker)

			// The child stalls inside the token write transaction or owner IPC handler.
			go func() {
				if operation == "pair" {
					_ = owneroauth.Terminal(t.Context(), p.dir, "pair", &bytes.Buffer{})
					return
				}

				form := url.Values{
					"grant_type":    {"authorization_code"},
					"code":          {"fixture.test"},
					"code_verifier": {strings.Repeat("v", 43)},
					"resource":      {p.origin + "/mcp"},
				}
				resp, err := p.client.PostForm(p.origin+"/token", form)
				if err == nil {
					resp.Body.Close()
				}
			}()
			waitForMarker(t, marker)
			p.stop(t)
		})
	}
}

// Serve the pipe first so a TLS write blocks until the test peer reads it.
type pipeListener struct {
	net.Listener
	pipe net.Conn
}

func (l *pipeListener) Accept() (net.Conn, error) {
	if l.pipe != nil {
		conn := l.pipe
		l.pipe = nil
		return conn, nil
	}
	return l.Listener.Accept()
}

func TestHTTPTransportBackpressuredTLSShutdown(t *testing.T) {
	dir := t.TempDir()
	clientTLS := testTLS(t, dir)
	clientTLS.ServerName = "127.0.0.1"
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	rawServer, rawClient := net.Pipe()
	defer rawClient.Close()
	client := tls.Client(rawClient, clientTLS)
	client.SetDeadline(time.Now().Add(10 * time.Second))
	secured := tls.NewListener(&pipeListener{listener, rawServer}, &tls.Config{Certificates: []tls.Certificate{cert}})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runHTTP(ctx, secured, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
	}()

	req, err := http.NewRequest("GET", "https://127.0.0.1/", nil)
	if err != nil || req.Write(client) != nil {
		t.Fatal("could not send TLS request")
	}
	response, err := http.ReadResponse(bufio.NewReader(client), req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatal("TLS request failed")
	}

	// Leave the peer open without reading the server's TLS close notification.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TLS close notification blocked HTTP shutdown")
	}
}

func TestWritesConfig(t *testing.T) {
	bridge := fixtureBridge(t)
	path := writeServerConfig(t, bridge)
	checkCatalog := func(session *mcp.ClientSession, count int, want ...string) {
		t.Helper()
		result, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var writers []string
		for _, tool := range result.Tools {
			if !tool.Annotations.ReadOnlyHint {
				writers = append(writers, tool.Name)
			}
		}
		slices.Sort(writers)
		if len(result.Tools) != count || !slices.Equal(writers, want) {
			t.Fatalf("catalog has %d tools and writers %v", len(result.Tools), writers)
		}
	}

	editConfig(t, path, func(cfg map[string]any) { cfg["forward"] = map[string]bool{"enabled": true} })
	if err := run(t.Context(), []string{"serve", "--config", path, "--authorizer", "owner", "--state-dir", httpStateDir(t)}, io.Discard, owneroauth.Defaults()); err == nil || err.Error() != "HTTP requires forward.enabled to be false" {
		t.Fatal("forward configuration")
	}
	editConfig(t, path, func(cfg map[string]any) { delete(cfg, "forward") })

	p := startHTTP(t, path, nil)
	checkCatalog(p.session(t, p.pair(t), "2026-07-28"), 6)
	paired := approveClient(t, p, "mail.read", "mail.seen")
	paired.tokens(t, p, paired.exchangeForm(t, p))
	checkCatalog(p.session(t, paired.Access, "2026-07-28"), 8, "mark_read", "mark_unread")

	revoked := approveClient(t, p, "mail.seen")
	revoked.tokens(t, p, revoked.exchangeForm(t, p))
	cached := p.session(t, revoked.Access, "2026-07-28")
	checkCatalog(cached, 2, "mark_read", "mark_unread")
	if _, err := adminCommand(t, p.dir, "unpair", revoked.ID); err != nil {
		t.Fatal(err)
	}
	_, err := cached.CallTool(t.Context(), &mcp.CallToolParams{Name: "mark_read", Arguments: map[string]any{"mailbox": "INBOX", "uidvalidity": 1, "uids": []int{1}}})
	if err == nil {
		t.Fatal("unpaired bearer admitted for cached write")
	}
	p.stop(t)

	editConfig(t, path, func(cfg map[string]any) { cfg["writes"] = map[string]bool{"enabled": false} })
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), p.cmd.Args[1:], io.Discard, owneroauth.Defaults()); err == nil || err.Error() != "configuration file is unreadable" {
		t.Fatal("accepted writes switch from non-private config", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	client := mcp.NewClient(&mcp.Implementation{Name: "stdio.test", Version: "1"}, nil)
	stdio, err := client.Connect(t.Context(), &mcp.CommandTransport{Command: serverCommand(t, path, &stderr)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stdio.Close()
	checkCatalog(stdio, 7)
	restartClientsServer(t, p)
	checkCatalog(p.session(t, paired.Access, "2026-07-28"), 6)
	paired.tokens(t, p, paired.refreshForm())
	checkCatalog(p.session(t, paired.Access, "2026-07-28"), 6)
	if len(bridge.Commands()) != 0 {
		t.Fatal("catalog or revoked call reached Bridge")
	}
}

// TestAttachmentExportConfig requires both transports to take
// attachments.exportDir from the owner configuration. Stdio lists
// save_attachment. For serve, the bearer challenge advertises
// mail.attachment_export, owner approval grants it and the paired client
// lists save_attachment.
func TestAttachmentExportConfig(t *testing.T) {
	path := writeServerConfig(t, fixtureBridge(t))
	editConfig(t, path, func(cfg map[string]any) {
		cfg["attachments"] = map[string]string{"exportDir": "/croton-exports.test"}
	})
	listsSave := func(session *mcp.ClientSession) bool {
		t.Helper()
		result, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(result.Tools, func(tool *mcp.Tool) bool { return tool.Name == "save_attachment" })
	}

	var stderr bytes.Buffer
	client := mcp.NewClient(&mcp.Implementation{Name: "stdio.test", Version: "1"}, nil)
	stdio, err := client.Connect(t.Context(), &mcp.CommandTransport{Command: serverCommand(t, path, &stderr)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stdio.Close()
	if !listsSave(stdio) {
		t.Fatal("stdio with an export directory does not list save_attachment")
	}

	p := startHTTP(t, path, nil)
	headers, _ := p.request(t, "GET", "/mcp", "", "", http.StatusUnauthorized)
	if !strings.HasSuffix(headers.Get("WWW-Authenticate"), ` mail.spam mail.label_apply mail.label_remove mail.draft_edit mail.draft_discard mail.attachment_export"`) {
		t.Fatal("bearer challenge omits mail.attachment_export")
	}
	paired := approveClient(t, p, "mail.read", "mail.attachment_export")
	paired.tokens(t, p, paired.exchangeForm(t, p))
	if !listsSave(p.session(t, paired.Access, "2026-07-28")) {
		t.Fatal("a paired mail.attachment_export client does not list save_attachment")
	}
	p.stop(t)
}
