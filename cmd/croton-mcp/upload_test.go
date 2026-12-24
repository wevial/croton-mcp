//go:build linux || darwin

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/config"
	"github.com/wevial/croton-mcp/internal/mcpserver"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
	"golang.org/x/oauth2"
)

const otherUpload = "https://croton.tail.test:8443/other/owner/agent-upload"

type memoryKeychain struct {
	mu        sync.Mutex
	items     map[string][]byte
	failStore bool
}

func (k *memoryKeychain) load(account string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	data, ok := k.items[account]
	if !ok {
		return nil, errKeychainMissing
	}
	return bytes.Clone(data), nil
}

func (k *memoryKeychain) store(account string, data []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.failStore {
		return errors.New("synthetic Keychain failure")
	}
	k.items[account] = bytes.Clone(data)
	return nil
}

func (k *memoryKeychain) remove(account string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.items[account]; !ok {
		return errKeychainMissing
	}
	delete(k.items, account)
	return nil
}

func (k *memoryKeychain) snapshot() map[string]string {
	k.mu.Lock()
	defer k.mu.Unlock()
	items := map[string]string{}
	for account, data := range k.items {
		items[account] = string(data)
	}
	return items
}

type uploadGrant struct{ client, redirect, challenge string }

// fakeCroton plays the public issuer and the private upload origin.
type fakeCroton struct {
	t                   *testing.T
	issuer, destination string
	client              *http.Client
	requests            atomic.Int32

	mu      sync.Mutex
	next    int
	clients map[string]string // client ID to redirect
	codes   map[string]uploadGrant
	refresh map[string]string // live refresh token to client ID
}

func newFakeCroton(t *testing.T) *fakeCroton {
	f := &fakeCroton{t: t, clients: map[string]string{}, codes: map[string]uploadGrant{}, refresh: map[string]string{}}
	issuer := httptest.NewTLSServer(http.HandlerFunc(f.token))
	private := httptest.NewTLSServer(http.HandlerFunc(f.register))
	t.Cleanup(issuer.Close)
	t.Cleanup(private.Close)
	f.issuer, f.destination, f.client = issuer.URL+"/base", private.URL+"/base/owner/agent-upload", issuer.Client()
	return f
}

func (f *fakeCroton) register(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	var body struct {
		Type     string   `json:"application_type"`
		Name     string   `json:"client_name"`
		Redirect []string `json:"redirect_uris"`
		Auth     string   `json:"token_endpoint_auth_method"`
		Grants   []string `json:"grant_types"`
	}
	if r.Method != http.MethodPost || r.URL.Path != "/base/register" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "" ||
		json.NewDecoder(r.Body).Decode(&body) != nil || body.Type != "native" || body.Name != "croton-mcp upload" || body.Auth != "none" ||
		len(body.Redirect) != 1 || !regexp.MustCompile(`^http://127\.0\.0\.1:[0-9]+/callback$`).MatchString(body.Redirect[0]) ||
		strings.Join(body.Grants, " ") != "authorization_code refresh_token" {
		f.t.Error("unexpected registration")
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	f.mu.Lock()
	f.next++
	id := fmt.Sprintf("client-test-%d", f.next)
	f.clients[id] = body.Redirect[0]
	f.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"client_id": id})
}

func (f *fakeCroton) token(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()

	_ = r.ParseForm()
	form := r.PostForm
	client := form.Get("client_id")
	ok := r.Method == http.MethodPost && r.URL.Path == "/base/token" && form.Get("resource") == f.destination
	switch form.Get("grant_type") {
	case "authorization_code":
		grant, found := f.codes[form.Get("code")]
		delete(f.codes, form.Get("code"))
		ok = ok && found && grant.client == client && grant.redirect == form.Get("redirect_uri") &&
			oauth2.S256ChallengeFromVerifier(form.Get("code_verifier")) == grant.challenge
	case "refresh_token":
		owner, found := f.refresh[form.Get("refresh_token")]
		delete(f.refresh, form.Get("refresh_token"))
		ok = ok && found && owner == client
	default:
		ok = false
	}
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}

	f.next++
	refresh := fmt.Sprintf("refresh.test-%d", f.next)
	f.refresh[refresh] = client
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": fmt.Sprintf("access.test-%d", f.next), "token_type": "bearer", "expires_in": 600,
		"refresh_token": refresh, "scope": "draft.upload",
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// pair plays the owner's browser: it approves the printed request and lets
// answer rewrite the callback before the CLI receives it.
func (f *fakeCroton) pair(t *testing.T, store keychain, answer func(url.Values)) (string, error) {
	t.Helper()
	var tty syncBuffer
	done := make(chan error, 1)
	go func() {
		done <- runUpload(t.Context(), "upload-pair", []string{"--issuer", f.issuer, "--destination", f.destination}, &tty, f.client,
			func() (keychain, error) { return store, nil })
	}()

	pattern := regexp.MustCompile(regexp.QuoteMeta(f.issuer) + `/authorize\?\S+`)
	var authorize *url.URL
	for deadline := time.Now().Add(10 * time.Second); authorize == nil; time.Sleep(10 * time.Millisecond) {
		select {
		case err := <-done:
			return tty.String(), err
		default:
		}
		if raw := pattern.FindString(tty.String()); raw != "" {
			authorize, _ = url.Parse(raw)
		}
		if time.Now().After(deadline) {
			t.Fatal("authorize URL not printed")
		}
	}

	query := authorize.Query()
	f.mu.Lock()
	redirect := f.clients[query.Get("client_id")]
	f.mu.Unlock()
	if len(query) != 8 || redirect == "" || query.Get("redirect_uri") != redirect || query.Get("response_type") != "code" ||
		query.Get("scope") != "draft.upload" || query.Get("code_challenge_method") != "S256" || query.Get("resource") != f.destination {
		t.Fatalf("unexpected authorize request %v", query)
	}

	code := "code.test-" + query.Get("state")[:4]
	f.mu.Lock()
	f.codes[code] = uploadGrant{client: query.Get("client_id"), redirect: redirect, challenge: query.Get("code_challenge")}
	f.mu.Unlock()
	callback := url.Values{"code": {code}, "state": {query.Get("state")}, "iss": {f.issuer}}
	answer(callback)
	response, err := http.Get(redirect + "?" + callback.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()

	err = <-done
	return tty.String(), err
}

func TestUploadPairCLI(t *testing.T) {
	approve := func(url.Values) {}
	newKeychain := func() *memoryKeychain {
		return &memoryKeychain{items: map[string][]byte{otherUpload: []byte(`{"client_id":"unrelated.test"}`)}}
	}
	stored := func(t *testing.T, store *memoryKeychain, destination string) uploadPairing {
		t.Helper()
		var pairing uploadPairing
		raw := store.snapshot()[destination]
		if err := json.Unmarshal([]byte(raw), &pairing); err != nil || strings.Contains(raw, "access.test") {
			t.Fatalf("unexpected stored pairing %q", raw)
		}
		return pairing
	}
	untouched := func(t *testing.T, store *memoryKeychain, want int) {
		t.Helper()
		items := store.snapshot()
		if len(items) != want || items[otherUpload] != `{"client_id":"unrelated.test"}` {
			t.Fatalf("unexpected Keychain items %v", slices.Collect(maps.Keys(items)))
		}
	}

	t.Run("destination outside the issuer's base path", func(t *testing.T) {
		f := newFakeCroton(t)
		base := strings.TrimSuffix(f.destination, "/base/owner/agent-upload")
		for _, args := range [][]string{
			{"--issuer", f.issuer, "--destination", base + "/owner/agent-upload"},
			{"--issuer", f.issuer, "--destination", base + "/other/owner/agent-upload"},
			{"--issuer", f.issuer, "--destination", base + "/base/owner/agent-upload/"},
			{"--issuer", f.issuer, "--destination", f.destination + "?x=1"},
			{"--issuer", f.issuer + "/", "--destination", f.destination},
			{"--issuer", strings.Replace(f.issuer, "https:", "http:", 1), "--destination", f.destination},
			{"--issuer", "https://croton.example.test/base", "--destination", "https://user@croton.tail.test:8443/base/owner/agent-upload"},
			{"--issuer", "https://croton.example.test/base#x", "--destination", "https://croton.tail.test:8443/base/owner/agent-upload"},
			{"--destination", f.destination},
		} {
			err := runUpload(t.Context(), "upload-pair", args, &bytes.Buffer{}, f.client, func() (keychain, error) {
				t.Fatal("Keychain opened for a refused destination")
				return nil, nil
			})
			if err == nil {
				t.Fatalf("pairing %v did not fail", args)
			}
		}
		if f.requests.Load() != 0 {
			t.Fatal("refused destination reached the network")
		}
	})

	t.Run("pair, replace, rotate and unpair", func(t *testing.T) {
		f := newFakeCroton(t)
		store := newKeychain()

		tty, err := f.pair(t, store, approve)
		if err != nil {
			t.Fatal(err)
		}
		first := stored(t, store, f.destination)
		if first != (uploadPairing{Issuer: f.issuer, Destination: f.destination, ClientID: "client-test-1", Refresh: "refresh.test-2"}) ||
			!strings.Contains(tty, "croton-mcp unpair client-test-1") || strings.Contains(tty, "access.test") || strings.Contains(tty, "refresh.test") {
			t.Fatalf("unexpected first pairing %+v", first)
		}
		untouched(t, store, 2)

		if _, err := f.pair(t, store, approve); err != nil {
			t.Fatal(err)
		}
		second := stored(t, store, f.destination)
		if second.ClientID != "client-test-3" || second.Refresh != "refresh.test-4" {
			t.Fatalf("pairing again did not replace the item: %+v", second)
		}
		untouched(t, store, 2)

		access, err := rotateUpload(t.Context(), f.client, store, f.destination)
		if err != nil || access != "access.test-5" || stored(t, store, f.destination).Refresh != "refresh.test-5" {
			t.Fatalf("rotation did not replace the refresh token: %q %v", access, err)
		}
		again, err := rotateUpload(t.Context(), f.client, store, f.destination)
		if err != nil || again == access || stored(t, store, f.destination).Refresh != "refresh.test-6" {
			t.Fatal("rotation did not use the replacement refresh token")
		}
		untouched(t, store, 2)

		var out bytes.Buffer
		if err := runUpload(t.Context(), "upload-unpair", []string{"--destination", f.destination}, &out, nil, func() (keychain, error) { return store, nil }); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "croton-mcp unpair client-test-3") {
			t.Fatalf("unpair did not name the client: %q", out.String())
		}
		untouched(t, store, 1)
		if err := runUpload(t.Context(), "upload-unpair", []string{"--destination", f.destination}, &out, nil, func() (keychain, error) { return store, nil }); !errors.Is(err, errKeychainMissing) {
			t.Fatalf("second unpair: %v", err)
		}
		if _, err := rotateUpload(t.Context(), f.client, store, f.destination); !errors.Is(err, errKeychainMissing) {
			t.Fatalf("rotation after unpair: %v", err)
		}
	})

	for name, answer := range map[string]func(url.Values){
		"wrong state":     func(q url.Values) { q.Set("state", "state.test") },
		"issuer mismatch": func(q url.Values) { q.Set("iss", "https://croton.example.test/base") },
		"missing issuer":  func(q url.Values) { q.Del("iss") },
		"error response":  func(q url.Values) { q.Set("error", "access_denied") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeCroton(t)
			store := newKeychain()
			if _, err := f.pair(t, store, answer); err == nil {
				t.Fatal("pairing did not fail")
			}
			untouched(t, store, 1)
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.refresh) != 0 {
				t.Fatal("rejected callback redeemed the code")
			}
		})
	}

	t.Run("storage failure", func(t *testing.T) {
		home, temp := t.TempDir(), t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("TMPDIR", temp)
		f := newFakeCroton(t)
		store := newKeychain()
		store.failStore = true

		tty, err := f.pair(t, store, approve)
		if err == nil || strings.Contains(tty+err.Error(), "access.test") || strings.Contains(tty+err.Error(), "refresh.test") {
			t.Fatalf("storage failure: %v", err)
		}
		if !strings.Contains(tty, "croton-mcp unpair client-test-1") || strings.Contains(tty, "Paired") {
			t.Fatalf("storage failure did not name the server grant to revoke: %q", tty)
		}
		untouched(t, store, 1)
		for _, dir := range []string{home, temp} {
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Fatal("pairing wrote outside the Keychain")
			}
		}
	})
}

// uploadTailscale reports a running daemon in the owner's tailnet and every
// peer as the owner's laptop.
const uploadTailscale = `#!/bin/sh
case "$*" in
  'status --json --peers=false') echo '{"BackendState":"Running","Self":{"ID":"nodeServer.test"},"CurrentTailnet":{"StableID":"Towner.test"}}' ;;
  'whois --json '*) echo '{"Node":{"StableID":"nodeLaptop.test","User":7},"UserProfile":{"ID":7}}' ;;
  *) exit 2 ;;
esac
`

// uploadCroton serves Croton in-process over a stateful synthetic Bridge:
// HTTP MCP and the owner's authority on the public TLS origin, which is the
// issuer, and the private listener on another TLS origin.
type uploadCroton struct {
	dir, issuer, destination string
	client                   *http.Client // trusts both origins and refuses redirects
	bridge                   *testkit.Server
	authority                *owneroauth.Authority
	uploads                  *mcpserver.DraftUploads
}

// draftBridge starts a stateful synthetic Bridge for owner@example.test and
// returns it with the configuration that reaches it.
func draftBridge(t *testing.T) (*testkit.Server, string) {
	t.Helper()
	fake, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &testkit.StatefulOptions{UIDPlus: true, MaxAppendBytes: bridge.MaxDraftMIMEBytes, Mailboxes: []testkit.MailboxSeed{
		{Name: "INBOX"}, {Name: "Drafts", Attributes: []string{`\Drafts`}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fake.Close() })
	configPath, credentials := writeServerConfig(t, fake), filepath.Join(t.TempDir(), "credentials.json")
	cat, err := exec.LookPath("cat")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credentials, []byte(`{"username":"owner@example.test","password":"synthetic-password"}`), 0600); err != nil {
		t.Fatal(err)
	}
	// Reading the 15 MB draft back whole must not race the default command
	// timeout on a loaded runner.
	editConfig(t, configPath, func(cfg map[string]any) {
		imap := cfg["imap"].(map[string]any)
		imap["credentialCommand"] = []string{cat, credentials}
		imap["commandTimeoutMs"] = 30000
	})
	return fake, configPath
}

func newUploadCroton(t *testing.T) *uploadCroton {
	t.Helper()
	fake, configPath := draftBridge(t)
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := bridge.NewAdapter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adapter.Close() })

	cli := filepath.Join(t.TempDir(), "tailscale")
	if err := os.WriteFile(cli, []byte(uploadTailscale), 0700); err != nil {
		t.Fatal(err)
	}
	public, private := httptest.NewUnstartedServer(nil), httptest.NewUnstartedServer(nil)
	c := &uploadCroton{dir: httpStateDir(t), issuer: "https://" + public.Listener.Addr().String(), bridge: fake}
	settings := owneroauth.Defaults()
	settings.SetWrites(cfg.Writes)
	settings.Tailnet = owneroauth.Tailnet{Origin: "https://" + private.Listener.Addr().String(), CLI: cli, TailnetID: "Towner.test", Owner: 7}
	c.destination = settings.Tailnet.Origin + uploadPath
	authority, err := owneroauth.Open(c.dir, c.issuer, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authority.Close() })
	c.authority, c.uploads = authority, mcpserver.NewDraftUploads(adapter, authority.UploadRoutes(false))
	stop, err := authority.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)

	// Only the upload grant is real; MCP takes a synthetic organize bearer.
	organize := func(token string) (owneroauth.BearerAccess, bool) {
		return owneroauth.BearerAccess{Client: "o", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeOrganize}}, token == "organize.test"
	}
	dispatch := func(group, token string, send func()) bool {
		grant, ok := organize(token)
		if !ok || !grant.Scopes.Has(group) {
			return false
		}
		send()
		return true
	}
	handler, err := mcpserver.NewHTTP(c.issuer, settings, false, adapter, dispatch, nil, "", c.uploads, nil, 30*time.Second, bridge.Bounds{}, organize, authority)
	if err != nil {
		t.Fatal(err)
	}
	public.Config.Handler, private.Config.Handler = handler, authority.PrivateHandler(c.uploads)
	public.StartTLS()
	private.StartTLS()
	t.Cleanup(public.Close)
	t.Cleanup(private.Close)
	c.client = &http.Client{Transport: private.Client().Transport, Timeout: uploadClient.Timeout, CheckRedirect: uploadClient.CheckRedirect}
	return c
}

// pair runs upload-pair into store and plays the owner: the browser on the
// issuer and the approving server terminal.
func (c *uploadCroton) pair(t *testing.T, store keychain) {
	t.Helper()
	if err := owneroauth.Terminal(t.Context(), c.dir, "pair", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var tty syncBuffer
	done := make(chan error, 1)
	go func() {
		done <- runUpload(t.Context(), "upload-pair", []string{"--issuer", c.issuer, "--destination", c.destination}, &tty, c.client,
			func() (keychain, error) { return store, nil })
	}()
	pattern := regexp.MustCompile(regexp.QuoteMeta(c.issuer) + `/authorize\?\S+`)
	authorize := ""
	for deadline := time.Now().Add(10 * time.Second); authorize == ""; time.Sleep(10 * time.Millisecond) {
		if authorize = pattern.FindString(tty.String()); time.Now().After(deadline) {
			t.Fatal("authorize URL not printed")
		}
	}

	var cookies []*http.Cookie
	browse := func(method, target string, form url.Values, status int) (*http.Response, string) {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			request.Header.Set("Origin", c.issuer)
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := c.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		if response.StatusCode != status {
			t.Fatalf("%s %s returned HTTP %d", method, target, response.StatusCode)
		}
		return response, string(body)
	}
	field := func(body, pattern string) string {
		t.Helper()
		match := regexp.MustCompile(pattern).FindStringSubmatch(body)
		if match == nil {
			t.Fatalf("page lacks %s", pattern)
		}
		return match[1]
	}

	response, page := browse(http.MethodGet, authorize, nil, http.StatusOK)
	cookies = response.Cookies()
	form := url.Values{"request": {field(page, `name="request" value="([^"]+)"`)}}
	_, page = browse(http.MethodPost, c.issuer+"/owner/signin", form, http.StatusOK)
	code := field(page, `<strong>([^<]+)</strong>`)
	form.Set("owner", field(page, `name="owner" value="([^"]+)"`))
	if err := owneroauth.Terminal(t.Context(), c.dir, "approve", terminalIO{strings.NewReader(code + "\n"), io.Discard}); err != nil {
		t.Fatal(err)
	}
	response, _ = browse(http.MethodPost, c.issuer+"/owner/finish", form, http.StatusSeeOther)
	callback, err := http.Get(response.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = callback.Body.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func (c *uploadCroton) session(t *testing.T) *mcp.ClientSession {
	t.Helper()
	transport := &oauth2.Transport{Base: c.client.Transport, Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "organize.test"})}
	client := mcp.NewClient(&mcp.Implementation{Name: "client.test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: c.issuer + "/mcp", HTTPClient: &http.Client{Transport: transport}, DisableStandaloneSSE: true},
		&mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

// call returns the one text result of a successful tool call.
func call(t *testing.T, session *mcp.ClientSession, name string, arguments map[string]any) string {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: arguments})
	if err != nil || len(result.Content) != 1 {
		t.Fatalf("%s failed: %v", name, err)
	}
	if text, ok := result.Content[0].(*mcp.TextContent); ok && !result.IsError {
		return text.Text
	}
	t.Fatalf("%s failed: %v", name, result.Content[0])
	return ""
}

type draftFile struct {
	name    string
	content []byte
}

func writeDraftFiles(t *testing.T, files []draftFile) []string {
	t.Helper()
	dir := t.TempDir()
	var paths []string
	for _, file := range files {
		path := filepath.Join(dir, file.name)
		if err := os.WriteFile(path, file.content, 0600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	return paths
}

type listedFile struct {
	Filename    string `json:"filename"`
	DecodedSize int    `json:"decodedSize"`
	SHA256      string `json:"sha256"`
}

// listing is what list_attachments must report for files in a draft.
func listing(files []draftFile) []listedFile {
	var listed []listedFile
	for _, file := range files {
		sum := sha256.Sum256(file.content)
		listed = append(listed, listedFile{file.name, len(file.content), hex.EncodeToString(sum[:])})
	}
	return listed
}

type reopenedDraft struct {
	from, to string
	files    []listedFile
}

// reopenDraft reads the only message in Drafts back over synthetic IMAP.
func reopenDraft(t *testing.T, session *mcp.ClientSession) reopenedDraft {
	t.Helper()
	var found struct {
		Results []struct {
			ID string `json:"id"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(call(t, session, "search_mail", map[string]any{"mailbox": "Drafts"})), &found); err != nil || len(found.Results) != 1 {
		t.Fatalf("Drafts holds %d messages, want one", len(found.Results))
	}
	var message struct {
		Headers struct {
			From string `json:"from"`
			To   string `json:"to"`
		} `json:"headers"`
	}
	if err := json.Unmarshal([]byte(call(t, session, "get_message", map[string]any{"messageId": found.Results[0].ID})), &message); err != nil {
		t.Fatal(err)
	}
	var listed struct {
		Attachments []listedFile `json:"attachments"`
	}
	if err := json.Unmarshal([]byte(call(t, session, "list_attachments", map[string]any{"messageId": found.Results[0].ID, "draftFingerprints": true})), &listed); err != nil {
		t.Fatal(err)
	}
	return reopenedDraft{message.Headers.From, message.Headers.To, listed.Attachments}
}

func TestUploadCLI(t *testing.T) {
	report := bytes.Repeat([]byte{0, 1, 2, 0xfe}, (15<<20)/4)
	copy(report, "%PDF-1.4\n% synthetic report\n")
	files := []draftFile{
		{"report.pdf", report},
		{"notes.txt", bytes.Repeat([]byte("synthetic notes line\n"), 900)},
		{"photo.jpg", append([]byte{0xff, 0xd8, 0xff, 0xe0}, bytes.Repeat([]byte("synthetic photo "), 1500)...)},
		{"index.txt", []byte("synthetic index\n")},
	}
	write := func(t *testing.T, dir, name string, content []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("stage four files into a draft", func(t *testing.T) {
		c := newUploadCroton(t)
		store := &memoryKeychain{items: map[string][]byte{}}
		c.pair(t, store)
		args := append([]string{"--destination", c.destination}, writeDraftFiles(t, files)...)
		open := func() (keychain, error) { return store, nil }

		var stdout bytes.Buffer
		if err := runUpload(t.Context(), "upload", args, &stdout, c.client, open); err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`^[A-Za-z0-9_-]{22}\n$`).MatchString(stdout.String()) {
			t.Fatalf("stdout = %q, want only the handle", stdout.String())
		}
		id := strings.TrimSuffix(stdout.String(), "\n")

		// The one slot holds the batch until create_draft takes it.
		var busy bytes.Buffer
		if err := runUpload(t.Context(), "upload", args, &busy, c.client, open); err == nil || !strings.Contains(err.Error(), "another upload is waiting") || busy.Len() != 0 {
			t.Fatalf("second upload: %v, stdout %q", err, busy.String())
		}

		session := c.session(t)
		to := []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test"}
		if result := call(t, session, "create_draft", map[string]any{"to": to, "subject": "Synthetic files", "text": "Four synthetic files.", "uploadId": id}); result != `{"outcome":"accepted"}` {
			t.Fatalf("create_draft = %s", result)
		}

		if draft := reopenDraft(t, session); draft.to != strings.Join(to, ", ") || !slices.Equal(draft.files, listing(files)) {
			t.Fatalf("reopened draft has To %q and files %v, want all four addresses and the staged files in order", draft.to, draft.files)
		}
	})

	// seeded pairs a fakeCroton whose destination is served by handler.
	seeded := func(t *testing.T, handler http.HandlerFunc) (*fakeCroton, *memoryKeychain) {
		t.Helper()
		f := newFakeCroton(t)
		destination := httptest.NewTLSServer(handler)
		t.Cleanup(destination.Close)
		f.destination = destination.URL + "/base" + uploadPath
		f.refresh["refresh.test-0"] = "client-test-0"
		pairing, _ := json.Marshal(uploadPairing{Issuer: f.issuer, Destination: f.destination, ClientID: "client-test-0", Refresh: "refresh.test-0"})
		f.client = &http.Client{Transport: f.client.Transport, Timeout: uploadClient.Timeout, CheckRedirect: uploadClient.CheckRedirect}
		return f, &memoryKeychain{items: map[string][]byte{f.destination: pairing}}
	}

	t.Run("refuse redirects", func(t *testing.T) {
		var diverted atomic.Int32
		elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { diverted.Add(1) }))
		t.Cleanup(elsewhere.Close)
		f, store := seeded(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+"/base"+uploadPath, http.StatusTemporaryRedirect)
		})
		path := write(t, t.TempDir(), files[1].name, files[1].content)
		var stdout bytes.Buffer
		err := runUpload(t.Context(), "upload", []string{"--destination", f.destination, path}, &stdout, f.client, func() (keychain, error) { return store, nil })
		if err == nil || err.Error() != "upload refused" || stdout.Len() != 0 {
			t.Fatalf("redirect: %v, stdout %q", err, stdout.String())
		}
		if diverted.Load() != 0 {
			t.Fatal("the upload followed a redirect")
		}
	})

	t.Run("refuse a selection before the Keychain or network", func(t *testing.T) {
		f, _ := seeded(t, func(http.ResponseWriter, *http.Request) { t.Error("refused selection reached the destination") })
		dir := t.TempDir()
		small := write(t, dir, "small.txt", []byte("synthetic"))
		half := bytes.Repeat([]byte("x"), owneroauth.MaxUploadBytes/2)
		fifo := filepath.Join(dir, "pipe.txt")
		if err := syscall.Mkfifo(fifo, 0600); err != nil {
			t.Fatal(err)
		}
		for name, files := range map[string][]string{
			"none":         nil,
			"eleven files": slices.Repeat([]string{small}, 11),
			"a directory":  {dir},
			"a FIFO":       {fifo},
			"missing":      {filepath.Join(dir, "missing.txt")},
			"empty":        {write(t, dir, "empty.txt", nil)},
			"over budget":  {write(t, dir, "one.bin", half), write(t, dir, "two.bin", append(half, 'x'))},
			"bad filename": {write(t, dir, "bad name.txt", []byte("synthetic"))},
			"hidden file":  {write(t, dir, ".hidden", []byte("synthetic"))},
		} {
			var stdout bytes.Buffer
			err := runUpload(t.Context(), "upload", append([]string{"--destination", f.destination}, files...), &stdout, f.client, func() (keychain, error) {
				t.Fatalf("%s opened the Keychain", name)
				return nil, nil
			})
			if !errors.Is(err, errUploadFiles) || stdout.Len() != 0 || strings.Contains(err.Error(), dir) {
				t.Fatalf("%s: %v, stdout %q", name, err, stdout.String())
			}
		}
		if f.requests.Load() != 0 {
			t.Fatal("a refused selection reached the issuer")
		}
	})

	t.Run("selection at both limits", func(t *testing.T) {
		dir := t.TempDir()
		paths := []string{write(t, dir, "large.bin", make([]byte, owneroauth.MaxUploadBytes-9))}
		for i := 1; i < 10; i++ {
			paths = append(paths, write(t, dir, fmt.Sprintf("small%d.bin", i), []byte{byte(i)}))
		}
		names, contents, err := readUploadFiles(paths)
		if err != nil || len(names) != 10 || len(contents) != 10 {
			t.Fatalf("ten files with exactly 18,000,000 bytes: %v", err)
		}
		if len(contents[0]) != owneroauth.MaxUploadBytes-9 {
			t.Fatalf("large file size = %d", len(contents[0]))
		}
		for i := 1; i < 10; i++ {
			if names[i] != filepath.Base(paths[i]) || !bytes.Equal(contents[i], []byte{byte(i)}) {
				t.Fatalf("small file %d did not preserve name and bytes", i)
			}
		}
	})
}
