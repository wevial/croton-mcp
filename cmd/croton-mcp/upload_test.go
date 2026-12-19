//go:build linux || darwin

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
