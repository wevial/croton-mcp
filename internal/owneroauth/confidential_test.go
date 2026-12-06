//go:build linux || darwin

package owneroauth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

type registeredClient struct {
	ID      string          `json:"client_id"`
	Method  string          `json:"token_endpoint_auth_method"`
	Secret  string          `json:"client_secret"`
	Expires json.RawMessage `json:"client_secret_expires_at"`
}

func registerHTTP(t *testing.T, a *Authority, metadata map[string]any) registeredClient {
	t.Helper()
	metadata["redirect_uris"] = []string{nativeRedirect}
	metadata["grant_types"] = []string{"authorization_code", "refresh_token"}
	body, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, issuer+"/register", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)

	var c registeredClient
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &c) != nil || c.ID == "" {
		t.Fatalf("registration status = %d", w.Code)
	}
	return c
}

// pairHTTPClient registers over HTTP during a fresh window and collects an approved code.
func pairHTTPClient(t *testing.T, a *Authority, metadata map[string]any) (registeredClient, string, *authorization) {
	t.Helper()
	link := startWindow(t, a)
	owner, err := a.claim(link.Fragment)
	if err != nil {
		t.Fatal(err)
	}
	c := registerHTTP(t, a, metadata)
	req, err := a.authorize(authorizationQuery(c.ID, nativeRedirect))
	if err != nil {
		t.Fatal(err)
	}
	details, err := a.signin(owner, req.browser, req.requestID)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.approve(t.Context(), req.requestID, details.Code, false); err != nil {
		t.Fatal(err)
	}
	return c, collectGrant(t, a, owner, req), req
}

// postClientToken sends form to the token endpoint, presenting secret by
// method. The method "unnamed" sends neither credentials nor client_id.
func postClientToken(a *Authority, form url.Values, method, client, secret string) *httptest.ResponseRecorder {
	form = maps.Clone(form)
	switch method {
	case "unnamed":
		form.Del("client_id")
	case "client_secret_post":
		form.Set("client_secret", secret)
	case "client_secret_basic":
		form.Del("client_id")
		return PostToken(withBasic(a, client, secret), form)
	}
	return PostToken(a, form)
}

// withBasic adds RFC 6749 HTTP Basic client credentials to each request.
func withBasic(a *Authority, client, secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.SetBasicAuth(url.QueryEscape(client), url.QueryEscape(secret))
		a.ServeHTTP(w, r)
	})
}

func requireInvalidRequest(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusBadRequest || strings.TrimSpace(w.Body.String()) != `{"error":"invalid_request"}` {
		t.Fatalf("expected invalid_request (HTTP %d)", w.Code)
	}
}

func requireClientDenial(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusUnauthorized || strings.TrimSpace(w.Body.String()) != `{"error":"invalid_client"}` {
		t.Fatalf("expected invalid_client (HTTP %d)", w.Code)
	}
}

// requireNoSecret scans the store for the secret and its base64 encodings.
func requireNoSecret(t *testing.T, dir, secret string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "oauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{secret, base64.StdEncoding.EncodeToString([]byte(secret)), base64.RawURLEncoding.EncodeToString([]byte(secret))} {
		if bytes.Contains(raw, []byte(form)) {
			t.Fatal("store holds a plaintext secret")
		}
	}
}

func TestConfidentialClientRegistration(t *testing.T) {
	for _, tc := range []struct{ name, method, want string }{
		{"post", "client_secret_post", "client_secret_post"},
		{"basic", "client_secret_basic", "client_secret_basic"},
		{"omitted", "", "client_secret_basic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := privateDir(t)
			a := openTest(t, dir, Defaults())
			metadata := map[string]any{"client_name": "confidential.test"}
			if tc.method != "" {
				metadata["token_endpoint_auth_method"] = tc.method
			}
			// The pending registration keeps only the secret's SHA-256.
			startWindow(t, a)
			pending := registerHTTP(t, a, maps.Clone(metadata))
			if stored := a.window.clients[pending.ID]; stored.Auth != tc.want || !bytes.Equal(stored.Secret, digest(pending.Secret)) {
				t.Fatal("registration state does not hold the secret's digest")
			}

			c, code, req := pairHTTPClient(t, a, metadata)
			if c.Method != tc.want || len(c.Secret) < 43 || string(c.Expires) != "0" {
				t.Fatalf("registered %q with secret length %d, expiry %s", c.Method, len(c.Secret), c.Expires)
			}
			var g grant
			if err := a.db.View(func(tx *bolt.Tx) error {
				return json.Unmarshal(tx.Bucket([]byte("codes")).Get(digest(code)), &g)
			}); err != nil || g.Auth != tc.want || !bytes.Equal(g.Secret, digest(c.Secret)) {
				t.Fatal("code grant does not hold the secret's digest")
			}
			requireNoSecret(t, dir, c.Secret)

			IssuedPair(t, postClientToken(a, codeForm(code, req), c.Method, c.ID, c.Secret))
			var family refreshFamily
			if err := a.db.View(func(tx *bolt.Tx) error {
				return json.Unmarshal(tx.Bucket([]byte("families")).Bucket(digest(c.ID)).Get([]byte("current")), &family)
			}); err != nil || family.Auth != tc.want || !bytes.Equal(family.Secret, digest(c.Secret)) {
				t.Fatal("refresh family does not hold the secret's digest")
			}
			requireNoSecret(t, dir, c.Secret)
		})
	}

	a := openTest(t, privateDir(t), Defaults())
	startWindow(t, a)
	if c := registerHTTP(t, a, map[string]any{"token_endpoint_auth_method": "none"}); c.Method != "none" || c.Secret != "" || c.Expires != nil {
		t.Fatal("public client received a secret")
	}
	empty := httptest.NewRequest(http.MethodPost, issuer+"/register", strings.NewReader(`{"redirect_uris":["`+nativeRedirect+`"],"token_endpoint_auth_method":""}`))
	empty.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, empty)
	requireInvalidRequest(t, w)
	for _, method := range []string{"private_key_jwt", "client_secret_jwt"} {
		if _, err := a.register(&registration{Auth: method, Redirects: []string{nativeRedirect}}); err != errInvalid {
			t.Fatalf("accepted %s", method)
		}
	}

	w = httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, issuer+"/.well-known/oauth-authorization-server", nil))
	var metadata struct {
		Methods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if json.Unmarshal(w.Body.Bytes(), &metadata) != nil || !slices.Equal(metadata.Methods, []string{"none", "client_secret_post", "client_secret_basic"}) {
		t.Fatal("metadata lists the wrong auth methods")
	}
}

func TestConfidentialClientFlow(t *testing.T) {
	other := map[string]string{"client_secret_post": "client_secret_basic", "client_secret_basic": "client_secret_post"}
	for _, method := range []string{"client_secret_post", "client_secret_basic"} {
		t.Run(method, func(t *testing.T) {
			a := openTest(t, privateDir(t), Defaults())

			// PKCE S256 binds a confidential client's authorization as it does a public one's.
			startWindow(t, a)
			c := registerHTTP(t, a, map[string]any{"token_endpoint_auth_method": method})
			q := authorizationQuery(c.ID, nativeRedirect)
			q.Del("code_challenge")
			q.Del("code_challenge_method")
			if _, err := a.authorize(q); err != errInvalid {
				t.Fatal("authorized without a PKCE challenge")
			}
			q = authorizationQuery(c.ID, nativeRedirect)
			q.Set("code_challenge_method", "plain")
			if _, err := a.authorize(q); err != errInvalid {
				t.Fatal("authorized with a plain challenge")
			}

			c, code, req := pairHTTPClient(t, a, map[string]any{"token_endpoint_auth_method": method})
			form := codeForm(code, req)
			bad := []struct{ method, secret string }{
				{method, "wrong-" + c.Secret},
				{method, ""},
				{"", ""},
				{"unnamed", ""},
				{other[method], c.Secret},
			}
			for _, bad := range bad {
				requireClientDenial(t, postClientToken(a, form, bad.method, c.ID, bad.secret))
			}
			pair := IssuedPair(t, postClientToken(a, form, method, c.ID, c.Secret))
			if bearer, ok := a.Access(pair.Access); !ok || bearer.Client != c.ID {
				t.Fatal("issued bearer did not verify")
			}

			refresh := refreshForm(c.ID, pair.Refresh)
			for _, bad := range bad {
				requireClientDenial(t, postClientToken(a, refresh, bad.method, c.ID, bad.secret))
			}
			if _, ok := a.Access(pair.Access); !ok {
				t.Fatal("a refused refresh revoked the bearer")
			}
			next := IssuedPair(t, postClientToken(a, refresh, method, c.ID, c.Secret))
			if _, ok := a.Access(next.Access); !ok {
				t.Fatal("rotated bearer did not verify")
			}
			requireClientDenial(t, postClientToken(a, refreshForm(c.ID, next.Refresh), method, c.ID, "wrong-"+c.Secret))
			IssuedPair(t, postClientToken(a, refreshForm(c.ID, next.Refresh), method, c.ID, c.Secret))
		})
	}

	t.Run("basic with empty form fields", func(t *testing.T) {
		a := openTest(t, privateDir(t), Defaults())
		c, code, req := pairHTTPClient(t, a, map[string]any{"token_endpoint_auth_method": "client_secret_basic"})
		basic := withBasic(a, c.ID, c.Secret)
		form := codeForm(code, req)
		// A populated field still conflicts with Basic.
		for key, value := range map[string]string{"client_secret": c.Secret, "client_id": "other.test"} {
			conflict := maps.Clone(form)
			conflict.Set(key, value)
			requireInvalidRequest(t, PostToken(basic, conflict))
		}
		form.Set("client_id", "")
		form.Set("client_secret", "")
		pair := IssuedPair(t, PostToken(basic, form))
		refresh := refreshForm("", pair.Refresh)
		refresh.Set("client_secret", "")
		IssuedPair(t, PostToken(basic, refresh))
	})

	t.Run("none", func(t *testing.T) {
		a := openTest(t, privateDir(t), Defaults())
		c, code, req := pairHTTPClient(t, a, map[string]any{"token_endpoint_auth_method": "none"})
		if c.Secret != "" {
			t.Fatal("public client received a secret")
		}
		// A public client that names no client is refused as before.
		requireGrantDenial(t, postClientToken(a, codeForm(code, req), "unnamed", c.ID, ""))
		pair := IssuedPair(t, PostToken(a, codeForm(code, req)))
		requireGrantDenial(t, postClientToken(a, refreshForm(c.ID, pair.Refresh), "unnamed", c.ID, ""))
		pair = IssuedPair(t, PostToken(a, refreshForm(c.ID, pair.Refresh)))

		// A Basic probe with an empty password is refused as before, live
		// grant or not.
		probe := withBasic(a, c.ID, "")
		requireInvalidRequest(t, PostToken(probe, codeForm(code, req)))
		requireInvalidRequest(t, PostToken(probe, refreshForm(c.ID, pair.Refresh)))
		if err := unpair(a.db, c.ID); err != nil {
			t.Fatal(err)
		}
		requireInvalidRequest(t, PostToken(probe, refreshForm(c.ID, pair.Refresh)))
	})
}
