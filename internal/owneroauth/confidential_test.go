//go:build linux || darwin

package owneroauth

import (
	"bytes"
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

// postClientToken sends form to the token endpoint, presenting secret by method.
func postClientToken(a *Authority, form url.Values, method, client, secret string) *httptest.ResponseRecorder {
	form = maps.Clone(form)
	switch method {
	case "client_secret_post":
		form.Set("client_secret", secret)
	case "client_secret_basic":
		form.Del("client_id")
	}
	r := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if method == "client_secret_basic" {
		r.SetBasicAuth(url.QueryEscape(client), url.QueryEscape(secret))
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func requireClientDenial(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusUnauthorized || strings.TrimSpace(w.Body.String()) != `{"error":"invalid_client"}` {
		t.Fatalf("expected invalid_client (HTTP %d)", w.Code)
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
			c, code, req := pairHTTPClient(t, a, metadata)
			if c.Method != tc.want || len(c.Secret) < 43 || string(c.Expires) != "0" {
				t.Fatalf("registered %q with secret length %d, expiry %s", c.Method, len(c.Secret), c.Expires)
			}
			IssuedPair(t, postClientToken(a, codeForm(code, req), c.Method, c.ID, c.Secret))

			// The approved code and the refresh family both carry the client's hash.
			raw, err := os.ReadFile(filepath.Join(dir, "oauth.db"))
			if err != nil || !bytes.Contains(raw, []byte(c.ID)) || bytes.Contains(raw, []byte(c.Secret)) {
				t.Fatal("store holds a plaintext secret")
			}
		})
	}

	a := openTest(t, privateDir(t), Defaults())
	startWindow(t, a)
	if c := registerHTTP(t, a, map[string]any{"token_endpoint_auth_method": "none"}); c.Method != "none" || c.Secret != "" || c.Expires != nil {
		t.Fatal("public client received a secret")
	}
	for _, method := range []string{"private_key_jwt", "client_secret_jwt"} {
		if _, err := a.register(registration{Auth: method, Redirects: []string{nativeRedirect}}); err != errInvalid {
			t.Fatalf("accepted %s", method)
		}
	}

	w := httptest.NewRecorder()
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
			for _, bad := range []struct{ method, secret string }{
				{method, "wrong-" + c.Secret},
				{method, ""},
				{"", ""},
				{other[method], c.Secret},
			} {
				requireClientDenial(t, postClientToken(a, form, bad.method, c.ID, bad.secret))
			}
			pair := IssuedPair(t, postClientToken(a, form, method, c.ID, c.Secret))
			if bearer, ok := a.Access(pair.Access); !ok || bearer.Client != c.ID {
				t.Fatal("issued bearer did not verify")
			}

			refresh := refreshForm(c.ID, pair.Refresh)
			for _, bad := range []struct{ method, secret string }{
				{method, "wrong-" + c.Secret},
				{method, ""},
				{"", ""},
				{other[method], c.Secret},
			} {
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

	t.Run("none", func(t *testing.T) {
		a := openTest(t, privateDir(t), Defaults())
		c, code, req := pairHTTPClient(t, a, map[string]any{"token_endpoint_auth_method": "none"})
		if c.Secret != "" {
			t.Fatal("public client received a secret")
		}
		pair := IssuedPair(t, PostToken(a, codeForm(code, req)))
		IssuedPair(t, PostToken(a, refreshForm(c.ID, pair.Refresh)))
	})
}
