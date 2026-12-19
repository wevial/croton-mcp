//go:build linux || darwin

package owneroauth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	bolt "go.etcd.io/bbolt"
)

// PostToken sends a form through the supplied token endpoint handler.
func PostToken(handler http.Handler, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

// IssuedPair checks the token response and returns the decoded pair.
func IssuedPair(t *testing.T, w *httptest.ResponseRecorder) tokenPair {
	t.Helper()

	var p tokenPair
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &p) != nil || p.Type != "Bearer" || p.ExpiresIn != 600 || p.Access == "" || p.Refresh == "" || p.Access == p.Refresh {
		t.Fatalf("incomplete token pair (HTTP %d)", w.Code)
	}
	return p
}

func approvedPair(t *testing.T, a *Authority) (string, tokenPair) {
	t.Helper()
	code, r := approvedGrant(t, a, "authorization_code", "refresh_token")
	return r.Client, IssuedPair(t, PostToken(a, codeForm(code, r)))
}

// OpenFixture opens an authority for the issuer origin with fresh state.
func OpenFixture(t *testing.T, settings Settings) *Authority {
	t.Helper()
	return openTest(t, privateDir(t), settings)
}

// PregroupFixture stores what an approval for scopes left before mail groups:
// an unredeemed code, returned as its exchange form, and, for another client,
// an access token with its refresh family. Nil scopes store records from
// before scope support.
func PregroupFixture(t *testing.T, a *Authority, scopes []string) (url.Values, string, tokenPair) {
	t.Helper()
	code, req := approvedGrant(t, a, "authorization_code", "refresh_token")
	client, pair := secret(), tokenPair{Access: secret(), Refresh: secret()}
	expires := a.settings.Now().Add(time.Hour)
	record := func(fields map[string]any) map[string]any {
		delete(fields, "Grouped")
		delete(fields, "Scopes")
		if scopes != nil {
			fields["Scopes"] = scopes
		}
		return fields
	}
	err := a.db.Update(func(tx *bolt.Tx) error {
		codes := tx.Bucket([]byte("codes"))
		var stored map[string]any
		if json.Unmarshal(codes.Get(digest(code)), &stored) != nil {
			return errState
		}
		if err := putRecord(codes, digest(code), record(stored)); err != nil {
			return err
		}
		if err := put(tx, "access", pair.Access, record(map[string]any{"Client": client, "Resource": issuer + "/mcp", "Expires": expires})); err != nil {
			return err
		}
		family, err := tx.Bucket([]byte("families")).CreateBucket(digest(client))
		if err != nil {
			return err
		}
		if err := putRecord(family, []byte("current"), record(map[string]any{
			"Resource": issuer + "/mcp", "Access": digest(pair.Access), "Refresh": digest(pair.Refresh), "Expires": expires,
		})); err != nil {
			return err
		}
		return recordClient(tx, client, "pregroup.test")
	})
	if err != nil {
		t.Fatal(err)
	}
	return codeForm(code, req), client, pair
}

// PairedRefreshFixture exchanges an approved code at the token endpoint with the pairing window closed.
func PairedRefreshFixture(t *testing.T, settings Settings) (*Authority, string, tokenPair) {
	t.Helper()
	a := openTest(t, privateDir(t), settings)
	client, pair := approvedPair(t, a)
	return a, client, pair
}

func refreshForm(client, token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {token}, "resource": {issuer + "/mcp"}}
}

func requireGrantDenial(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusBadRequest || strings.TrimSpace(w.Body.String()) != `{"error":"invalid_grant"}` {
		t.Fatalf("expected sanitized invalid_grant (HTTP %d)", w.Code)
	}
}

func TestOwnerOAuthRefreshRegistration(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			origin := scheme + "://127.0.0.1:8787"
			a, err := Open(privateDir(t), origin, Defaults())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { a.Close() })

			w := httptest.NewRecorder()
			a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, origin+"/.well-known/oauth-authorization-server", nil))
			var metadata struct {
				Grants []string `json:"grant_types_supported"`
			}
			supported := []string{"authorization_code"}
			if scheme == "https" {
				supported = append(supported, "refresh_token")
			}
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &metadata) != nil || !slices.Equal(metadata.Grants, supported) {
				t.Fatal("discovery returned incorrect grant types")
			}

			a.start()
			for _, grants := range [][]string{nil, {"authorization_code"}, {"refresh_token", "authorization_code"}} {
				payload := map[string]any{"redirect_uris": []string{nativeRedirect}, "token_endpoint_auth_method": "none"}
				want := []string{"authorization_code"}
				if grants != nil {
					payload["grant_types"] = grants
					want = grants
				}
				data, err := json.Marshal(payload)
				if err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequest(http.MethodPost, origin+"/register", bytes.NewReader(data))
				r.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				a.ServeHTTP(w, r)

				if scheme == "http" && slices.Contains(grants, "refresh_token") {
					if w.Code != http.StatusBadRequest {
						t.Fatal("HTTP issuer accepted refresh registration")
					}
					continue
				}

				var registered struct {
					Client string   `json:"client_id"`
					Grants []string `json:"grant_types"`
				}
				if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &registered) != nil || !slices.Equal(registered.Grants, want) {
					t.Fatalf("unexpected registration for grant types %v", grants)
				}
				query := authorizationQuery(registered.Client, nativeRedirect)
				query.Set("resource", origin+"/mcp")
				req, err := a.authorize(query)
				if err != nil || req.Refresh != slices.Contains(grants, "refresh_token") {
					t.Fatal("grant did not inherit registered refresh permission")
				}
			}
		})
	}
}

func TestOwnerOAuthRefreshHTTP(t *testing.T) {
	const origin = "http://127.0.0.1:8787"
	a, err := Open(privateDir(t), origin, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })

	// Earlier versions could persist both refresh-enabled codes and families for HTTP.
	const code, client, token = "code.test", "client.test", "refresh.test"
	query := authorizationQuery(client, nativeRedirect)
	g := grant{
		Client: client, Redirect: nativeRedirect, Resource: origin + "/mcp",
		Challenge: query.Get("code_challenge"), Refresh: true, Expires: time.Now().Add(time.Minute),
	}
	err = a.db.Update(func(tx *bolt.Tx) error {
		if err := put(tx, "codes", code, g); err != nil {
			return err
		}
		family, err := tx.Bucket([]byte("families")).CreateBucket(digest("previous.test"))
		if err != nil {
			return err
		}
		return putRecord(family, []byte("current"), refreshFamily{
			Resource: g.Resource, Access: digest("access.test"), Refresh: digest(token), Expires: g.Expires,
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	post := func(form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, origin+"/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	w := post(codeForm(code, &authorization{grant: g}))
	var issued tokenPair
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &issued) != nil || issued.Refresh != "" {
		t.Fatal("HTTP code exchange must issue only an access token")
	}
	if bearer, ok := a.Access(issued.Access); !ok || bearer.Client != client {
		t.Fatal("issued bearer did not verify for the client")
	}

	form := refreshForm("previous.test", token)
	form.Set("resource", g.Resource)
	requireGrantDenial(t, post(form))
}

func TestOwnerOAuthRefreshRequiresTLS(t *testing.T) {
	a := openTest(t, privateDir(t), Defaults())
	code, req := approvedGrant(t, a, "authorization_code", "refresh_token")
	form := codeForm(code, req)

	r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	r.Host = "127.0.0.1:8787"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)

	requireGrantDenial(t, w)
	IssuedPair(t, PostToken(a, form))
}

func TestOwnerOAuthRefreshReuse(t *testing.T) {
	t.Setenv("CROTON_REFRESH_IDLE_TIMEOUT", "720h")

	for _, scenario := range []string{"simultaneous", "after restart"} {
		t.Run(scenario, func(t *testing.T) {
			settings := Defaults()
			now := time.Unix(1700000000, 0)
			settings.Now = func() time.Time { return now }
			dir := privateDir(t)
			a := openTest(t, dir, settings)

			client, first := approvedPair(t, a)
			form := refreshForm(client, first.Refresh)
			var current tokenPair
			if scenario == "after restart" {
				now = now.Add(29 * 24 * time.Hour)
				second := IssuedPair(t, PostToken(a, form))
				now = now.Add(2 * 24 * time.Hour)
				current = IssuedPair(t, PostToken(a, refreshForm(client, second.Refresh)))
				a = reopenTest(t, a, dir, settings)
				if bearer, ok := a.Access(current.Access); !ok || bearer.Client != client {
					t.Fatal("lost current access before replay")
				}
			}
			// Approval also exercises cleanup beyond the first token's idle deadline.
			otherClient, other := approvedPair(t, a)

			if scenario == "simultaneous" {
				start := make(chan struct{})
				results := make(chan *httptest.ResponseRecorder, 2)
				for range 2 {
					go func() {
						<-start
						results <- PostToken(a, form)
					}()
				}
				close(start)
				winner, loser := <-results, <-results
				if winner.Code != http.StatusOK {
					winner, loser = loser, winner
				}
				current = IssuedPair(t, winner)
				requireGrantDenial(t, loser)
			} else {
				requireGrantDenial(t, PostToken(a, form))
			}

			a = reopenTest(t, a, dir, settings)
			_, firstValid := a.Access(first.Access)
			_, currentValid := a.Access(current.Access)
			if firstValid || currentValid {
				t.Fatal("access survived family revocation")
			}
			requireGrantDenial(t, PostToken(a, refreshForm(client, current.Refresh)))
			if bearer, ok := a.Access(other.Access); !ok || bearer.Client != otherClient {
				t.Fatal("replay revoked a different grant")
			}
			IssuedPair(t, PostToken(a, refreshForm(otherClient, other.Refresh)))

			if err := a.db.View(func(tx *bolt.Tx) error {
				if tx.Bucket([]byte("families")).Bucket(digest(client)) != nil {
					t.Fatal("retained revoked family's history")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOwnerOAuthRefreshTransaction(t *testing.T) {
	dir := privateDir(t)
	a := openTest(t, dir, Defaults())
	client, first := approvedPair(t, a)
	current := IssuedPair(t, PostToken(a, refreshForm(client, first.Refresh)))

	// Pin old pages so the size limit eventually fails a commit with both tokens staged.
	pin, err := a.db.Begin(false)
	if err != nil {
		t.Fatal(err)
	}
	a.db.MaxSize = 1
	var w *httptest.ResponseRecorder
	for range 100 {
		w = PostToken(a, refreshForm(client, current.Refresh))
		if w.Code != http.StatusOK {
			break
		}
		current = IssuedPair(t, w)
	}
	if err := pin.Rollback(); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusInternalServerError || strings.TrimSpace(w.Body.String()) != `{"error":"server_error"}` {
		t.Fatalf("failed commit response (HTTP %d)", w.Code)
	}
	a = reopenTest(t, a, dir, Defaults())
	if bearer, ok := a.Access(current.Access); !ok || bearer.Client != client {
		t.Fatal("failed exchange consumed original access")
	}
	if err := a.db.View(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte("access")).Stats().KeyN != 1 {
			t.Fatal("orphaned access after rollback")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	replacement := IssuedPair(t, PostToken(a, refreshForm(client, current.Refresh)))
	if bearer, ok := a.Access(replacement.Access); !ok || bearer.Client != client {
		t.Fatal("retried exchange issued unusable access")
	}

	raw, err := os.ReadFile(filepath.Join(dir, "oauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{first.Access, first.Refresh, current.Access, current.Refresh, replacement.Access, replacement.Refresh} {
		if bytes.Contains(raw, []byte(token)) {
			t.Fatal("database contained a plaintext token")
		}
	}

	requireGrantDenial(t, PostToken(a, refreshForm(client, first.Refresh)))
	if _, ok := a.Access(replacement.Access); ok {
		t.Fatal("reuse marker failed to revoke retried exchange")
	}
	requireGrantDenial(t, PostToken(a, refreshForm(client, replacement.Refresh)))
}

// PairFixture approves and exchanges a refresh-enabled grant for scope.
func PairFixture(t *testing.T, a *Authority, scope string) (string, tokenPair) {
	t.Helper()
	a.start()
	query := authorizationQuery(registerClient(t, a, registration{Redirects: []string{nativeRedirect}, Grants: []string{"authorization_code", "refresh_token"}}), nativeRedirect)
	query.Set("scope", scope)
	req, err := a.authorize(query)
	if err != nil {
		t.Fatal(err)
	}
	details, owner, err := a.signin(req.browser, req.requestID)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.approve(t.Context(), "", details.Code, []string{details.Listing}, false); err != nil {
		t.Fatal(err)
	}
	return req.Client, IssuedPair(t, PostToken(a, codeForm(collectGrant(t, a, owner, req), req)))
}

func requireScope(t *testing.T, a *Authority, pair tokenPair, want string) {
	t.Helper()
	bearer, ok := a.Access(pair.Access)
	if pair.Scope != want || !ok || strings.Join(bearer.Scopes, " ") != want {
		t.Fatalf("issued %q, bearer has %v, want %q", pair.Scope, bearer.Scopes, want)
	}
}

// rotate refreshes without scope and checks that both tokens were replaced.
func rotate(t *testing.T, a *Authority, client string, old tokenPair, want string) tokenPair {
	t.Helper()
	pair := IssuedPair(t, PostToken(a, refreshForm(client, old.Refresh)))
	if pair.Access == old.Access || pair.Refresh == old.Refresh {
		t.Fatal("incomplete rotation")
	}
	if _, ok := a.Access(old.Access); ok {
		t.Fatal("previous access survived rotation")
	}
	requireScope(t, a, pair, want)
	return pair
}

// requireInvalidScope checks the refusal kept the current bearer record. A
// later rotation of the same refresh token proves it was not consumed.
func requireInvalidScope(t *testing.T, a *Authority, client string, pair tokenPair, scope string) {
	t.Helper()
	form := refreshForm(client, pair.Refresh)
	form.Set("scope", scope)
	if w := PostToken(a, form); w.Code != http.StatusBadRequest || strings.TrimSpace(w.Body.String()) != `{"error":"invalid_scope"}` {
		t.Fatalf("scope %q: expected invalid_scope (HTTP %d)", scope, w.Code)
	}
	if err := a.db.View(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte("access")).Get(digest(pair.Access)) == nil {
			t.Fatalf("scope %q consumed the current access", scope)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshFamilyScope(t *testing.T) {
	on, off := Defaults(), Defaults()
	on.SetWrites(bridge.WritesConfig{})
	dir := privateDir(t)
	a := openTest(t, dir, on)
	client, pair := PairFixture(t, a, "mail.read mail.organize")
	writer, organized := PairFixture(t, a, ScopeOrganize)
	replayed, first := PairFixture(t, a, "mail.read mail.organize")
	second := rotate(t, a, replayed, first, "mail.read mail.organize")
	requireGrantDenial(t, PostToken(a, refreshForm(replayed, first.Refresh)))
	revoked, current := PairFixture(t, a, "mail.read mail.organize")
	if err := unpair(a.db, revoked); err != nil {
		t.Fatal(err)
	}
	narrowed, explicit := PairFixture(t, a, "mail.read mail.organize")
	legacy, read := PairFixture(t, a, ScopeRead)
	// A family from before scope support lacks the Scopes field.
	if err := a.db.Update(func(tx *bolt.Tx) error {
		return putRecord(tx.Bucket([]byte("families")).Bucket(digest(legacy)), []byte("current"), map[string]any{
			"Resource": issuer + "/mcp", "Access": digest(read.Access), "Refresh": digest(read.Refresh), "Expires": time.Now().Add(time.Hour),
		})
	}); err != nil {
		t.Fatal(err)
	}
	requireEnded := func() {
		t.Helper()
		requireGrantDenial(t, PostToken(a, refreshForm(replayed, second.Refresh)))
		requireGrantDenial(t, PostToken(a, refreshForm(revoked, current.Refresh)))
	}

	// Later refreshes prove that no refusal consumed the presented token.
	requireInvalidScope(t, a, client, pair, ScopeSend)
	requireInvalidScope(t, a, client, pair, "mail.read mail.send")
	if _, ok := a.Access(pair.Access); !ok {
		t.Fatal("refusal revoked the current bearer")
	}

	a = reopenTest(t, a, dir, off)
	requireEnded()
	for _, disabled := range []string{ScopeOrganize, "mail.read mail.organize"} {
		requireInvalidScope(t, a, client, pair, disabled)
		if bearer, ok := a.Access(pair.Access); !ok || !bearer.Scopes.ExactOne(ScopeRead) {
			t.Fatalf("scope %q refusal left the current bearer unable to read", disabled)
		}
	}
	requireGrantDenial(t, PostToken(a, refreshForm(writer, organized.Refresh)))
	requireInvalidScope(t, a, writer, organized, ScopeRead)
	pair = rotate(t, a, client, pair, ScopeRead)
	// An explicit subset narrows the grant even while writes are off.
	form := refreshForm(narrowed, explicit.Refresh)
	form.Set("scope", ScopeRead)
	explicit = IssuedPair(t, PostToken(a, form))
	requireScope(t, a, explicit, ScopeRead)

	a = reopenTest(t, a, dir, on)
	requireEnded()
	requireScope(t, a, pair, ScopeRead)
	pair = rotate(t, a, client, pair, "mail.read mail.organize")
	rotate(t, a, writer, organized, ScopeOrganize)
	explicit = rotate(t, a, narrowed, explicit, ScopeRead)
	requireInvalidScope(t, a, narrowed, explicit, ScopeOrganize)
	for _, write := range []string{ScopeOrganize, ScopeSend, "mail.read mail.organize"} {
		requireInvalidScope(t, a, legacy, read, write)
	}
	read = rotate(t, a, legacy, read, ScopeRead)
	rotate(t, a, legacy, read, ScopeRead)

	// With uploads configured, a mail family still never gains draft.upload
	// or the private upload audience.
	uploads := on
	uploads.Tailnet = Tailnet{Origin: "https://croton.tail.test:8443", CLI: "/nonexistent/tailscale", TailnetID: "Towner.test", Owner: 7}
	a = reopenTest(t, a, dir, uploads)
	for _, scope := range []string{ScopeUpload, "mail.read draft.upload"} {
		requireInvalidScope(t, a, client, pair, scope)
	}
	form = refreshForm(client, pair.Refresh)
	form.Set("resource", uploads.Tailnet.Origin+"/owner/agent-upload")
	requireGrantDenial(t, PostToken(a, form))
	rotate(t, a, client, pair, "mail.read mail.organize")
}
