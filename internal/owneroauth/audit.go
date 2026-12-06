package owneroauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"authelia.com/provider/oauth2"
	bolt "go.etcd.io/bbolt"
)

// AuditEvent is one OAuth lifecycle audit line. Event, Outcome and Reason are
// fixed codes; the client fields are its ID, self-reported name and redirect.
// No secret, token, code, challenge, verifier or comparison code reaches it.
type AuditEvent struct {
	Event      string `json:"event"`
	Outcome    string `json:"outcome,omitempty"`
	Reason     string `json:"reason,omitempty"`
	ClientID   string `json:"client_id,omitempty"`
	ClientName string `json:"client_name,omitempty"`
	Redirect   string `json:"redirect_uri,omitempty"`
}

// audit records one event when the owner enabled audit. A name past its
// registration bound is left out, and a redirect is cut to its origin.
func (a *Authority) audit(event AuditEvent) {
	if a.settings.Audit == nil {
		return
	}
	if len(event.ClientName) > maxClientNameBytes {
		event.ClientName = ""
	}
	event.Redirect = callback(event.Redirect)
	a.settings.Audit(event)
}

// callback returns a redirect URI's scheme and host. Its user information,
// path, query and fragment can carry credentials and never reach a line, nor
// does a URI that does not parse or exceeds the registration bound.
func callback(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

// refuseMalformed records an authorization refused for a malformed query. It
// names the client, and the redirect, only when the query names each once and
// the client is pending or paired.
func (a *Authority) refuseMalformed(q url.Values) {
	if a.settings.Audit == nil {
		return
	}

	event := AuditEvent{Event: "oauth_authorize", Outcome: "rejected", Reason: "request"}
	if ids := q["client_id"]; len(ids) == 1 {
		if name, known := a.lookupName(ids[0]); known {
			event.ClientID, event.ClientName = ids[0], name
			if redirects := q["redirect_uri"]; len(redirects) == 1 {
				event.Redirect = redirects[0]
			}
		}
	}
	a.audit(event)
}

// knownName returns the name of a client with a pending registration, a
// pending request or a paired record. Caller holds mu and lane, with the
// window, the requests and the unattended lane already pruned.
func (a *Authority) knownName(id string) (string, bool) {
	if client, ok := a.window.clients[id]; ok {
		return client.Name, true
	}
	for _, r := range a.requests {
		if r.Client == id {
			return r.name, true
		}
	}
	if u := a.unattended[id]; u != nil {
		return u.Name, true
	}
	return a.pairedName(id)
}

// pendingClient mirrors, for audit lines alone, a pending registration's name
// and the deadline its window or unattended slot gives it. The mirror is
// guarded by names alone, so an audit lookup never waits for mu, which a mail
// write in flight holds, or for lane.
type pendingClient struct {
	name     string
	expires  time.Time
	terminal bool // registered in the pairing window
}

// notePending mirrors a registration made or kept pending until its deadline,
// dropping expired entries. Caller holds mu and lane.
func (a *Authority) notePending(id string, client pendingClient) {
	if a.settings.Audit == nil {
		return
	}

	a.names.Lock()
	defer a.names.Unlock()
	now := a.settings.Now()
	for other, c := range a.pending {
		if !now.Before(c.expires) {
			delete(a.pending, other)
		}
	}
	a.pending[id] = client
}

// forgetPending drops the mirror of a registration that is no longer pending.
func (a *Authority) forgetPending(id string) {
	a.names.Lock()
	defer a.names.Unlock()
	delete(a.pending, id)
}

// forgetWindow drops the mirror of every registration in a closed pairing
// window, but keeps each client with a live request named until that
// request's deadline. Caller holds mu.
func (a *Authority) forgetWindow() {
	a.names.Lock()
	defer a.names.Unlock()
	for id, c := range a.pending {
		if c.terminal {
			delete(a.pending, id)
		}
	}
	if a.settings.Audit == nil {
		return
	}
	now := a.settings.Now()
	for _, r := range a.requests {
		if now.Before(r.expires) {
			a.pending[r.Client] = pendingClient{name: r.name, expires: r.expires, terminal: true}
		}
	}
}

// lookupName is knownName for a caller holding neither lock, and never waits
// for mu or lane. It reads the pending mirror before the paired record: a
// client is recorded as paired before its mirror entry is dropped, so it is
// found in one or the other.
func (a *Authority) lookupName(id string) (string, bool) {
	if !validClientID(id) {
		return "", false
	}

	a.names.Lock()
	c, pending := a.pending[id]
	a.names.Unlock()
	if pending && a.settings.Now().Before(c.expires) {
		return c.name, true
	}
	return a.pairedName(id)
}

// verifiedRedirect returns, for the audit line of a code exchange refused
// before its grant was read, the grant's redirect once the code, client
// and verifier match. It never changes the refusal.
func (a *Authority) verifiedRedirect(code, client, verifier string, presented credentials) string {
	if a.settings.Audit == nil {
		return ""
	}

	var redirect string
	_ = a.db.View(func(tx *bolt.Tx) error {
		var g grant
		codes := tx.Bucket([]byte("codes"))
		if codes == nil || json.Unmarshal(codes.Get(digest(code)), &g) != nil {
			return nil
		}
		if g.Client == client && presented.authenticate(g.Auth, g.Secret) == nil && oauth2.IsPKCECodeVerifierMatch("S256", g.Challenge, verifier) {
			redirect = g.Redirect
		}
		return nil
	})
	return redirect
}

// pairedName returns the recorded name of a paired client.
func (a *Authority) pairedName(id string) (string, bool) {
	if !validClientID(id) {
		return "", false
	}

	var name []byte
	_ = a.db.View(func(tx *bolt.Tx) error {
		if clients := tx.Bucket([]byte("clients")); clients != nil {
			name = bytes.Clone(clients.Get([]byte(id)))
		}
		return nil
	})
	return string(name), name != nil
}

// auditToken records one token request's outcome. A refusal names the client
// a refresh authenticated, or else the one pending or paired client that the
// form's single client_id and the Basic header name between them. It names
// the stored grant's redirect once the code, client and verifier matched,
// whether or not the client is named.
func (a *Authority) auditToken(r *http.Request, form url.Values, pair tokenPair, err error) {
	if a.settings.Audit == nil {
		return
	}

	if err == nil {
		id := form.Get("client_id")
		name, _ := a.pairedName(id)
		event := AuditEvent{Event: "oauth_refresh", ClientID: id, ClientName: name}
		if form.Get("grant_type") == "authorization_code" {
			event.Event, event.Redirect = "oauth_exchange", pair.redirect
		}
		a.audit(event)
		return
	}

	event := AuditEvent{Event: "oauth_token_refused", Reason: tokenError(err), Redirect: pair.redirect}
	if pair.client != "" {
		event.ClientID = pair.client
		event.ClientName, _ = a.pairedName(pair.client)
		a.audit(event)
		return
	}

	var candidates []string
	if ids := form["client_id"]; len(ids) == 1 {
		candidates = append(candidates, ids[0])
	}
	if user, _, ok := r.BasicAuth(); ok {
		if id, err := url.QueryUnescape(user); err == nil {
			candidates = append(candidates, id)
		}
	}
	known := map[string]string{}
	for _, id := range candidates {
		if name, ok := a.lookupName(id); ok {
			known[id] = name
		}
	}
	// Two different known clients leave the refusal unattributed.
	if len(known) == 1 {
		for id, name := range known {
			event.ClientID, event.ClientName = id, name
		}
	}
	a.audit(event)
}

// tokenError is the error code the token endpoint answers err with.
func tokenError(err error) string {
	var limit *http.MaxBytesError
	switch {
	case errors.Is(err, errState):
		return "server_error"
	case errors.Is(err, errClient):
		return "invalid_client"
	case errors.Is(err, oauth2.ErrInvalidScope):
		return "invalid_scope"
	case errors.Is(err, errDenied):
		return "invalid_grant"
	case errors.As(err, &limit):
		return "too_large"
	default:
		return "invalid_request"
	}
}
