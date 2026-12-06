package owneroauth

import (
	"bytes"
	"errors"
	"net/http"
	"net/url"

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
// the client holds a pending registration.
func (a *Authority) refuseMalformed(q url.Values) {
	if a.settings.Audit == nil {
		return
	}

	event := AuditEvent{Event: "oauth_authorize", Outcome: "rejected", Reason: "request"}
	if ids := q["client_id"]; len(ids) == 1 {
		a.mu.Lock()
		a.lane.Lock()
		a.openWindow()
		a.pruneUnattended()
		client, ok := a.window.clients[ids[0]]
		if u := a.unattended[ids[0]]; u != nil {
			client, ok = u.registration, true
		}
		a.lane.Unlock()
		a.mu.Unlock()
		if ok {
			event.ClientID, event.ClientName = ids[0], client.Name
			if redirects := q["redirect_uri"]; len(redirects) == 1 {
				event.Redirect = redirects[0]
			}
		}
	}
	a.audit(event)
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

// auditToken records one token request's outcome. A refusal names the first
// paired client among the form's single client_id and the Basic header's, and
// the stored grant's redirect once the code, client and verifier matched.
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

	var candidates []string
	if ids := form["client_id"]; len(ids) == 1 {
		candidates = append(candidates, ids[0])
	}
	if user, _, ok := r.BasicAuth(); ok {
		if id, err := url.QueryUnescape(user); err == nil {
			candidates = append(candidates, id)
		}
	}
	event := AuditEvent{Event: "oauth_token_refused", Reason: tokenError(err)}
	for _, id := range candidates {
		if name, paired := a.pairedName(id); paired {
			event.ClientID, event.ClientName, event.Redirect = id, name, pair.redirect
			break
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
