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
// registration bound is left out, and a redirect is cut to its callback.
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

// callback returns a redirect URI's scheme, host and path. Its user
// information, query and fragment can carry credentials and never reach a
// line, nor does a URI that does not parse or exceeds the registration bound.
func callback(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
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

// auditToken records one token request's outcome. The client is the form's
// or, failing that, the Basic header's, and a refusal names it only when it is
// a paired client. The redirect is the stored grant's once the code matched.
func (a *Authority) auditToken(r *http.Request, form url.Values, pair tokenPair, err error) {
	if a.settings.Audit == nil {
		return
	}

	id := form.Get("client_id")
	if user, _, ok := r.BasicAuth(); ok && id == "" {
		id, _ = url.QueryUnescape(user)
	}
	name, paired := a.pairedName(id)
	event := AuditEvent{Event: "oauth_refresh", ClientID: id, ClientName: name}
	switch {
	case err != nil:
		event = AuditEvent{Event: "oauth_token_refused", Reason: tokenError(err)}
		if paired {
			event.ClientID, event.ClientName, event.Redirect = id, name, pair.redirect
		}
	case form.Get("grant_type") == "authorization_code":
		event.Event, event.Redirect = "oauth_exchange", pair.redirect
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
