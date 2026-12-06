package owneroauth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	bolt "go.etcd.io/bbolt"
)

const maxClientNameBytes = 256

type registration struct {
	Name        string
	Redirects   []string
	Application string
	Auth        string
	Secret      []byte // SHA-256 of a confidential client's secret
	Grants      []string
	Responses   []string
}

// confidential reports whether a token endpoint auth method needs a client secret.
// The zero value is a public client, as in records from before confidential clients.
func confidential(method string) bool {
	return method == "client_secret_post" || method == "client_secret_basic"
}

func (a *Authority) supportedGrantTypes() oauth2.Arguments {
	if strings.HasPrefix(a.issuer, "https://") {
		return oauth2.Arguments{"authorization_code", "refresh_token"}
	}

	return oauth2.Arguments{"authorization_code"}
}

func (c registration) grantTypes() oauth2.Arguments {
	if c.Grants == nil {
		return oauth2.Arguments{"authorization_code"}
	}

	return c.Grants
}

type authorization struct {
	grant
	state, requestID, browser, comparison string
	owner                                 string // finish proof for an unattended request
}

// The unattended lane has fixed bounds, independent of the terminal settings.
const (
	unattendedLimit    = 8
	unattendedLifetime = 3 * time.Minute
)

// unattended is a registration made without a terminal window while tailnet
// approval is configured. It never takes a terminal window slot.
type unattended struct {
	registration
	expires  time.Time
	request  *authorization
	approved bool // keeps its slot until its browser collects the code or it expires
}

type window struct {
	expires, handoffExpires time.Time
	handoff, owner          string
	clients                 map[string]registration
	requests                map[string]*authorization
	review                  *authorization
}

// Only the approving browser may collect the redirect after the window closes.
type delivery struct {
	grant
	State                  string
	OwnerHash, BrowserHash []byte
}

func matches(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// The IPC server is the sole caller of the window-opening and approval operations.
func (a *Authority) start() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.settings.Now()
	err := a.db.View(func(tx *bolt.Tx) error {
		data := tx.Bucket([]byte("deliveries")).Get(digest(a.issuer))
		if data == nil {
			return nil
		}

		var d delivery
		if json.Unmarshal(data, &d) != nil {
			return errState
		}
		if now.Before(d.Expires) {
			return errDenied
		}
		return nil
	})
	if err != nil {
		return "", err
	}

	a.forgetWindow()
	a.window = window{
		expires:        now.Add(a.settings.PairingWindow),
		handoffExpires: now.Add(a.settings.HandoffLifetime),
		handoff:        secret(),
		clients:        make(map[string]registration),
		requests:       make(map[string]*authorization),
	}
	a.audit(AuditEvent{Event: "oauth_pairing_window"})

	return a.issuer + "/owner/pair#" + a.window.handoff, nil
}

// Caller holds lane. Expired entries free their slots without displacing live ones.
func (a *Authority) pruneUnattended() {
	now := a.settings.Now()
	for id, u := range a.unattended {
		if !now.Before(u.expires) {
			delete(a.unattended, id)
		}
	}
}

// Caller holds mu for the entire transition, including any grant transaction.
func (a *Authority) openWindow() bool {
	if !a.settings.Now().Before(a.window.expires) {
		a.window = window{}
		return false
	}
	return true
}

func (a *Authority) claim(handoff string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.openWindow() || !a.settings.Now().Before(a.window.handoffExpires) || !matches(a.window.handoff, handoff) {
		return "", errDenied
	}

	a.window.handoff = ""
	a.window.owner = secret()
	return a.window.owner, nil
}

func validRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || len(raw) > 2048 || strings.ContainsAny(raw, "#\\") || !oauth2.IsValidRedirectURI(u) {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
	}
	// These names belong to the authorization response.
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || query.Has("code") || query.Has("iss") || query.Has("state") {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())
}

// register keeps only the redirects that pass validRedirect, as RFC 7591
// allows, and refuses the client when none remains.
func (a *Authority) register(c *registration) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lane.Lock()
	defer a.lane.Unlock()

	redirect := c.callback()
	reject := func(reason string, err error) (string, error) {
		a.audit(AuditEvent{Event: "oauth_register", Outcome: "rejected", Reason: reason, ClientName: c.Name, Redirect: redirect})
		return "", err
	}

	terminal := a.openWindow()
	a.pruneUnattended()
	switch {
	case !terminal && a.settings.Tailnet.Origin == "":
		return reject("no_window", errDenied)
	case terminal && len(a.window.clients) >= a.settings.PendingLimit, !terminal && len(a.unattended) >= unattendedLimit:
		return reject("pending_limit", errDenied)
	}
	switch {
	case len(c.Redirects) == 0 || len(c.Redirects) > 8:
		return reject("redirect", errInvalid)
	case len(c.Name) > maxClientNameBytes:
		return reject("client_name", errInvalid)
	case c.Auth != "" && c.Auth != "none" && !confidential(c.Auth):
		return reject("auth_method", errInvalid)
	case c.Application != "" && c.Application != "native" && c.Application != "web":
		return reject("application_type", errInvalid)
	}
	grants := c.grantTypes()
	if !grants.ExactOne("authorization_code") && !grants.Matches(a.supportedGrantTypes()...) {
		return reject("grant_types", errInvalid)
	}
	if c.Responses != nil && !slices.Equal(c.Responses, []string{"code"}) {
		return reject("response_types", errInvalid)
	}
	requested := c.Redirects
	c.Redirects = slices.DeleteFunc(slices.Clone(requested), func(raw string) bool { return !validRedirect(raw) })
	dropped := func(id string) {
		for _, raw := range requested {
			if !validRedirect(raw) {
				a.audit(AuditEvent{Event: "oauth_redirect_dropped", ClientID: id, ClientName: c.Name, Redirect: raw})
			}
		}
	}
	if len(c.Redirects) == 0 {
		_, err := reject("redirect", errInvalid)
		dropped("")
		return "", err
	}

	id := secret()
	if terminal {
		a.window.clients[id] = *c
		a.notePending(id, pendingClient{name: c.Name, expires: a.window.expires, terminal: true})
	} else {
		a.unattended[id] = &unattended{registration: *c, expires: a.settings.Now().Add(unattendedLifetime)}
		a.notePending(id, pendingClient{name: c.Name, expires: a.unattended[id].expires})
	}
	a.audit(AuditEvent{Event: "oauth_register", Outcome: "accepted", ClientID: id, ClientName: c.Name, Redirect: c.callback()})
	dropped(id)
	return id, nil
}

// callback is the redirect an audit line names: the only one registered.
func (c registration) callback() string {
	if len(c.Redirects) != 1 {
		return ""
	}
	return c.Redirects[0]
}

func (client registration) matchesRedirect(raw string) bool {
	if slices.Contains(client.Redirects, raw) {
		return true
	}
	if client.Application == "web" {
		return false
	}

	// Authelia validates native loopback equivalence. Preserve the literal
	// spelling outside the authority too (net/url normalizes e.g. the scheme).
	for _, registered := range client.Redirects {
		native := &oauth2.DefaultClient{Public: true, RedirectURIs: []string{registered}}
		target, err := oauth2.MatchRedirectURIWithClientRedirectURIs(raw, native)
		if err != nil {
			continue
		}

		original, _ := url.Parse(registered)
		if strings.Replace(raw, "://"+target.Host, "://"+original.Host, 1) == registered {
			return true
		}
	}
	return false
}

func (a *Authority) authorize(q url.Values) (*authorization, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lane.Lock()
	defer a.lane.Unlock()

	a.openWindow()
	a.pruneUnattended()
	clientID, raw := q.Get("client_id"), q.Get("redirect_uri")
	client, ok := a.window.clients[clientID]
	u := a.unattended[clientID]
	if u != nil {
		client = u.registration
	}
	// A refusal names the client only when it is pending or paired.
	reject := func(reason string, err error) (*authorization, error) {
		if a.settings.Audit == nil {
			return nil, err
		}
		event := AuditEvent{Event: "oauth_authorize", Outcome: "rejected", Reason: reason}
		if name, known := a.knownName(clientID); known {
			event.ClientID, event.ClientName, event.Redirect = clientID, name, raw
		}
		a.audit(event)
		return nil, err
	}
	switch {
	case ok && a.window.requests[clientID] == nil:
	case u != nil && u.request == nil:
	default:
		return reject("client", errDenied)
	}

	challenge := q.Get("code_challenge")
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(challenge) != 43 || len(decoded) != 32 || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" || q.Get("resource") != a.issuer+"/mcp" {
		return reject("request", errInvalid)
	}
	if !validRedirect(raw) || !client.matchesRedirect(raw) {
		return reject("redirect", errInvalid)
	}

	scopes := oauth2.Arguments{ScopeRead}
	if q.Has("scope") {
		scopes, err = requestedScopes(q.Get("scope"), a.settings.Scopes())
		if err != nil {
			return reject("scope", err)
		}
	}
	// Only a read grant can be approved from the tailnet.
	if u != nil && !slices.Equal(scopes, oauth2.Arguments{ScopeRead}) {
		return reject("tailnet_scope", errDenied)
	}

	request := &authorization{
		grant: grant{
			Client: clientID, Redirect: raw, Challenge: challenge, Resource: q.Get("resource"),
			Scopes: scopes, Grouped: true, Refresh: client.grantTypes().Has("refresh_token"),
			Auth: client.Auth, Secret: client.Secret,
		},
		state:      q.Get("state"),
		requestID:  secret(),
		browser:    secret(),
		comparison: strings.ToUpper(secret()[:10]),
	}
	if u != nil {
		request.owner = secret()
		u.request = request
	} else {
		a.window.requests[clientID] = request
	}
	a.audit(AuditEvent{Event: "oauth_authorize", Outcome: "accepted", ClientID: clientID, ClientName: client.Name, Redirect: raw})
	return request, nil
}

func (a *Authority) signin(owner, browser, id string) (review, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.openWindow() || !matches(a.window.owner, owner) {
		return review{}, errDenied
	}
	for _, req := range a.window.requests {
		if matches(req.requestID, id) && matches(req.browser, browser) && (a.window.review == nil || a.window.review == req) {
			a.window.review = req
			return a.window.details(), nil
		}
	}
	return review{}, errDenied
}

// signinUnattended shows the comparison code only to the browser that started
// the request, and returns the proof its finish form carries.
func (a *Authority) signinUnattended(browser, id string) (review, string, error) {
	a.lane.Lock()
	defer a.lane.Unlock()

	u := a.unattendedRequest(id)
	if u == nil || !matches(u.request.browser, browser) {
		return review{}, "", errDenied
	}
	return u.request.details(u.Name), u.request.owner, nil
}

// Caller holds lane.
func (a *Authority) unattendedRequest(id string) *unattended {
	a.pruneUnattended()
	for _, u := range a.unattended {
		if u.request != nil && !u.approved && matches(u.request.requestID, id) {
			return u
		}
	}
	return nil
}

type review struct {
	RequestID, Name, Client, Redirect, Resource, Challenge, Code, Scopes string
}

func (a *Authority) inspect() (review, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.openWindow() || a.window.review == nil {
		return review{}, errDenied
	}
	return a.window.details(), nil
}

func (w *window) details() review {
	return w.review.details(w.clients[w.review.Client].Name)
}

func (r *authorization) details(name string) review {
	return review{
		RequestID: r.requestID, Name: name, Client: r.Client,
		Redirect: r.Redirect, Resource: r.Resource, Challenge: r.Challenge, Code: r.comparison, Scopes: strings.Join(r.Scopes, " "),
	}
}

// approve commits nothing once ctx ends, because a caller that stopped waiting
// while a write submission or another store write held a lock reports the
// approval as refused.
func (a *Authority) approve(ctx context.Context, id, comparison string, tailnet bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lane.Lock()
	defer a.lane.Unlock()

	now := a.settings.Now()
	if !a.openWindow() || a.window.review == nil || !matches(a.window.review.requestID, id) {
		u := a.unattendedRequest(id)
		if !tailnet || u == nil || !matches(u.request.comparison, comparison) {
			return errDenied
		}
		// The approval stays in memory, so a restart drops it with its slot,
		// and it cannot outlive the registration it completes.
		u.approved = true
		if deadline := now.Add(a.settings.CodeLifetime); deadline.Before(u.expires) {
			u.expires = deadline
		}
		a.notePending(u.request.Client, pendingClient{name: u.Name, expires: u.expires})
		a.audit(AuditEvent{Event: "oauth_approve", ClientID: u.request.Client, ClientName: u.Name, Redirect: u.request.Redirect})
		return nil
	}

	r := a.window.review
	if !matches(r.comparison, comparison) || (tailnet && !slices.Equal(r.Scopes, oauth2.Arguments{ScopeRead})) {
		return errDenied
	}
	d := delivery{
		grant: r.grant, State: r.state,
		OwnerHash: digest(a.window.owner), BrowserHash: digest(r.browser),
	}
	d.Expires = now.Add(a.settings.CodeLifetime)

	err := a.db.Update(func(tx *bolt.Tx) error {
		// Checked after the store's write lock, the last wait before commit.
		if ctx.Err() != nil {
			return errDenied
		}
		if err := prune(tx, now); err != nil {
			return err
		}
		if err := recordClient(tx, r.Client, a.window.clients[r.Client].Name); err != nil {
			return err
		}

		return put(tx, "deliveries", a.issuer, d)
	})
	if errors.Is(err, errDenied) {
		return errDenied
	}
	if err != nil {
		return errState
	}

	a.audit(AuditEvent{Event: "oauth_approve", ClientID: r.Client, ClientName: a.window.clients[r.Client].Name, Redirect: r.Redirect})
	a.window = window{}
	a.forgetWindow()
	return nil
}

func recordClient(tx *bolt.Tx, id, name string) error {
	clients, err := tx.CreateBucketIfNotExists([]byte("clients"))
	if err != nil {
		return err
	}
	return clients.Put([]byte(id), []byte(name))
}

func (a *Authority) finish(owner, browser string) (string, error) {
	if owner == "" || browser == "" {
		return "", errDenied
	}

	// Neither handoff takes the authority lock, so a mail write in flight
	// cannot hold it past its deadline.
	d, code, err := a.finishUnattended(owner, browser)
	if errors.Is(err, errDenied) {
		d, code, err = a.finishTerminal(owner, browser)
	}
	if errors.Is(err, errDenied) {
		return "", errDenied
	}
	if err != nil {
		return "", errState
	}

	target, _ := url.Parse(d.Redirect)
	query := url.Values{"code": {code}, "iss": {a.issuer}}
	if d.State != "" {
		query.Set("state", d.State)
	}
	if target.RawQuery != "" {
		target.RawQuery += "&"
	}
	target.RawQuery += query.Encode()
	return target.String(), nil
}

func (a *Authority) finishTerminal(owner, browser string) (delivery, string, error) {
	var d delivery
	var code string
	err := a.db.Update(func(tx *bolt.Tx) error {
		pending := tx.Bucket([]byte("deliveries"))
		key := digest(a.issuer)
		data := pending.Get(key)
		if data == nil {
			return errDenied
		}
		if json.Unmarshal(data, &d) != nil {
			return errState
		}
		if !a.settings.Now().Before(d.Expires) ||
			subtle.ConstantTimeCompare(d.OwnerHash, digest(owner)) != 1 ||
			subtle.ConstantTimeCompare(d.BrowserHash, digest(browser)) != 1 {
			return errDenied
		}

		// The issued code inherits the deadline set by terminal approval.
		code = secret()
		if err := put(tx, "codes", code, d.grant); err != nil {
			return err
		}
		return pending.Delete(key)
	})
	return d, code, err
}

func (a *Authority) finishUnattended(owner, browser string) (delivery, string, error) {
	a.lane.Lock()
	defer a.lane.Unlock()

	a.pruneUnattended()
	var u *unattended
	for _, entry := range a.unattended {
		if entry.approved && matches(entry.request.owner, owner) {
			u = entry
		}
	}
	if u == nil {
		return delivery{}, "", errDenied
	}

	d := delivery{grant: u.request.grant, State: u.request.state}
	d.Expires = u.expires
	code := secret()
	err := a.db.Update(func(tx *bolt.Tx) error {
		// Another write may have held the store past the deadline.
		if !a.settings.Now().Before(u.expires) || !matches(u.request.browser, browser) {
			return errDenied
		}
		if err := prune(tx, a.settings.Now()); err != nil {
			return err
		}
		// An unattended client becomes durable only once its browser collects the code.
		if err := recordClient(tx, u.request.Client, u.Name); err != nil {
			return err
		}
		// The issued code inherits the deadline set by approval.
		return put(tx, "codes", code, d.grant)
	})
	if err == nil {
		delete(a.unattended, u.request.Client)
		a.forgetPending(u.request.Client)
	}
	return d, code, err
}
