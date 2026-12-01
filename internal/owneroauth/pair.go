package owneroauth

import (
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
	Grants      []string
	Responses   []string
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
// approval is configured. It stays in memory until the owner approves it on
// the private listener, and it never takes a terminal window slot.
type unattended struct {
	registration
	expires  time.Time
	request  *authorization
	approved bool // keeps its slot until the browser collects the receipt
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
	Name                   string `json:",omitempty"` // unattended client, recorded on collection
}

// An unattended receipt is keyed by its request's own proof, so it never
// blocks or replaces the terminal receipt keyed by the issuer.
const unattendedDelivery = "unattended "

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

	a.window = window{
		expires:        now.Add(a.settings.PairingWindow),
		handoffExpires: now.Add(a.settings.HandoffLifetime),
		handoff:        secret(),
		clients:        make(map[string]registration),
		requests:       make(map[string]*authorization),
	}

	return a.issuer + "/owner/pair#" + a.window.handoff, nil
}

// Caller holds mu. Expired entries free their slots without displacing live ones.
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

func (a *Authority) register(c registration) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	terminal := a.openWindow()
	a.pruneUnattended()
	if terminal && len(a.window.clients) >= a.settings.PendingLimit {
		return "", errDenied
	}
	if !terminal && (a.settings.Tailnet.Origin == "" || len(a.unattended) >= unattendedLimit) {
		return "", errDenied
	}
	if len(c.Redirects) == 0 || len(c.Redirects) > 8 || len(c.Name) > maxClientNameBytes || (c.Auth != "" && c.Auth != "none") || (c.Application != "" && c.Application != "native" && c.Application != "web") {
		return "", errInvalid
	}
	grants := c.grantTypes()
	if !grants.ExactOne("authorization_code") && !grants.Matches(a.supportedGrantTypes()...) {
		return "", errInvalid
	}
	if c.Responses != nil && !slices.Equal(c.Responses, []string{"code"}) {
		return "", errInvalid
	}
	for _, raw := range c.Redirects {
		if !validRedirect(raw) {
			return "", errInvalid
		}
	}

	id := secret()
	if terminal {
		a.window.clients[id] = c
	} else {
		a.unattended[id] = &unattended{registration: c, expires: a.settings.Now().Add(unattendedLifetime)}
	}
	return id, nil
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

	a.openWindow()
	a.pruneUnattended()
	clientID, raw := q.Get("client_id"), q.Get("redirect_uri")
	client, ok := a.window.clients[clientID]
	u := a.unattended[clientID]
	switch {
	case ok && a.window.requests[clientID] == nil:
	case u != nil && u.request == nil:
		client = u.registration
	default:
		return nil, errDenied
	}

	challenge := q.Get("code_challenge")
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(challenge) != 43 || len(decoded) != 32 || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" || q.Get("resource") != a.issuer+"/mcp" {
		return nil, errInvalid
	}
	if !validRedirect(raw) || !client.matchesRedirect(raw) {
		return nil, errInvalid
	}

	scopes := oauth2.Arguments{ScopeRead}
	if q.Has("scope") {
		scopes, err = requestedScopes(q.Get("scope"), a.supportedScopes())
		if err != nil {
			return nil, err
		}
	}
	// Only a read grant can be approved from the tailnet.
	if u != nil && !slices.Equal(scopes, oauth2.Arguments{ScopeRead}) {
		return nil, errDenied
	}

	request := &authorization{
		grant: grant{
			Client: clientID, Redirect: raw, Challenge: challenge, Resource: q.Get("resource"),
			Scopes: scopes, Refresh: client.grantTypes().Has("refresh_token"),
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
	a.mu.Lock()
	defer a.mu.Unlock()

	_, u := a.unattendedRequest(id)
	if u == nil || !matches(u.request.browser, browser) {
		return review{}, "", errDenied
	}
	return u.request.details(u.Name), u.request.owner, nil
}

// Caller holds mu.
func (a *Authority) unattendedRequest(id string) (string, *unattended) {
	a.pruneUnattended()
	for clientID, u := range a.unattended {
		if u.request != nil && !u.approved && matches(u.request.requestID, id) {
			return clientID, u
		}
	}
	return "", nil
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

func (a *Authority) approve(id, comparison string, tailnet bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	var r *authorization
	var u *unattended
	var name, owner string
	if a.openWindow() && a.window.review != nil && matches(a.window.review.requestID, id) {
		r, name, owner = a.window.review, a.window.clients[a.window.review.Client].Name, a.window.owner
	} else if tailnet {
		if _, u = a.unattendedRequest(id); u != nil {
			r, name, owner = u.request, u.Name, u.request.owner
		}
	}
	if r == nil || !matches(r.comparison, comparison) {
		return errDenied
	}
	if tailnet && !slices.Equal(r.Scopes, oauth2.Arguments{ScopeRead}) {
		return errDenied
	}

	now := a.settings.Now()
	d := delivery{
		grant: r.grant, State: r.state,
		OwnerHash: digest(owner), BrowserHash: digest(r.browser),
	}
	d.Expires = now.Add(a.settings.CodeLifetime)
	key := a.issuer
	if u != nil {
		// The receipt cannot outlive the registration it completes.
		d.Name, key = name, unattendedDelivery+owner
		if u.expires.Before(d.Expires) {
			d.Expires = u.expires
		}
	}

	err := a.db.Update(func(tx *bolt.Tx) error {
		if err := prune(tx, now); err != nil {
			return err
		}
		if u == nil {
			if err := recordClient(tx, r.Client, name); err != nil {
				return err
			}
		}

		return put(tx, "deliveries", key, d)
	})
	if err != nil {
		return errState
	}

	if u != nil {
		u.approved = true
	} else {
		a.window = window{}
	}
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
	a.mu.Lock()
	defer a.mu.Unlock()

	var d delivery
	var code string
	err := a.db.Update(func(tx *bolt.Tx) error {
		pending := tx.Bucket([]byte("deliveries"))
		key := digest(unattendedDelivery + owner)
		data := pending.Get(key)
		unattended := data != nil
		if !unattended {
			key = digest(a.issuer)
			data = pending.Get(key)
		}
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

		// An unattended client becomes durable only once its browser collects the receipt.
		if unattended {
			if err := recordClient(tx, d.Client, d.Name); err != nil {
				return err
			}
		}

		// The issued code inherits the deadline set by terminal approval.
		code = secret()
		if err := put(tx, "codes", code, d.grant); err != nil {
			return err
		}
		return pending.Delete(key)
	})
	if errors.Is(err, errDenied) {
		return "", errDenied
	}
	if err != nil {
		return "", errState
	}
	// Collection completes an unattended registration and frees its slot.
	delete(a.unattended, d.Client)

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
