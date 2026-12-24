package owneroauth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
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
	Scope       string // RFC 7591 scope, read only to refuse draft.upload outside the private listener
	Node        string // the verified tailnet device that registered an upload client privately
	Account     string // the tailnet account that device belongs to, for the terminal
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
	owner                                 string    // finish proof, given only to the browser that started the request
	name                                  string    // the client's self-reported name
	account                               string    // an upload client's tailnet account
	expires                               time.Time // a terminal request's deadline for approval
	window                                string    // ID of the window that admitted a terminal request
	listing                               string    // names a terminal request in the owner's listing
	signed                                bool      // its browser has signed in, so the tailnet page may show it
}

// Pending requests and unattended registrations have fixed bounds,
// independent of the terminal settings.
const (
	requestLimit    = 5
	unattendedLimit = 8
	requestLifetime = 3 * time.Minute
)

// unattended is a registration made without a terminal window while tailnet
// approval is configured. It never takes a terminal window slot.
type unattended struct {
	registration
	expires  time.Time
	request  *authorization
	approved bool // keeps its slot until its browser collects the code or it expires
}

// window admits registration and authorization. A request it admitted stays
// pending until its own deadline, even after the window closes.
type window struct {
	id      string
	expires time.Time
	clients map[string]registration
}

// Only the approving browser may collect the redirect. A delivery is keyed by
// its request's finish proof.
type delivery struct {
	grant
	State       string
	BrowserHash []byte
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func matches(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// The IPC server is the sole caller of the window-opening and terminal approval
// operations. start returns the time the window closes.
func (a *Authority) start() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.forgetWindow()
	a.window = window{
		id:      secret(),
		expires: a.settings.Now().Add(a.settings.PairingWindow),
		clients: make(map[string]registration),
	}
	a.audit(AuditEvent{Event: "oauth_pairing_window"})
	return a.window.expires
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

// admitting reports whether the window that admitted a terminal request is
// still open. Only then may the tailnet page act on it. Caller holds mu.
func (a *Authority) admitting(r *authorization) bool {
	return a.openWindow() && a.window.id == r.window
}

// Caller holds mu. Expired requests free their slots without displacing live ones.
func (a *Authority) pruneRequests() {
	now := a.settings.Now()
	for id, r := range a.requests {
		if !now.Before(r.expires) {
			delete(a.requests, id)
		}
	}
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

// loopbackCallback is an http redirect to a loopback IP literal on an
// explicit port, without a query.
func loopbackCallback(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && validRedirect(raw) && u.Scheme == "http" && u.Port() != "" && u.RawQuery == "" && !u.ForceQuery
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
	if c.Node == "" && slices.Contains(strings.Split(c.Scope, " "), ScopeUpload) {
		return reject("scope", errInvalid)
	}
	// An upload client registers from the owner's device into a terminal
	// window, as a native public client with one rotating grant and one
	// exact loopback callback.
	if c.Node != "" {
		switch {
		case !terminal:
			return reject("no_window", errDenied)
		case c.Application != "native" || c.Auth != "none" || !oauth2.Arguments(c.Grants).Matches("authorization_code", "refresh_token"),
			len(c.Redirects) != 1 || !loopbackCallback(c.Redirects[0]), c.Scope != "" && c.Scope != ScopeUpload:
			return reject("upload", errInvalid)
		}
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
		a.unattended[id] = &unattended{registration: *c, expires: a.settings.Now().Add(requestLifetime)}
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
	if client.Application == "web" || client.Node != "" {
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
	a.pruneRequests()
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
	// A registration keeps its one pending request until it is approved or
	// expires, so a retry cannot void the code its first browser shows. At
	// the request limit the retry is refused as busy, like any other.
	pending := slices.ContainsFunc(slices.Collect(maps.Values(a.requests)), func(r *authorization) bool { return r.Client == clientID })
	switch {
	case ok && (!pending || len(a.requests) >= requestLimit):
	case u != nil && u.request == nil:
	default:
		return reject("client", errDenied)
	}

	// An upload client names draft.upload alone for the private resource.
	resource, allowed, scopes := a.issuer+"/mcp", a.settings.requestable(), oauth2.Arguments{ScopeRead}
	if client.Node != "" {
		resource, allowed, scopes = a.uploadResource(), oauth2.Arguments{ScopeUpload}, nil
	}
	challenge := q.Get("code_challenge")
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(challenge) != 43 || len(decoded) != 32 || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" || resource == "" || q.Get("resource") != resource {
		return reject("request", errInvalid)
	}
	if !validRedirect(raw) || !client.matchesRedirect(raw) {
		return reject("redirect", errInvalid)
	}

	if q.Has("scope") {
		scopes, err = requestedScopes(q.Get("scope"), allowed)
		if err != nil {
			return reject("scope", err)
		}
	}
	if len(scopes) == 0 {
		return reject("scope", oauth2.ErrInvalidScope)
	}
	// Only a read grant can be approved from the tailnet.
	if u != nil && !slices.Equal(scopes, oauth2.Arguments{ScopeRead}) {
		return reject("tailnet_scope", errDenied)
	}
	if ok && len(a.requests) >= requestLimit {
		return reject("pending_limit", errBusy)
	}

	request := &authorization{
		grant: grant{
			Client: clientID, Redirect: raw, Challenge: challenge, Resource: q.Get("resource"),
			Scopes: scopes, Grouped: true, Refresh: client.grantTypes().Has("refresh_token"),
			Auth: client.Auth, Secret: client.Secret, Node: client.Node,
		},
		state:      q.Get("state"),
		requestID:  secret(),
		browser:    secret(),
		comparison: strings.ToUpper(secret()[:10]),
		owner:      secret(),
		name:       client.Name,
		account:    client.Account,
	}
	if u != nil {
		u.request = request
	} else {
		request.expires = a.settings.Now().Add(requestLifetime)
		request.window = a.window.id
		request.listing = secret()[:16]
		a.requests[request.requestID] = request
		// The request can outlive its window, and its client stays named as long.
		a.notePending(clientID, pendingClient{name: client.Name, expires: later(a.window.expires, request.expires), terminal: true})
	}
	a.audit(AuditEvent{Event: "oauth_authorize", Outcome: "accepted", ClientID: clientID, ClientName: client.Name, Redirect: raw})
	return request, nil
}

// signin shows the comparison code only to the browser that started the
// request, and returns the proof its finish form carries.
func (a *Authority) signin(browser, id string) (review, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.pruneRequests()
	if r := a.requests[id]; r != nil && matches(r.browser, browser) {
		r.signed = true
		return r.details(), r.owner, nil
	}
	return review{}, "", errDenied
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
	return u.request.details(), u.request.owner, nil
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
	Listing                                                              string `json:",omitempty"` // a terminal request's listing handle
	Device, Account                                                      string `json:",omitempty"` // an upload client's verified device and its account
}

// reviews lists the terminal requests awaiting approval, oldest first,
// without the comparison codes the owner must read from the browser. It
// reports false if mu stays held, as by a write submission, for wait.
func (a *Authority) reviews(wait time.Duration) ([]review, bool) {
	for deadline := time.Now().Add(wait); !a.mu.TryLock(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			return nil, false
		}
	}
	defer a.mu.Unlock()

	a.pruneRequests()
	requests := slices.SortedFunc(maps.Values(a.requests), func(x, y *authorization) int { return x.expires.Compare(y.expires) })
	reviews := make([]review, 0, len(requests))
	for _, r := range requests {
		details := r.details()
		details.RequestID, details.Code = "", ""
		reviews = append(reviews, details)
	}
	return reviews, true
}

func (r *authorization) details() review {
	return review{
		RequestID: r.requestID, Name: r.name, Client: r.Client,
		Redirect: r.Redirect, Resource: r.Resource, Challenge: r.Challenge, Code: r.comparison, Scopes: strings.Join(r.Scopes, " "),
		Listing: r.listing, Device: r.Node, Account: r.account,
	}
}

// approve takes the terminal request whose comparison code matches and whose
// listing handle is in shown, the requests the owner's terminal displayed, or
// from the tailnet the signed-in request with id, while its window is open,
// when its code matches. It
// commits nothing once ctx ends, because a caller that stopped waiting while a
// write submission or another store write held a lock reports the approval as
// refused.
func (a *Authority) approve(ctx context.Context, id, comparison string, shown []string, tailnet bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lane.Lock()
	defer a.lane.Unlock()

	now := a.settings.Now()
	a.pruneRequests()
	var r *authorization
	for _, req := range a.requests {
		listed := tailnet && matches(req.requestID, id) && req.signed && a.admitting(req) || !tailnet && slices.Contains(shown, req.listing)
		if matches(req.comparison, comparison) && listed {
			r = req
		}
	}
	if r == nil {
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

	if tailnet && !slices.Equal(r.Scopes, oauth2.Arguments{ScopeRead}) {
		return errDenied
	}
	d := delivery{grant: r.grant, State: r.state, BrowserHash: digest(r.browser)}
	d.Expires = now.Add(a.settings.CodeLifetime)
	if r.Node != "" {
		d.Until = now.Add(uploadGrantLifetime)
	}

	err := a.db.Update(func(tx *bolt.Tx) error {
		// Checked after the store's write lock, the last wait before commit.
		if ctx.Err() != nil || !a.settings.Now().Before(r.expires) {
			return errDenied
		}
		if err := prune(tx, now); err != nil {
			return err
		}
		if err := recordClient(tx, r.Client, r.name); err != nil {
			return err
		}

		return put(tx, "deliveries", r.owner, d)
	})
	if errors.Is(err, errDenied) {
		return errDenied
	}
	if err != nil {
		return errState
	}

	a.audit(AuditEvent{Event: "oauth_approve", ClientID: r.Client, ClientName: r.name, Redirect: r.Redirect})
	a.retire(r.Client)
	if tailnet {
		// As in the base, a private approval closes the window to new
		// registrations and requests. Pending requests keep their deadlines.
		a.window = window{}
		a.forgetWindow()
	}
	return nil
}

// retire drops a registration from the window with its pending requests. Each
// registration completes at most one approval, as its client ID names one
// refresh family. It reports whether anything was pending. Caller holds mu.
func (a *Authority) retire(client string) bool {
	_, registered := a.window.clients[client]
	delete(a.window.clients, client)
	pending := len(a.requests)
	maps.DeleteFunc(a.requests, func(_ string, r *authorization) bool { return r.Client == client })
	if !registered && len(a.requests) == pending {
		return false
	}
	a.forgetPending(client)
	return true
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

	// Neither finish path takes the authority lock, so a mail write in flight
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
		key := digest(owner)
		data := pending.Get(key)
		if data == nil {
			return errDenied
		}
		if json.Unmarshal(data, &d) != nil {
			return errState
		}
		if !a.settings.Now().Before(d.Expires) || subtle.ConstantTimeCompare(d.BrowserHash, digest(browser)) != 1 {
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
