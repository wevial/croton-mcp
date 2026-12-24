// Package owneroauth pairs one loopback MCP client with a local owner's approval.
package owneroauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/wevial/croton-mcp/bridge"
	bolt "go.etcd.io/bbolt"
)

var (
	errState      = errors.New("owner state unavailable")
	errDenied     = errors.New("pairing request denied")
	validVerifier = regexp.MustCompile("^[A-Za-z0-9._~-]{43,128}$")
)

type Settings struct {
	RemoteWrites       bool   // owner config permits terminal grants of mail.organize and mail.draft
	ExplicitWrites     bool   // owner config explicitly enabled writes, also making archive_mail and trash_mail available to mail.organize
	RemoteForward      bool   // with RemoteWrites, owner config names Bridge SMTP for mail.send
	BasePath           string // validated serve prefix, empty at the host root
	BehindHTTPSProxy   bool   // owner configured an HTTPS origin for the loopback listener
	PairingWindow      time.Duration
	CodeLifetime       time.Duration
	AccessLifetime     time.Duration
	RefreshIdleTimeout time.Duration
	PendingLimit       int
	Tailnet            Tailnet // zero unless the owner opted in to tailnet approval
	Now                func() time.Time
	Audit              func(AuditEvent) // records OAuth lifecycle events; nil records none
}

func Defaults() Settings {
	return Settings{
		PairingWindow:      5 * time.Minute,
		CodeLifetime:       time.Minute,
		AccessLifetime:     10 * time.Minute,
		RefreshIdleTimeout: 30 * 24 * time.Hour,
		PendingLimit:       8,
		Now:                time.Now,
	}
}

type Authority struct {
	mu             sync.Mutex
	origin, issuer string
	settings       Settings
	db             *bolt.DB
	window         window
	requests       map[string]*authorization // pending terminal requests by request ID, guarded by mu
	lane           sync.Mutex                // guards unattended; taken after mu, never mu after it
	unattended     map[string]*unattended    // tailnet lane, keyed by client ID
	lookups        chan struct{}             // serializes tailnet peer checks
	names          sync.Mutex                // guards pending; taken last, around no I/O
	pending        map[string]pendingClient
}

func DefaultDir() (string, error) {
	if runtime.GOOS == "linux" {
		if dir := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(dir) {
			return filepath.Join(dir, "croton-mcp"), nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errState
	}
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "croton-mcp"), nil
	case "linux":
		return filepath.Join(home, ".local", "state", "croton-mcp"), nil
	}
	return "", errState
}

func Open(dir, origin string, settings Settings) (*Authority, error) {
	if value, ok := os.LookupEnv("CROTON_REFRESH_IDLE_TIMEOUT"); ok {
		idle, err := time.ParseDuration(value)
		if err != nil {
			return nil, errState
		}
		settings.RefreshIdleTimeout = idle
	}

	if settings.Now == nil || settings.PendingLimit < 1 || settings.PairingWindow <= 0 || settings.CodeLifetime <= 0 || settings.AccessLifetime < time.Second || settings.RefreshIdleTimeout <= 0 {
		return nil, errState
	}

	db, err := openStore(dir, true)
	if err != nil {
		return nil, errState
	}

	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range []string{"codes", "access", "deliveries", "families"} {
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, errState
	}
	return &Authority{origin: origin, issuer: origin + settings.BasePath, settings: settings, db: db, requests: make(map[string]*authorization), unattended: make(map[string]*unattended), lookups: make(chan struct{}, 1), pending: make(map[string]pendingClient)}, nil
}

func openStore(dir string, create bool) (*bolt.DB, error) {
	if err := secureDir(dir, create); err != nil {
		return nil, err
	}

	return bolt.Open(filepath.Join(dir, "oauth.db"), 0600, &bolt.Options{
		Timeout: 100 * time.Millisecond,
		OpenFile: func(path string, flags int, mode os.FileMode) (*os.File, error) {
			if !create {
				flags &^= os.O_CREATE
			}
			return openDatabase(path, flags, mode)
		},
	})
}

func (a *Authority) Close() error { return a.db.Close() }

func secret() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func digest(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

// Each scope is one mail group: read for the read tools, organize and send
// for the writers mapped to them.
const (
	ScopeRead     = "mail.read"
	ScopeOrganize = bridge.WriteGroupOrganize
	ScopeSend     = bridge.WriteGroupSend
)

// ScopeDraft lets a client create drafts and list the owner's sender addresses
// without the rest of mail.organize. A client must ask for it by name: no
// metadata document or challenge advertises it, and it brings no read access.
const ScopeDraft = "mail.draft"

var writeScopes = []string{ScopeOrganize, ScopeSend, ScopeDraft}

// ScopeUpload lets a native client paired from the private listener stage
// files, and nothing else. No metadata document or challenge advertises it,
// and it never joins a mail scope in one grant.
const ScopeUpload = "draft.upload"

// An upload grant ends this long after approval, however often it rotates,
// and its access lasts at most uploadAccessLifetime whatever the mail setting.
const (
	uploadGrantLifetime  = 30 * 24 * time.Hour
	uploadAccessLifetime = 10 * time.Minute
)

// uploadAccess is when an upload bearer issued at now expires.
func (a *Authority) uploadAccess(now, until time.Time) time.Time {
	expires := now.Add(min(a.settings.AccessLifetime, uploadAccessLifetime))
	if until.Before(expires) {
		return until
	}
	return expires
}

// SetWrites applies the owner's writes.enabled. Omitted or true permits
// mail.organize and mail.draft. Remote Archive and Trash are default-off: only an explicit
// true makes them available to mail.organize.
func (s *Settings) SetWrites(writes bridge.WritesConfig) {
	s.RemoteWrites = writes.On()
	s.ExplicitWrites = writes.Enabled != nil && *writes.Enabled
}

// SetExport applies the owner's attachments section after SetWrites. With
// writes on, it returns the named export directory, which makes HTTP
// save_attachment available to mail.organize; otherwise it returns the empty
// string.
func (s *Settings) SetExport(attachments bridge.AttachmentsConfig) string {
	if !s.RemoteWrites {
		return ""
	}
	return attachments.ExportDir
}

// Scopes lists every scope the configuration advertises, in both metadata
// documents.
func (s Settings) Scopes() oauth2.Arguments {
	if !s.RemoteWrites {
		return oauth2.Arguments{ScopeRead}
	}
	scopes := oauth2.Arguments{ScopeRead, ScopeOrganize}
	if s.RemoteForward {
		scopes = append(scopes, ScopeSend)
	}
	return scopes
}

// requestable lists every scope a mail client may ask for: the advertised ones
// and, with writes on, mail.draft.
func (s Settings) requestable() oauth2.Arguments {
	scopes := s.Scopes()
	if s.RemoteWrites {
		scopes = append(scopes, ScopeDraft)
	}
	return scopes
}

// retired reports whether a stored grant predates mail groups and names a
// write. Its per-tool scopes cannot map to a current scope by name, mail.send
// and mail.draft included, so it confers nothing until its client pairs again.
func retired(stored oauth2.Arguments, grouped bool) bool {
	return !grouped && slices.ContainsFunc(stored, func(scope string) bool { return scope != ScopeRead })
}

// EffectiveScopes narrows a stored grant to the scopes these settings permit.
// A missing field in an older grant confers only read access, and a retired
// write grant none. The current config applies even to a code or token issued
// before the last restart.
func (s Settings) EffectiveScopes(stored oauth2.Arguments, grouped bool) oauth2.Arguments {
	if retired(stored, grouped) {
		return nil
	}
	if stored == nil {
		return oauth2.Arguments{ScopeRead}
	}

	return slices.DeleteFunc(s.requestable(), func(scope string) bool {
		return !stored.Has(scope)
	})
}

// OAuth scope tokens are case-sensitive and separated by ASCII spaces.
func requestedScopes(raw string, allowed oauth2.Arguments) (oauth2.Arguments, error) {
	scopes := oauth2.Arguments{}
	for scope := range strings.SplitSeq(raw, " ") {
		if !allowed.Has(scope) {
			return nil, oauth2.ErrInvalidScope
		}
		if !scopes.Has(scope) {
			scopes = append(scopes, scope)
		}
	}
	return scopes, nil
}

// Grouped marks a record approved for mail groups. Older records name
// per-tool scopes, two of them spelled like mail.send and mail.draft.
type grant struct {
	Scopes                                oauth2.Arguments
	Grouped                               bool
	Client, Redirect, Challenge, Resource string
	Expires                               time.Time
	Refresh                               bool
	Auth                                  string    // registered token endpoint auth method
	Secret                                []byte    // SHA-256 of a confidential client's secret
	Node                                  string    `json:",omitempty"` // an upload grant's verified tailnet device
	Until                                 time.Time `json:",omitzero"`  // an upload grant's fixed end, set at approval
}

// BearerAccess identifies the client and its effective permissions at this
// resource. Name is the client's self-reported name, looked up on each access
// and never stored with the token.
type BearerAccess struct {
	Client string
	Name   string `json:"-"`
	Scopes oauth2.Arguments
}

type access struct {
	BearerAccess
	Grouped  bool
	Resource string
	Expires  time.Time
	Node     string `json:",omitempty"` // an upload bearer's paired device
}

// uploadResource is the private draft.upload resource, empty unless mail
// writes are on, the private listener is configured and the issuer can
// rotate refresh tokens.
func (a *Authority) uploadResource() string {
	if !a.settings.RemoteWrites || a.settings.Tailnet.Origin == "" || !a.supportedGrantTypes().Has("refresh_token") {
		return ""
	}
	return a.settings.Tailnet.Origin + a.settings.BasePath + "/owner/agent-upload"
}

// uploadScopes narrows a stored upload grant to what the current
// configuration permits: draft.upload alone, or nothing.
func (a *Authority) uploadScopes(stored oauth2.Arguments) oauth2.Arguments {
	if a.uploadResource() == "" || !stored.ExactOne(ScopeUpload) {
		return nil
	}
	return oauth2.Arguments{ScopeUpload}
}

func put(tx *bolt.Tx, bucket, token string, value any) error {
	return putRecord(tx.Bucket([]byte(bucket)), digest(token), value)
}

func putRecord(b *bolt.Bucket, key []byte, value any) error {
	if b == nil {
		return errState
	}

	data, err := json.Marshal(value)
	if err != nil {
		return err
	}

	return b.Put(key, data)
}

// Reclaim expired grants when the owner approves a new one.
func prune(tx *bolt.Tx, now time.Time) error {
	for _, name := range []string{"codes", "access", "deliveries"} {
		b := tx.Bucket([]byte(name))
		c := b.Cursor()
		for k, v := c.First(); k != nil; {
			var record struct{ Expires time.Time }
			if json.Unmarshal(v, &record) != nil {
				return errState
			}
			if !now.Before(record.Expires) {
				if err := c.Delete(); err != nil {
					return err
				}
				k, v = c.Seek(k)
			} else {
				k, v = c.Next()
			}
		}
	}
	return pruneFamilies(tx, now)
}

func (a *Authority) redeem(form url.Values, presented credentials) (tokenPair, error) {
	code, client := form.Get("code"), form.Get("client_id")
	redirect, resource, verifier := form.Get("redirect_uri"), form.Get("resource"), form.Get("code_verifier")

	upload := a.uploadResource()
	if !validVerifier.MatchString(verifier) || (resource != a.issuer+"/mcp" && (upload == "" || resource != upload)) {
		return tokenPair{redirect: a.verifiedRedirect(code, client, verifier, presented)}, errDenied
	}

	pair := tokenPair{Access: secret()}
	var matched string // the grant's redirect once code, client and verifier match
	err := a.db.Update(func(tx *bolt.Tx) error {
		codes := tx.Bucket([]byte("codes"))
		if codes == nil {
			return errState
		}

		key := digest(code)
		var g grant
		now := a.settings.Now()
		data := codes.Get(key)
		if data == nil {
			return errDenied
		}
		if err := json.Unmarshal(data, &g); err != nil {
			return errState
		}
		if g.Client != client {
			// A confidential client that sent neither credentials nor its ID failed to authenticate.
			if client == "" && confidential(g.Auth) {
				return errClient
			}
			return errDenied
		}
		if err := presented.authenticate(g.Auth, g.Secret); err != nil {
			return err
		}
		if !oauth2.IsPKCECodeVerifierMatch("S256", g.Challenge, verifier) {
			return errDenied
		}
		matched = g.Redirect
		if !now.Before(g.Expires) || g.Redirect != redirect || g.Resource != resource {
			return errDenied
		}

		scopes := a.settings.EffectiveScopes(g.Scopes, g.Grouped)
		expires := now.Add(a.settings.AccessLifetime)
		if g.Node != "" {
			scopes = a.uploadScopes(g.Scopes)
			if !g.Refresh || !now.Before(g.Until) {
				return errDenied
			}
			expires = a.uploadAccess(now, g.Until)
		}
		if len(scopes) == 0 {
			return errDenied
		}
		if form.Has("scope") {
			var err error
			scopes, err = requestedScopes(form.Get("scope"), scopes)
			if err != nil {
				return err
			}
		}
		pair.Scope = strings.Join(scopes, " ")

		if err := codes.Delete(key); err != nil {
			return err
		}
		if g.Refresh && a.supportedGrantTypes().Has("refresh_token") {
			families := tx.Bucket([]byte("families"))
			if families == nil {
				return errState
			}
			family, err := families.CreateBucket(digest(client))
			if err != nil {
				return err
			}
			pair.Refresh = secret()
			state := refreshFamily{
				Scopes: scopes, Grouped: g.Grouped, Auth: g.Auth, Secret: g.Secret,
				Resource: resource, Access: digest(pair.Access), Refresh: digest(pair.Refresh),
				Expires: now.Add(a.settings.RefreshIdleTimeout), Node: g.Node,
			}
			if g.Node != "" {
				state.Expires = g.Until
			}
			if err := putRecord(family, []byte("current"), state); err != nil {
				return err
			}
		}

		pair.ExpiresIn = int64(expires.Sub(now) / time.Second)
		return put(tx, "access", pair.Access, access{
			BearerAccess: BearerAccess{Client: client, Scopes: scopes}, Grouped: g.Grouped,
			Resource: resource, Expires: expires, Node: g.Node,
		})
	})
	if errors.Is(err, errDenied) || errors.Is(err, errClient) || errors.Is(err, errInvalid) || errors.Is(err, oauth2.ErrInvalidScope) {
		return tokenPair{redirect: matched}, err
	}
	if err != nil {
		return tokenPair{redirect: matched}, errState
	}

	pair.redirect = matched
	return pair, nil
}

// DispatchWrite holds off unpair and token rotation until send has issued one
// STORE or MOVE, or sent one message's final dot, under a write scope. The
// caller waits for the Bridge reply after this returns.
func (a *Authority) DispatchWrite(scope, token string, send func()) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	access, ok := a.Access(token)
	if !ok || access.Client == "" || !slices.Contains(writeScopes, scope) || !access.Scopes.Has(scope) {
		return false
	}

	send()
	return true
}

// Access validates the exact resource and deadline on each lookup.
func (a *Authority) Access(token string) (BearerAccess, bool) {
	var bearer BearerAccess
	err := a.db.View(func(tx *bolt.Tx) error {
		var record access
		if json.Unmarshal(tx.Bucket([]byte("access")).Get(digest(token)), &record) != nil || record.Resource != a.issuer+"/mcp" || !a.settings.Now().Before(record.Expires) {
			return errDenied
		}

		bearer = record.BearerAccess
		bearer.Scopes = a.settings.EffectiveScopes(record.Scopes, record.Grouped)
		if len(bearer.Scopes) == 0 {
			return errDenied
		}
		if clients := tx.Bucket([]byte("clients")); clients != nil && bearer.Client != "" {
			bearer.Name = string(clients.Get([]byte(bearer.Client)))
		}
		return nil
	})

	return bearer, err == nil
}

// uploadBearer returns the client of token while it is a live draft.upload
// bearer presented from the tailnet device it was paired on, while uploads
// stay configured.
func (a *Authority) uploadBearer(ctx context.Context, token, remote string) (string, bool) {
	resource := a.uploadResource()
	var record access
	err := a.db.View(func(tx *bolt.Tx) error {
		return json.Unmarshal(tx.Bucket([]byte("access")).Get(digest(token)), &record)
	})
	if err != nil || resource == "" || record.Resource != resource || record.Node == "" || record.Client == "" || !record.Scopes.ExactOne(ScopeUpload) || !a.settings.Now().Before(record.Expires) {
		return "", false
	}
	if node, ok := a.tailnetPeer(ctx, remote); !ok || !matches(record.Node, node) {
		return "", false
	}
	return record.Client, true
}

// uploadGrant reports whether client still holds its unexpired draft.upload
// grant while uploads stay configured. Revocation, replay revocation and
// expiry all end it.
func (a *Authority) uploadGrant(client string) bool {
	var family refreshFamily
	err := a.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte("families")).Bucket(digest(client))
		if bucket == nil {
			return errDenied
		}
		return json.Unmarshal(bucket.Get([]byte("current")), &family)
	})
	return err == nil && family.Node != "" && a.uploadScopes(family.Scopes) != nil && a.settings.Now().Before(family.Expires)
}
