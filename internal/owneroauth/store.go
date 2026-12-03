// Package owneroauth pairs one loopback MCP client with a local owner's approval.
package owneroauth

import (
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
	RemoteWrites       bool   // owner config permits terminal grants of mail.seen, mail.move, mail.draft, mail.star, mail.restore, mail.spam, mail.label_apply, mail.label_remove, mail.draft_edit and mail.draft_discard
	ExplicitWrites     bool   // owner config explicitly enabled writes, also permitting mail.archive and mail.trash
	RemoteForward      bool   // with RemoteWrites, owner config names Bridge SMTP for mail.forward, mail.send, mail.reply, mail.reply_all, mail.draft_send, mail.send_attachments, mail.reply_attachments and mail.forward_attachments
	RemoteExport       bool   // with RemoteWrites, owner config names attachments.exportDir for mail.attachment_export
	BasePath           string // validated serve prefix, empty at the host root
	BehindHTTPSProxy   bool   // owner configured an HTTPS origin for the loopback listener
	PairingWindow      time.Duration
	HandoffLifetime    time.Duration
	CodeLifetime       time.Duration
	AccessLifetime     time.Duration
	RefreshIdleTimeout time.Duration
	PendingLimit       int
	Tailnet            Tailnet // zero unless the owner opted in to tailnet approval
	Now                func() time.Time
}

func Defaults() Settings {
	return Settings{
		PairingWindow:      3 * time.Minute,
		HandoffLifetime:    2 * time.Minute,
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
	lane           sync.Mutex             // guards unattended; taken after mu, never mu after it
	unattended     map[string]*unattended // tailnet lane, keyed by client ID
	lookups        chan struct{}          // serializes tailnet peer checks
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

	if settings.Now == nil || settings.PendingLimit < 1 || settings.PairingWindow <= 0 || settings.HandoffLifetime <= 0 || settings.CodeLifetime <= 0 || settings.AccessLifetime < time.Second || settings.RefreshIdleTimeout <= 0 {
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
	return &Authority{origin: origin, issuer: origin + settings.BasePath, settings: settings, db: db, unattended: make(map[string]*unattended), lookups: make(chan struct{}, 1)}, nil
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

const (
	ScopeRead               = "mail.read"
	ScopeSeen               = "mail.seen"
	ScopeMove               = "mail.move"
	ScopeArchive            = "mail.archive"
	ScopeTrash              = "mail.trash"
	ScopeForward            = "mail.forward"
	ScopeSend               = "mail.send"
	ScopeReply              = "mail.reply"
	ScopeDraft              = "mail.draft"
	ScopeStar               = "mail.star"
	ScopeRestore            = "mail.restore"
	ScopeSpam               = "mail.spam"
	ScopeLabelApply         = "mail.label_apply"
	ScopeLabelRemove        = "mail.label_remove"
	ScopeReplyAll           = "mail.reply_all"
	ScopeDraftSend          = "mail.draft_send"
	ScopeExport             = "mail.attachment_export"
	ScopeSendAttachments    = "mail.send_attachments"
	ScopeReplyAttachments   = "mail.reply_attachments"
	ScopeForwardAttachments = "mail.forward_attachments"
	ScopeDraftEdit          = "mail.draft_edit"
	ScopeDraftDiscard       = "mail.draft_discard"
)

// writeScopes each admit exactly the HTTP writers mapped to them.
var writeScopes = []string{ScopeSeen, ScopeMove, ScopeArchive, ScopeTrash, ScopeForward, ScopeSend, ScopeReply, ScopeDraft, ScopeStar, ScopeRestore, ScopeSpam, ScopeLabelApply, ScopeLabelRemove, ScopeReplyAll, ScopeDraftSend, ScopeExport, ScopeSendAttachments, ScopeReplyAttachments, ScopeForwardAttachments, ScopeDraftEdit, ScopeDraftDiscard}

// SetWrites applies the owner's writes.enabled. Omitted or true permits the
// Seen, Move, Draft, Star, Restore, Spam, Label Apply, Label Remove, Draft
// Edit and Draft Discard scopes.
// Remote Archive and Trash are default-off: only an explicit true also permits
// mail.archive and mail.trash.
func (s *Settings) SetWrites(writes bridge.WritesConfig) {
	s.RemoteWrites = writes.On()
	s.ExplicitWrites = writes.Enabled != nil && *writes.Enabled
}

// SetExport applies the owner's attachments section after SetWrites. With
// writes on, a named export directory permits mail.attachment_export, and
// SetExport returns the directory that HTTP save_attachment writes into;
// otherwise it returns the empty string.
func (s *Settings) SetExport(attachments bridge.AttachmentsConfig) string {
	s.RemoteExport = s.RemoteWrites && attachments.ExportDir != ""
	if !s.RemoteExport {
		return ""
	}
	return attachments.ExportDir
}

// Scopes lists every scope the configuration enables. Both metadata documents
// and the bearer challenge advertise this list.
func (s Settings) Scopes() oauth2.Arguments {
	if !s.RemoteWrites {
		return oauth2.Arguments{ScopeRead}
	}
	scopes := oauth2.Arguments{ScopeRead, ScopeSeen, ScopeMove, ScopeDraft, ScopeStar, ScopeRestore, ScopeSpam, ScopeLabelApply, ScopeLabelRemove, ScopeDraftEdit, ScopeDraftDiscard}
	if s.ExplicitWrites {
		scopes = append(scopes, ScopeArchive, ScopeTrash)
	}
	if s.RemoteForward {
		scopes = append(scopes, ScopeForward, ScopeSend, ScopeReply, ScopeReplyAll, ScopeDraftSend, ScopeSendAttachments, ScopeReplyAttachments, ScopeForwardAttachments)
	}
	if s.RemoteExport {
		scopes = append(scopes, ScopeExport)
	}
	return scopes
}

// EffectiveScopes narrows a stored grant to the scopes these settings permit.
// A missing field in an older grant confers only read access. The current
// config applies even to a code or token issued before the last restart.
func (s Settings) EffectiveScopes(stored oauth2.Arguments) oauth2.Arguments {
	if stored == nil {
		return oauth2.Arguments{ScopeRead}
	}

	return slices.DeleteFunc(s.Scopes(), func(scope string) bool {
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

type grant struct {
	Scopes                                oauth2.Arguments
	Client, Redirect, Challenge, Resource string
	Expires                               time.Time
	Refresh                               bool
}

// BearerAccess identifies the client and its effective permissions at this resource.
type BearerAccess struct {
	Client string
	Scopes oauth2.Arguments
}

type access struct {
	BearerAccess
	Resource string
	Expires  time.Time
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

func (a *Authority) redeem(form url.Values) (tokenPair, error) {
	code, client := form.Get("code"), form.Get("client_id")
	redirect, resource, verifier := form.Get("redirect_uri"), form.Get("resource"), form.Get("code_verifier")

	if !validVerifier.MatchString(verifier) || resource != a.issuer+"/mcp" {
		return tokenPair{}, errDenied
	}

	pair := tokenPair{Access: secret()}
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
		if !now.Before(g.Expires) || g.Client != client || g.Redirect != redirect || g.Resource != resource || !oauth2.IsPKCECodeVerifierMatch("S256", g.Challenge, verifier) {
			return errDenied
		}

		scopes := a.settings.EffectiveScopes(g.Scopes)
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
				Scopes:   scopes,
				Resource: resource, Access: digest(pair.Access), Refresh: digest(pair.Refresh),
				Expires: now.Add(a.settings.RefreshIdleTimeout),
			}
			if err := putRecord(family, []byte("current"), state); err != nil {
				return err
			}
		}

		return put(tx, "access", pair.Access, access{
			BearerAccess: BearerAccess{Client: client, Scopes: scopes},
			Resource:     resource, Expires: now.Add(a.settings.AccessLifetime),
		})
	})
	if errors.Is(err, errDenied) || errors.Is(err, oauth2.ErrInvalidScope) {
		return tokenPair{}, err
	}
	if err != nil {
		return tokenPair{}, errState
	}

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
		bearer.Scopes = a.settings.EffectiveScopes(record.Scopes)
		if len(bearer.Scopes) == 0 || (bearer.Client == "" && bearer.Scopes.HasOneOf(writeScopes...)) {
			return errDenied
		}
		return nil
	})

	return bearer, err == nil
}
