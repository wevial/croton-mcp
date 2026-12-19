package owneroauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	grantflow "authelia.com/provider/oauth2/handler/oauth2"
	bolt "go.etcd.io/bbolt"
)

type tokenPair struct {
	Scope     string `json:"scope"`
	Access    string `json:"access_token"`
	Refresh   string `json:"refresh_token,omitempty"`
	Type      string `json:"token_type"`
	ExpiresIn int64  `json:"expires_in"`
	redirect  string // a redeemed grant's redirect, for the audit line
	client    string // a refused refresh's authenticated client, for the audit line
}

// Each approval gets a fresh client ID whose bucket holds the current pair's
// hashes and a hash for each consumed refresh token.
type refreshFamily struct {
	Scopes          oauth2.Arguments
	Grouped         bool
	Auth            string
	Secret          []byte
	Resource        string
	Access, Refresh []byte
	Expires         time.Time
	Node            string `json:",omitempty"` // an upload family's paired device; its Expires never moves
}

func pruneFamilies(tx *bolt.Tx, now time.Time) error {
	families := tx.Bucket([]byte("families"))
	if families == nil {
		return errState
	}
	c := families.Cursor()
	for k, _ := c.First(); k != nil; {
		var f refreshFamily
		bucket := families.Bucket(k)
		if bucket == nil || json.Unmarshal(bucket.Get([]byte("current")), &f) != nil {
			return errState
		}
		if now.Before(f.Expires) {
			k, _ = c.Next()
			continue
		}

		if err := families.DeleteBucket(k); err != nil {
			return err
		}
		k, _ = c.Seek(k)
	}
	return nil
}

// One write transaction makes rotation and replay revocation atomic across both grant phases.
// The family keeps the approved grant while the handler sees only its enabled scopes.
type refreshTx struct {
	bucket  *bolt.Bucket
	family  refreshFamily
	enabled oauth2.Arguments
	client  *oauth2.DefaultClient
	now     time.Time
}

func (a *Authority) refresh(ctx context.Context, form url.Values, presented credentials) (tokenPair, error) {
	if !a.supportedGrantTypes().Has("refresh_token") {
		return tokenPair{}, errDenied
	}

	client, requested, upload := form.Get("client_id"), form.Get("resource"), a.uploadResource()
	if form.Get("refresh_token") == "" || (form.Has("resource") && requested != a.issuer+"/mcp" && (upload == "" || requested != upload)) {
		return tokenPair{}, errDenied
	}
	if client == "" {
		return tokenPair{}, a.unnamedRefresh(form.Get("refresh_token"))
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	var pair tokenPair
	// A client paired before client listing has no name record, so the
	// audit line takes its ID from here once it authenticated.
	var verified string
	err := a.db.Update(func(tx *bolt.Tx) error {
		families := tx.Bucket([]byte("families"))
		if families == nil {
			return errState
		}
		key := digest(client)
		bucket := families.Bucket(key)
		if bucket == nil {
			return errDenied
		}

		s := refreshTx{bucket: bucket, now: a.settings.Now()}
		if err := json.Unmarshal(bucket.Get([]byte("current")), &s.family); err != nil {
			return errState
		}
		// A mail family never gains draft.upload, nor an upload family a mail scope.
		resource, allowed := a.issuer+"/mcp", a.settings.Scopes()
		if s.family.Node != "" {
			resource, allowed = upload, oauth2.Arguments{ScopeUpload}
		}
		s.client = &oauth2.DefaultClient{
			ID: client, Scopes: allowed, Public: true, GrantTypes: []string{"refresh_token"}, Resource: []string{resource},
		}
		if err := presented.authenticate(s.family.Auth, s.family.Secret); err != nil {
			return err
		}
		// A public client proves only its ID, so only its family's own
		// refresh token, current or consumed, names it.
		if token := digest(form.Get("refresh_token")); confidential(s.family.Auth) || bytes.Equal(token, s.family.Refresh) || bucket.Get(token) != nil {
			verified = client
		}
		if resource == "" || s.family.Resource != resource || (form.Has("resource") && requested != resource) {
			return errDenied
		}
		if !s.now.Before(s.family.Expires) {
			return families.DeleteBucket(key)
		}

		// A retired write grant needs a fresh pairing whatever scope it requests.
		if retired(s.family.Scopes, s.family.Grouped) {
			return errDenied
		}
		s.enabled = a.settings.EffectiveScopes(s.family.Scopes, s.family.Grouped)
		if s.family.Node != "" {
			s.enabled = a.uploadScopes(s.family.Scopes)
		}
		req := oauth2.NewAccessRequest(&oauth2.DefaultSession{})
		req.Client = s.client
		req.GrantTypes = oauth2.Arguments{"refresh_token"}
		req.Form = form
		if form.Has("scope") {
			// Leave the subset check to the grant handler, after replay detection.
			req.SetRequestedScopes(strings.Split(form.Get("scope"), " "))
		}
		req.SetRequestedResource(oauth2.Arguments{resource})
		req.SetRequestedAudience(strings.Fields(form.Get("audience")))

		handler := grantflow.RefreshTokenGrantHandler{
			Config: &oauth2.Config{
				AccessTokenLifespan: a.settings.AccessLifetime, RefreshTokenLifespan: a.settings.RefreshIdleTimeout,
				RefreshTokenScopes: []string{}, ResourceStrategy: oauth2.ExactResourceStrategy,
			},
			TokenRevocationStorage: &s, RefreshTokenStrategy: &s, AccessTokenStrategy: &s,
		}
		if err := handler.HandleTokenEndpointRequest(ctx, req); err != nil {
			switch {
			case errors.Is(err, oauth2.ErrServerError):
				return errState
			case errors.Is(err, oauth2.ErrInvalidGrant) && families.Bucket(key) == nil:
				// Commit replay revocation before reporting the denial outside Update.
				return nil
			case errors.Is(err, oauth2.ErrInvalidScope):
				return oauth2.ErrInvalidScope
			default:
				return errDenied
			}
		}

		if len(req.GetGrantedScopes()) == 0 {
			return errDenied
		}
		// An explicit subset narrows the family grant. An omitted scope keeps
		// the approved grant so disabled scopes return when writes do.
		if form.Has("scope") {
			s.family.Scopes = req.GetGrantedScopes()
		}

		// Use the authority's clock for durable deadlines as on code exchange.
		expires, idle := s.now.Add(a.settings.AccessLifetime), s.now.Add(a.settings.RefreshIdleTimeout)
		if s.family.Node != "" {
			// Rotation never extends an upload grant, and its access ends with it.
			idle = s.family.Expires
			if idle.Before(expires) {
				expires = idle
			}
		}
		req.GetSession().SetExpiresAt(oauth2.AccessToken, expires)
		req.GetSession().SetExpiresAt(oauth2.RefreshToken, idle)
		pair.ExpiresIn = int64(expires.Sub(s.now) / time.Second)
		response := oauth2.NewAccessResponse()
		if err := handler.PopulateTokenEndpointResponse(ctx, req, response); err != nil {
			return errState
		}

		pair.Scope = strings.Join(req.GetGrantedScopes(), " ")
		pair.Access = response.GetAccessToken()
		pair.Refresh, _ = response.GetExtra("refresh_token").(string)
		if pair.Access == "" || pair.Refresh == "" {
			return errState
		}

		return nil
	})
	if errors.Is(err, oauth2.ErrInvalidScope) || errors.Is(err, errClient) || errors.Is(err, errInvalid) {
		return tokenPair{client: verified}, err
	}
	if err != nil && !errors.Is(err, errDenied) {
		return tokenPair{client: verified}, errState
	}
	if pair.Access == "" {
		return tokenPair{client: verified}, errDenied
	}

	return pair, nil
}

// unnamedRefresh refuses a refresh that names no client without touching any
// family: invalid_client when the token belongs to a confidential client,
// invalid_grant otherwise.
func (a *Authority) unnamedRefresh(token string) error {
	key := digest(token)
	err := a.db.View(func(tx *bolt.Tx) error {
		families := tx.Bucket([]byte("families"))
		if families == nil {
			return errState
		}
		return families.ForEachBucket(func(k []byte) error {
			family := families.Bucket(k)
			var f refreshFamily
			if json.Unmarshal(family.Get([]byte("current")), &f) != nil {
				return errState
			}
			if confidential(f.Auth) && (bytes.Equal(f.Refresh, key) || family.Get(key) != nil) {
				return errClient
			}
			return nil
		})
	})
	if errors.Is(err, errClient) {
		return errClient
	}
	if err != nil {
		return errState
	}
	return errDenied
}

func (s *refreshTx) GetRefreshTokenSession(_ context.Context, signature string, _ oauth2.Session) (oauth2.Requester, error) {
	key := []byte(signature)
	current := bytes.Equal(key, s.family.Refresh)
	if !current && s.bucket.Get(key) == nil {
		return nil, oauth2.ErrNotFound
	}

	req := oauth2.NewRequest()
	req.ID = s.client.ID
	req.Client = s.client
	for _, scope := range s.enabled {
		req.GrantScope(scope)
	}
	req.GrantResource(s.family.Resource)
	req.Session = &oauth2.DefaultSession{}
	req.Session.SetExpiresAt(oauth2.RefreshToken, s.family.Expires)
	if !current {
		return req, oauth2.ErrInactiveToken
	}

	return req, nil
}

func (s *refreshTx) RotateRefreshToken(ctx context.Context, id, signature string) error {
	if _, err := s.GetRefreshTokenSession(ctx, signature, nil); err != nil {
		return err
	}
	if err := s.bucket.Put([]byte(signature), []byte{}); err != nil {
		return err
	}

	s.family.Refresh = nil
	return s.RevokeAccessToken(ctx, id)
}

func (s *refreshTx) CreateAccessTokenSession(_ context.Context, signature string, req oauth2.Requester) error {
	record := access{
		BearerAccess: BearerAccess{Client: s.client.ID, Scopes: req.GetGrantedScopes()}, Grouped: s.family.Grouped,
		Resource: s.family.Resource, Expires: req.GetSession().GetExpiresAt(oauth2.AccessToken), Node: s.family.Node,
	}
	return putRecord(s.bucket.Tx().Bucket([]byte("access")), []byte(signature), record)
}

func (s *refreshTx) CreateRefreshTokenSession(_ context.Context, signature, accessSignature string, req oauth2.Requester) error {
	s.family.Refresh = []byte(signature)
	s.family.Access = []byte(accessSignature)
	s.family.Expires = req.GetSession().GetExpiresAt(oauth2.RefreshToken)

	return putRecord(s.bucket, []byte("current"), s.family)
}

func (s *refreshTx) RevokeRefreshToken(_ context.Context, id string) error {
	return s.bucket.Tx().Bucket([]byte("families")).DeleteBucket(digest(id))
}

func (s *refreshTx) RevokeAccessToken(_ context.Context, _ string) error {
	b := s.bucket.Tx().Bucket([]byte("access"))
	if b == nil {
		return errState
	}

	return b.Delete(s.family.Access)
}

// A rotating grant uses family-wide revocation and skips access-token introspection.
func (*refreshTx) UpdateRefreshTokenSession(context.Context, string, oauth2.Requester) error {
	return errors.ErrUnsupported
}

func (*refreshTx) DeleteRefreshTokenSession(context.Context, string) error {
	return errors.ErrUnsupported
}

func (*refreshTx) GetAccessTokenSession(context.Context, string, oauth2.Session) (oauth2.Requester, error) {
	return nil, errors.ErrUnsupported
}

func (*refreshTx) DeleteAccessTokenSession(context.Context, string) error {
	return errors.ErrUnsupported
}

// As on code exchange, only SHA-256 hashes of the opaque tokens reach storage.
func (*refreshTx) GenerateAccessToken(context.Context, oauth2.Requester) (string, string, error) {
	token := secret()
	return token, string(digest(token)), nil
}

func (s *refreshTx) GenerateRefreshToken(ctx context.Context, req oauth2.Requester) (string, string, error) {
	return s.GenerateAccessToken(ctx, req)
}

func (*refreshTx) AccessTokenSignature(_ context.Context, token string) string {
	return string(digest(token))
}

func (*refreshTx) RefreshTokenSignature(_ context.Context, token string) string {
	return string(digest(token))
}

// Neither opaque token type carries a distinguishing prefix.
func (*refreshTx) IsOpaqueAccessToken(context.Context, string) bool  { return false }
func (*refreshTx) IsOpaqueRefreshToken(context.Context, string) bool { return false }

func (*refreshTx) ValidateAccessToken(context.Context, oauth2.Requester, string) error {
	return errors.ErrUnsupported
}

func (s *refreshTx) ValidateRefreshToken(_ context.Context, _ oauth2.Requester, token string) error {
	key := digest(token)
	if !bytes.Equal(key, s.family.Refresh) && s.bucket.Get(key) == nil {
		return oauth2.ErrTokenSignatureMismatch
	}
	if !s.now.Before(s.family.Expires) {
		return oauth2.ErrTokenExpired
	}

	return nil
}
