package owneroauth

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/wevial/croton-mcp/internal/stdioframe"
	"github.com/wevial/croton-mcp/internal/strictjson"
)

const requestCookiePrefix = "croton-request-"

func AuthorizationMetadataPath(basePath string) string {
	return "/.well-known/oauth-authorization-server" + basePath
}

func ResourceMetadataPath(basePath string) string {
	return "/.well-known/oauth-protected-resource" + basePath + "/mcp"
}

// Challenge is the WWW-Authenticate value for a request without a valid bearer.
// It names no scope: some clients treat challenge scopes as mandatory, and one
// pinned to mail.read would stop before registration.
func Challenge(origin, basePath string) string {
	return `Bearer resource_metadata="` + origin + ResourceMetadataPath(basePath) + `"`
}

var (
	errInvalid = errors.New("invalid request")
	errClient  = errors.New("client authentication failed")
	errBusy    = errors.New("too many pending requests")
)

// credentials are what a token request presented to authenticate its client.
// The zero value presents none.
type credentials struct {
	method, secret string
}

// readCredentials takes a client secret from HTTP Basic or the form, never
// both, and sets the form's client_id from Basic. An empty form field counts
// as omitted, as shared form encoders emit unused fields.
func readCredentials(r *http.Request, form url.Values) (credentials, error) {
	if r.Header.Get("Authorization") == "" {
		if form.Get("client_secret") != "" {
			return credentials{"client_secret_post", form.Get("client_secret")}, nil
		}
		return credentials{}, nil
	}

	user, password, ok := r.BasicAuth()
	if !ok || form.Get("client_secret") != "" {
		return credentials{}, errInvalid
	}
	// RFC 6749 form-encodes both parts before Basic encoding.
	id, err := url.QueryUnescape(user)
	if err != nil {
		return credentials{}, errInvalid
	}
	secret, err := url.QueryUnescape(password)
	if err != nil || (form.Get("client_id") != "" && form.Get("client_id") != id) {
		return credentials{}, errInvalid
	}
	if id == "" {
		return credentials{}, errInvalid
	}
	form.Set("client_id", id)
	return credentials{"client_secret_basic", secret}, nil
}

// authenticate checks the presented credentials against the client's
// registered method and secret hash. A public client is authenticated by
// PKCE alone and may not send Basic credentials.
func (c credentials) authenticate(method string, secret []byte) error {
	if !confidential(method) {
		if c.method == "client_secret_basic" {
			return errInvalid
		}
		return nil
	}
	if c.method != method || subtle.ConstantTimeCompare(digest(c.secret), secret) != 1 {
		return errClient
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func cookie(r *http.Request, name string) string {
	cookies := r.CookiesNamed(name)
	if len(cookies) != 1 {
		return ""
	}
	return cookies[0].Value
}

// requestCookie names a request's cookie by a digest of its ID. Cookies are
// shared across ports, but the ID travels only in the authorization response
// body, so a service on another port that receives the cookie cannot sign in.
func requestCookie(id string) string {
	return requestCookiePrefix + base64.RawURLEncoding.EncodeToString(digest(id))
}

func (a *Authority) setRequestCookie(w http.ResponseWriter, req *authorization) {
	// Both durations are positive. Their sum fits in uint64 even when it
	// exceeds time.Duration, and Max-Age must round up to a whole second.
	lifetime := uint64(requestLifetime) + uint64(a.settings.CodeLifetime)
	seconds := 1 + (lifetime-1)/uint64(time.Second)

	path := a.settings.BasePath + "/owner/"
	if strings.Contains(path, ";") {
		// Cookie Path forbids semicolons, so let the browser default to the authorization endpoint's directory.
		path = ""
	}

	http.SetCookie(w, &http.Cookie{
		Name: requestCookie(req.requestID), Value: req.browser, Path: path,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(seconds),
	})
}

// parseValues refuses a malformed or repeated field. With the refusal it
// still returns what parsed, for the audit line alone.
func parseValues(raw string) (url.Values, error) {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return q, errInvalid
	}
	for _, values := range q {
		if len(values) != 1 {
			return q, errInvalid
		}
	}
	return q, nil
}

// readBody refuses another media type or a query string. With any refusal it
// still returns what it read, at most 64 KiB, for the audit line alone.
func readBody(w http.ResponseWriter, r *http.Request, contentType string) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, stdioframe.MaxFrameBytes))
	media, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaErr != nil || media != contentType || r.URL.RawQuery != "" {
		return body, errInvalid
	}
	return body, err
}

// readForm returns, with a refusal, the fields read in full, for the audit
// line alone: a body read to its limit may end in a field cut short, whatever
// else refused it.
func readForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	body, err := readBody(w, r, "application/x-www-form-urlencoded")
	if err != nil {
		if len(body) >= stdioframe.MaxFrameBytes {
			body = body[:max(bytes.LastIndexByte(body, '&'), 0)]
		}
		q, _ := parseValues(string(body))
		return q, err
	}

	return parseValues(string(body))
}

// readRegistration returns, with a rejection, any body it read, for the audit
// line alone: an oversized body's first 64 KiB.
func readRegistration(w http.ResponseWriter, r *http.Request) (registration, []byte, error) {
	body, err := readBody(w, r, "application/json")
	if err != nil {
		return registration{}, body, err
	}

	var metadata map[string]json.RawMessage
	if !strictjson.DecodeValue(body, stdioframe.MaxFrameBytes, &metadata) {
		return registration{}, body, errInvalid
	}

	// RFC 7591 defaults an omitted method to client_secret_basic.
	c := registration{Auth: "client_secret_basic"}
	var redirects []*string
	for key, value := range metadata {
		var field any
		switch {
		case strings.EqualFold(key, "client_name"):
			field = &c.Name
		case strings.EqualFold(key, "redirect_uris"):
			field = &redirects
		case strings.EqualFold(key, "application_type"):
			field = &c.Application
		case strings.EqualFold(key, "token_endpoint_auth_method"):
			field = &c.Auth
		case strings.EqualFold(key, "grant_types"):
			field = &c.Grants
		case strings.EqualFold(key, "response_types"):
			field = &c.Responses
		case strings.EqualFold(key, "scope"):
			// Only a string scope can name draft.upload; any other is ignored.
			_ = json.Unmarshal(value, &c.Scope)
			continue
		default:
			continue
		}

		if string(value) == "null" || json.Unmarshal(value, field) != nil {
			return registration{}, body, errInvalid
		}
	}
	// A null element is not a string, so it is refused rather than dropped.
	for _, raw := range redirects {
		if raw == nil {
			return registration{}, body, errInvalid
		}
		c.Redirects = append(c.Redirects, *raw)
	}
	// Only an explicit empty method leaves Auth empty; a public client names "none".
	if c.Auth == "" {
		return registration{}, body, errInvalid
	}

	return c, nil, nil
}

// reportedRegistration reads a rejected registration's name and redirects
// for its audit line alone. It reads top-level fields leniently, up to the
// first malformed one, and keeps a field only when it is named once.
func reportedRegistration(body []byte) registration {
	var c registration
	var names, redirects []json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return c
	}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			break
		}
		// A key counts once read, so a repeat with a malformed value still
		// leaves its field out.
		var field *[]json.RawMessage
		switch {
		case strings.EqualFold(key, "client_name"):
			field = &names
		case strings.EqualFold(key, "redirect_uris"):
			field = &redirects
		}
		var value json.RawMessage
		err = decoder.Decode(&value)
		if field != nil {
			*field = append(*field, value)
		}
		if err != nil {
			break
		}
	}
	if len(names) == 1 && json.Unmarshal(names[0], &c.Name) != nil {
		c.Name = ""
	}
	if len(redirects) == 1 && json.Unmarshal(redirects[0], &c.Redirects) != nil {
		c.Redirects = nil
	}
	return c
}

func (a *Authority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.serve(w, r, a.route)
}

func (a *Authority) serve(w http.ResponseWriter, r *http.Request, route func(http.ResponseWriter, *http.Request) error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")

	err := route(w, r)
	var limit *http.MaxBytesError
	switch {
	case err == nil:
		return
	case errors.Is(err, errState):
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
	case errors.Is(err, errClient):
		w.Header().Set("WWW-Authenticate", `Basic realm="croton"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
	case errors.Is(err, errBusy):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
	case errors.Is(err, oauth2.ErrInvalidScope):
		writeJSON(w, 400, map[string]string{"error": "invalid_scope"})
	case errors.Is(err, errDenied) && r.URL.EscapedPath() == a.settings.BasePath+"/token":
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
	case errors.Is(err, errDenied):
		path := r.URL.EscapedPath()
		base := a.settings.BasePath
		if path == base+"/authorize" || strings.HasPrefix(path, base+"/owner/") {
			renderPage(w, http.StatusForbidden, refusedPage, pageData{TailnetOnly: a.settings.Tailnet.Origin != ""})
			return
		}

		writeJSON(w, 403, map[string]string{"error": "access_denied"})
	case errors.As(err, &limit):
		w.WriteHeader(413)
	default:
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
	}
}

func (a *Authority) route(w http.ResponseWriter, r *http.Request) error {
	base := a.settings.BasePath
	// The SDK re-escapes the issuer path when it inserts a well-known prefix.
	escapedBase := (&url.URL{Path: base}).EscapedPath()
	signinPath := base + "/owner/signin"
	finishPath := base + "/owner/finish"
	path := r.URL.EscapedPath()

	switch r.Method + " " + path {
	case "GET " + ResourceMetadataPath(base), "GET " + ResourceMetadataPath(escapedBase):
		// Clients request the scopes listed here.
		writeJSON(w, http.StatusOK, map[string]any{
			"resource": a.issuer + "/mcp", "authorization_servers": []string{a.issuer},
			"bearer_methods_supported": []string{"header"}, "scopes_supported": a.settings.Scopes(),
		})
	case "GET " + AuthorizationMetadataPath(base), "GET " + AuthorizationMetadataPath(escapedBase):
		writeJSON(w, http.StatusOK, oauth2.OAuth2AuthorizationServerMetadata{
			Issuer:                            a.issuer,
			AuthorizationEndpoint:             a.issuer + "/authorize",
			RegistrationEndpoint:              a.issuer + "/register",
			TokenEndpoint:                     a.issuer + "/token",
			ScopesSupported:                   a.settings.Scopes(),
			ResponseTypesSupported:            []string{"code"},
			GrantTypesSupported:               a.supportedGrantTypes(),
			TokenEndpointAuthMethodsSupported: []string{"none", "client_secret_post", "client_secret_basic"},
			CodeChallengeMethodsSupported:     []string{"S256"},
			RFC9207AuthorizationServerIssuerIdentificationMetadata: &oauth2.RFC9207AuthorizationServerIssuerIdentificationMetadata{
				AuthorizationResponseISSParameterSupported: true,
			},
		})
	case "POST " + base + "/register":
		return a.registerHTTP(w, r, "", "")
	case "GET " + base + "/authorize":
		q, err := parseValues(r.URL.RawQuery)
		if err != nil {
			a.refuseMalformed(q)
			return err
		}
		req, err := a.authorize(q)
		if err != nil {
			return err
		}

		a.setRequestCookie(w, req)
		renderPage(w, http.StatusOK, signinPage, pageData{review: review{RequestID: req.requestID}})
	case "POST " + signinPath, "POST " + finishPath:
		if r.Header.Get("Origin") != a.origin {
			return errDenied
		}
		form, err := readForm(w, r)
		if err != nil {
			return err
		}
		switch path {
		case signinPath:
			id := form.Get("request")
			browser := cookie(r, requestCookie(id))
			var data pageData
			data.review, data.FormOwner, err = a.signin(browser, id)
			if err != nil {
				data.review, data.FormOwner, err = a.signinUnattended(browser, id)
				data.TailnetOnly = true
			}
			if err != nil {
				return err
			}

			if origin := a.settings.Tailnet.Origin; origin != "" && data.Scopes == ScopeRead && (data.TailnetOnly || a.tailnetReviewable(id)) {
				data.TailnetApprove = origin + base + "/owner/approve"
			}
			renderPage(w, http.StatusOK, approvePage, data)
		case finishPath:
			location, err := a.finish(form.Get("owner"), cookie(r, requestCookie(form.Get("request"))))
			if err != nil {
				return err
			}

			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusSeeOther)
		}
	case "POST " + base + "/token":
		form, pair, err := a.token(w, r)
		a.auditToken(r, form, pair, err)
		if err != nil {
			return err
		}
		pair.Type = "Bearer"
		writeJSON(w, 200, pair)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
	return nil
}

// registerHTTP registers the client a request describes. Only the private
// listener names a device and its account, and so registers an upload client.
func (a *Authority) registerHTTP(w http.ResponseWriter, r *http.Request, node, account string) error {
	c, body, err := readRegistration(w, r)
	if err != nil {
		if a.settings.Audit != nil {
			reported := reportedRegistration(body)
			a.audit(AuditEvent{Event: "oauth_register", Outcome: "rejected", Reason: "body", ClientName: reported.Name, Redirect: reported.callback()})
		}
		return err
	}
	c.Node, c.Account = node, account
	// Only the hash is kept; the secret never expires.
	var clientSecret string
	if confidential(c.Auth) {
		clientSecret = secret()
		c.Secret = digest(clientSecret)
	}

	id, err := a.register(&c)
	if err != nil {
		return err
	}

	registered := map[string]any{
		"client_id": id, "client_name": c.Name, "redirect_uris": c.Redirects,
		"token_endpoint_auth_method": "none",
		"grant_types":                c.grantTypes(), "response_types": []string{"code"},
	}
	if clientSecret != "" {
		registered["token_endpoint_auth_method"] = c.Auth
		registered["client_secret"] = clientSecret
		registered["client_secret_expires_at"] = 0
	}
	if c.Node != "" {
		registered["scope"] = ScopeUpload
	}
	writeJSON(w, http.StatusCreated, registered)
	return nil
}

// token answers one token request and returns its form, nil when unread and
// for the audit line alone when malformed.
func (a *Authority) token(w http.ResponseWriter, r *http.Request) (url.Values, tokenPair, error) {
	if r.TLS == nil && !a.settings.BehindHTTPSProxy && strings.HasPrefix(a.issuer, "https://") {
		return nil, tokenPair{}, errDenied
	}

	form, err := readForm(w, r)
	if err != nil {
		return form, tokenPair{}, err
	}
	presented, err := readCredentials(r, form)
	if err != nil {
		return form, tokenPair{}, err
	}

	var pair tokenPair
	switch form.Get("grant_type") {
	case "authorization_code":
		pair, err = a.redeem(form, presented)
	case "refresh_token":
		pair, err = a.refresh(r.Context(), form, presented)
	default:
		return form, tokenPair{}, errInvalid
	}
	if errors.Is(err, errDenied) && presented == (credentials{method: "client_secret_basic"}) {
		// An empty Basic password authenticates no confidential client,
		// so this is a public client probing Basic, refused as before.
		return form, pair, errInvalid
	}
	return form, pair, err
}
