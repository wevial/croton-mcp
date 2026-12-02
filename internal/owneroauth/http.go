package owneroauth

import (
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

// ownerCookie carries the paired browser's proof to the authorization endpoint.
const ownerCookie = "croton-owner"

func AuthorizationMetadataPath(basePath string) string {
	return "/.well-known/oauth-authorization-server" + basePath
}

func ResourceMetadataPath(basePath string) string {
	return "/.well-known/oauth-protected-resource" + basePath + "/mcp"
}

var errInvalid = errors.New("invalid request")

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

// setOwnerCookie lets a full window keep a registration whose authorization
// the paired browser started. Only tailnet approval lets a full window replace
// registrations, and a base path with a semicolon cannot scope the cookie.
func (a *Authority) setOwnerCookie(w http.ResponseWriter, owner string) {
	path := a.settings.BasePath + "/authorize"
	if a.settings.Tailnet.Origin == "" || strings.Contains(path, ";") {
		return
	}

	seconds := 1 + (uint64(a.settings.PairingWindow)-1)/uint64(time.Second)
	http.SetCookie(w, &http.Cookie{
		Name: ownerCookie, Value: owner, Path: path,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(seconds),
	})
}

func (a *Authority) setRequestCookie(w http.ResponseWriter, req *authorization) {
	// Both durations are positive. Their sum fits in uint64 even when it
	// exceeds time.Duration, and Max-Age must round up to a whole second.
	window := a.settings.PairingWindow
	if req.owner != "" {
		window = unattendedLifetime
	}
	lifetime := uint64(window) + uint64(a.settings.CodeLifetime)
	seconds := 1 + (lifetime-1)/uint64(time.Second)

	path := a.settings.BasePath + "/owner/"
	if strings.Contains(path, ";") {
		// Cookie Path forbids semicolons, so let the browser default to the authorization endpoint's directory.
		path = ""
	}

	http.SetCookie(w, &http.Cookie{
		Name: requestCookiePrefix + req.requestID, Value: req.browser, Path: path,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(seconds),
	})
}

func parseValues(raw string) (url.Values, error) {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return nil, errInvalid
	}
	for _, values := range q {
		if len(values) != 1 {
			return nil, errInvalid
		}
	}
	return q, nil
}

func readBody(w http.ResponseWriter, r *http.Request, contentType string) ([]byte, error) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != contentType || r.URL.RawQuery != "" {
		return nil, errInvalid
	}

	return io.ReadAll(http.MaxBytesReader(w, r.Body, stdioframe.MaxFrameBytes))
}

func readForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	body, err := readBody(w, r, "application/x-www-form-urlencoded")
	if err != nil {
		return nil, err
	}

	return parseValues(string(body))
}

func readRegistration(w http.ResponseWriter, r *http.Request) (registration, error) {
	body, err := readBody(w, r, "application/json")
	if err != nil {
		return registration{}, err
	}

	var metadata map[string]json.RawMessage
	if !strictjson.DecodeValue(body, stdioframe.MaxFrameBytes, &metadata) {
		return registration{}, errInvalid
	}

	var c registration
	for key, value := range metadata {
		var field any
		switch {
		case strings.EqualFold(key, "client_name"):
			field = &c.Name
		case strings.EqualFold(key, "redirect_uris"):
			field = &c.Redirects
		case strings.EqualFold(key, "application_type"):
			field = &c.Application
		case strings.EqualFold(key, "token_endpoint_auth_method"):
			field = &c.Auth
		case strings.EqualFold(key, "grant_types"):
			field = &c.Grants
		case strings.EqualFold(key, "response_types"):
			field = &c.Responses
		default:
			continue
		}

		if string(value) == "null" || json.Unmarshal(value, field) != nil {
			return registration{}, errInvalid
		}
	}

	return c, nil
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
	case errors.Is(err, oauth2.ErrInvalidScope):
		writeJSON(w, 400, map[string]string{"error": "invalid_scope"})
	case errors.Is(err, errDenied) && r.URL.EscapedPath() == a.settings.BasePath+"/token":
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
	case errors.Is(err, errDenied):
		path := r.URL.EscapedPath()
		base := a.settings.BasePath
		if path == base+"/authorize" || strings.HasPrefix(path, base+"/owner/") {
			renderPage(w, http.StatusForbidden, refusedPage, pageData{})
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
	pairPath := base + "/owner/pair"
	signinPath := base + "/owner/signin"
	finishPath := base + "/owner/finish"
	path := r.URL.EscapedPath()

	switch r.Method + " " + path {
	case "GET " + ResourceMetadataPath(base), "GET " + ResourceMetadataPath(escapedBase):
		// Clients use this list to request basic access automatically.
		writeJSON(w, http.StatusOK, map[string]any{
			"resource": a.issuer + "/mcp", "authorization_servers": []string{a.issuer},
			"bearer_methods_supported": []string{"header"}, "scopes_supported": []string{ScopeRead},
		})
	case "GET " + AuthorizationMetadataPath(base), "GET " + AuthorizationMetadataPath(escapedBase):
		writeJSON(w, http.StatusOK, oauth2.OAuth2AuthorizationServerMetadata{
			Issuer:                            a.issuer,
			AuthorizationEndpoint:             a.issuer + "/authorize",
			RegistrationEndpoint:              a.issuer + "/register",
			TokenEndpoint:                     a.issuer + "/token",
			ScopesSupported:                   a.settings.supportedScopes(),
			ResponseTypesSupported:            []string{"code"},
			GrantTypesSupported:               a.supportedGrantTypes(),
			TokenEndpointAuthMethodsSupported: []string{"none"},
			CodeChallengeMethodsSupported:     []string{"S256"},
			RFC9207AuthorizationServerIssuerIdentificationMetadata: &oauth2.RFC9207AuthorizationServerIssuerIdentificationMetadata{
				AuthorizationResponseISSParameterSupported: true,
			},
		})
	case "POST " + base + "/register":
		c, err := readRegistration(w, r)
		if err != nil {
			return err
		}

		id, err := a.register(c)
		if err != nil {
			return err
		}

		writeJSON(w, http.StatusCreated, map[string]any{
			"client_id": id, "client_name": c.Name, "redirect_uris": c.Redirects,
			"token_endpoint_auth_method": "none",
			"grant_types":                c.grantTypes(), "response_types": []string{"code"},
		})
	case "GET " + base + "/authorize":
		q, err := parseValues(r.URL.RawQuery)
		if err != nil {
			return err
		}
		req, err := a.authorize(q, cookie(r, ownerCookie))
		if err != nil {
			return err
		}

		a.setRequestCookie(w, req)
		renderPage(w, http.StatusOK, signinPage, pageData{review: review{RequestID: req.requestID}})
	case "GET " + pairPath:
		a.mu.Lock()
		open := a.openWindow() && a.window.handoff != "" && a.settings.Now().Before(a.window.handoffExpires)
		a.mu.Unlock()
		if !open {
			return errDenied
		}

		renderPage(w, http.StatusOK, pairPage, pageData{})
	case "POST " + pairPath, "POST " + signinPath, "POST " + finishPath:
		if r.Header.Get("Origin") != a.origin {
			return errDenied
		}
		form, err := readForm(w, r)
		if err != nil {
			return err
		}
		switch path {
		case pairPath:
			owner, err := a.claim(form.Get("handoff"))
			if err != nil {
				return err
			}
			a.setOwnerCookie(w, owner)

			renderPage(w, http.StatusOK, pairedPage, pageData{PairedOwner: owner})
		case signinPath:
			owner := form.Get("owner")
			id := form.Get("request")
			browser := cookie(r, requestCookiePrefix+id)
			details, err := a.signin(owner, browser, id)
			data := pageData{review: details, FormOwner: owner}
			if err != nil {
				data.review, data.FormOwner, err = a.signinUnattended(browser, id)
				data.TailnetOnly = true
			}
			if err != nil {
				return err
			}

			if origin := a.settings.Tailnet.Origin; origin != "" && data.Scopes == ScopeRead {
				data.TailnetApprove = origin + base + "/owner/approve"
			}
			renderPage(w, http.StatusOK, approvePage, data)
		case finishPath:
			location, err := a.finish(form.Get("owner"), cookie(r, requestCookiePrefix+form.Get("request")))
			if err != nil {
				return err
			}

			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusSeeOther)
		}
	case "POST " + base + "/token":
		if r.TLS == nil && !a.settings.BehindHTTPSProxy && strings.HasPrefix(a.issuer, "https://") {
			return errDenied
		}

		form, err := readForm(w, r)
		if err != nil {
			return err
		}
		if r.Header.Get("Authorization") != "" {
			return errInvalid
		}

		var pair tokenPair
		switch form.Get("grant_type") {
		case "authorization_code":
			pair, err = a.redeem(form)
		case "refresh_token":
			pair, err = a.refresh(r.Context(), form)
		default:
			return errInvalid
		}
		if err != nil {
			return err
		}
		pair.Type = "Bearer"
		pair.ExpiresIn = int64(a.settings.AccessLifetime / time.Second)
		writeJSON(w, 200, pair)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
	return nil
}
