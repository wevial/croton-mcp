package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/oauth2"
)

const (
	uploadScope = "draft.upload"
	uploadPath  = "/owner/agent-upload"
)

var (
	errKeychainMissing     = errors.New("no upload pairing for this destination")
	errKeychainUnavailable = errors.New("macOS Keychain unavailable")
	errUploadRecord        = errors.New("stored upload pairing invalid")
	errUploadStore         = errors.New("cannot store the upload pairing in the Keychain")
	errUploadToken         = errors.New("upload token request failed")

	uploadClientID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

	// Redirects would carry the form to another endpoint.
	uploadClient = &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
)

// keychain holds one item per upload destination. load returns
// errKeychainMissing when no item exists.
type keychain interface {
	load(account string) ([]byte, error)
	store(account string, data []byte) error
	remove(account string) error
}

// uploadPairing is the only persisted state; access tokens stay in memory.
type uploadPairing struct {
	Issuer      string `json:"issuer"`
	Destination string `json:"destination"`
	ClientID    string `json:"client_id"`
	Refresh     string `json:"refresh_token"`
}

type uploadTokens struct {
	Access  string `json:"access_token"`
	Type    string `json:"token_type"`
	Refresh string `json:"refresh_token"`
	Scope   string `json:"scope"`
}

func runUpload(ctx context.Context, command string, args []string, tty io.Writer, client *http.Client, open func() (keychain, error)) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	destination := flags.String("destination", "", "private upload URL")
	issuer := new(string)
	if command == "upload-pair" {
		flags.StringVar(issuer, "issuer", "", "OAuth issuer of the Croton server")
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("invalid arguments")
	}

	if command == "upload-unpair" {
		if u, ok := uploadURL(*destination); !ok || !strings.HasSuffix(u.Path, uploadPath) {
			return errors.New("use --destination with the HTTPS upload URL you paired")
		}
		store, err := open()
		if err != nil {
			return err
		}
		return unpairUpload(tty, store, *destination)
	}

	register, err := uploadTarget(*issuer, *destination)
	if err != nil {
		return err
	}
	store, err := open()
	if err != nil {
		return err
	}
	return pairUpload(ctx, tty, client, store, *issuer, *destination, register)
}

// uploadURL accepts only an HTTPS URL already in canonical form, with a
// clean path and no userinfo, query or fragment.
func uploadURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	return u, err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery &&
		u.Fragment == "" && u.RawPath == "" && u.String() == raw && (u.Path == "" || (u.Path != "/" && path.Clean(u.Path) == u.Path))
}

// uploadTarget pins the destination to the issuer's base path and returns
// the registration endpoint on the destination's private origin.
func uploadTarget(issuer, destination string) (string, error) {
	i, ok := uploadURL(issuer)
	d, okDestination := uploadURL(destination)
	if !ok || !okDestination || d.Path != i.Path+uploadPath {
		return "", errors.New("use --issuer and --destination as HTTPS URLs with the same base path, the destination ending in " + uploadPath)
	}
	return strings.TrimSuffix(destination, uploadPath) + "/register", nil
}

func pairUpload(ctx context.Context, tty io.Writer, client *http.Client, store keychain, issuer, destination, register string) error {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return errors.New("loopback callback unavailable")
	}
	defer listener.Close()
	redirect := "http://" + listener.Addr().String() + "/callback"

	body, err := json.Marshal(map[string]any{
		"application_type": "native", "client_name": "croton-mcp upload", "redirect_uris": []string{redirect},
		"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"},
	})
	if err != nil {
		return err
	}
	var registered struct {
		ClientID string `json:"client_id"`
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, register, bytes.NewReader(body))
	if err == nil {
		request.Header.Set("Content-Type", "application/json")
		err = exchangeJSON(client, request, http.StatusCreated, &registered)
	}
	if err != nil || !uploadClientID.MatchString(registered.ClientID) {
		return errors.New("upload registration failed. Run `croton-mcp pair` on the server, then retry")
	}

	verifier, state := oauth2.GenerateVerifier(), rand.Text()
	authorize := issuer + "/authorize?" + url.Values{
		"client_id": {registered.ClientID}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {uploadScope},
		"code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"},
		"resource": {destination}, "state": {state},
	}.Encode()
	fmt.Fprintf(tty, "Open this URL in a browser on this Mac:\n\n%s\n\nThen run `croton-mcp approve` on the server, check that it shows the same code as the browser, approve, and select Continue after approval.\n", authorize)

	code, err := awaitUploadCallback(ctx, listener, state, issuer)
	if err != nil {
		return err
	}
	tokens, err := requestUploadToken(ctx, client, issuer, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {registered.ClientID},
		"redirect_uri": {redirect}, "resource": {destination}, "code_verifier": {verifier},
	})
	if err != nil {
		return err
	}
	if err := saveUpload(store, uploadPairing{Issuer: issuer, Destination: destination, ClientID: registered.ClientID, Refresh: tokens.Refresh}); err != nil {
		fmt.Fprintf(tty, "The server issued upload client %s, but this Mac did not keep it. Run `croton-mcp unpair %s` on the server to revoke it.\n", registered.ClientID, registered.ClientID)
		return err
	}

	fmt.Fprintf(tty, "Paired upload client %s. The server owner can revoke it with `croton-mcp unpair %s` on the server.\n", registered.ClientID, registered.ClientID)
	return nil
}

// awaitUploadCallback serves one callback; any other answer ends pairing.
func awaitUploadCallback(ctx context.Context, listener net.Listener, state, issuer string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	result := make(chan string, 1)
	var answered atomic.Bool
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/callback" {
				http.NotFound(w, r)
				return
			}
			if !answered.CompareAndSwap(false, true) {
				http.Error(w, "Pairing already answered.", http.StatusGone)
				return
			}

			code := ""
			query, err := url.ParseQuery(r.URL.RawQuery)
			if err == nil && r.Method == http.MethodGet && !query.Has("error") &&
				len(query["code"]) == 1 && len(query["state"]) == 1 && len(query["iss"]) == 1 &&
				subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(state)) == 1 && query.Get("iss") == issuer {
				code = query.Get("code")
			}
			page, status := "Pairing failed. Return to the terminal.\n", http.StatusBadRequest
			if code != "" {
				page, status = "Approved. Return to the terminal.\n", http.StatusOK
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, page)
			result <- code
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { _ = server.Serve(listener) }()
	defer func() {
		drain, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if server.Shutdown(drain) != nil {
			_ = server.Close()
		}
	}()

	select {
	case code := <-result:
		if code == "" {
			return "", errors.New("upload pairing callback rejected")
		}
		return code, nil
	case <-ctx.Done():
		return "", errors.New("upload pairing timed out")
	}
}

// rotateUpload redeems the stored refresh token for an access token. The
// server revokes a reused refresh token, so the new one is stored first.
func rotateUpload(ctx context.Context, client *http.Client, store keychain, destination string) (string, error) {
	pairing, err := loadUpload(store, destination)
	if err != nil {
		return "", err
	}
	if _, err := uploadTarget(pairing.Issuer, destination); err != nil || !uploadClientID.MatchString(pairing.ClientID) || pairing.Refresh == "" {
		return "", errUploadRecord
	}

	tokens, err := requestUploadToken(ctx, client, pairing.Issuer, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {pairing.Refresh}, "client_id": {pairing.ClientID}, "resource": {destination},
	})
	if err != nil {
		return "", err
	}
	pairing.Refresh = tokens.Refresh
	if err := saveUpload(store, pairing); err != nil {
		return "", err
	}
	return tokens.Access, nil
}

func unpairUpload(tty io.Writer, store keychain, destination string) error {
	pairing, err := loadUpload(store, destination)
	if err != nil && !errors.Is(err, errUploadRecord) {
		return err
	}
	if err := store.remove(destination); err != nil {
		return err
	}

	fmt.Fprintln(tty, "Removed this Mac's upload pairing for "+destination+".")
	if uploadClientID.MatchString(pairing.ClientID) {
		fmt.Fprintf(tty, "Run `croton-mcp unpair %s` on the server to revoke it there.\n", pairing.ClientID)
	} else {
		fmt.Fprintln(tty, "Run `croton-mcp clients` on the server to find and revoke it there.")
	}
	return nil
}

func loadUpload(store keychain, destination string) (uploadPairing, error) {
	data, err := store.load(destination)
	if err != nil {
		if errors.Is(err, errKeychainMissing) {
			return uploadPairing{}, errKeychainMissing
		}
		return uploadPairing{}, errKeychainUnavailable
	}
	defer clear(data)

	var pairing uploadPairing
	if json.Unmarshal(data, &pairing) != nil || pairing.Destination != destination {
		return uploadPairing{}, errUploadRecord
	}
	return pairing, nil
}

func saveUpload(store keychain, pairing uploadPairing) error {
	data, err := json.Marshal(pairing)
	if err != nil {
		return errUploadStore
	}
	defer clear(data)

	if store.store(pairing.Destination, data) != nil {
		return errUploadStore
	}
	return nil
}

func requestUploadToken(ctx context.Context, client *http.Client, issuer string, form url.Values) (uploadTokens, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		return uploadTokens{}, errUploadToken
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	var tokens uploadTokens
	if exchangeJSON(client, request, http.StatusOK, &tokens) != nil || !strings.EqualFold(tokens.Type, "Bearer") ||
		tokens.Scope != uploadScope || tokens.Access == "" || tokens.Refresh == "" {
		return uploadTokens{}, errUploadToken
	}
	return tokens, nil
}

// exchangeJSON decodes a bounded JSON reply that has the wanted status.
func exchangeJSON(client *http.Client, request *http.Request, status int, reply any) error {
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	if response.StatusCode != status {
		return errors.New("unexpected status")
	}
	return json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(reply)
}
