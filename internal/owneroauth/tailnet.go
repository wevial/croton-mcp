package owneroauth

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"time"

	"authelia.com/provider/oauth2"
)

// Tailnet lets the owner approve a read-only request from a browser on their
// tailnet, with or without a terminal pairing window. Only the dedicated
// private listener serves its handler.
type Tailnet struct {
	Origin    string // HTTPS origin of the private listener
	CLI       string // Tailscale CLI on the serving node
	TailnetID string // stable tailnet ID the local daemon must report
	Owner     int64  // Tailscale user ID of the owner
}

const tailnetLookupTimeout = 2 * time.Second
const maxTailnetReplyBytes = 1 << 20

var errTailnetReply = errors.New("tailscale reply too large")

// Embedding bytes.Buffer would let io.Copy bypass the limit through ReadFrom.
type limitedBuffer struct{ data bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > maxTailnetReplyBytes {
		return 0, errTailnetReply
	}
	return b.data.Write(p)
}

func (a *Authority) tailscale(ctx context.Context, target any, args ...string) bool {
	var out limitedBuffer
	cmd := exec.CommandContext(ctx, a.settings.Tailnet.CLI, args...)
	cmd.WaitDelay = 100 * time.Millisecond
	cmd.Stdout = &out
	// Names are case-sensitive, and duplicates are rejected.
	return cmd.Run() == nil && jsonv2.Unmarshal(out.data.Bytes(), target) == nil
}

// tailnetOwner reports whether tailnetPeer verifies the peer.
func (a *Authority) tailnetOwner(ctx context.Context, remote string) bool {
	_, ok := a.tailnetPeer(ctx, remote)
	return ok
}

// tailnetPeer identifies the peer of the accepted connection, never a header,
// and returns its stable node ID. The peer must be another untagged, unshared
// node of the configured owner, and the local daemon must still be running in
// the configured tailnet.
func (a *Authority) tailnetPeer(ctx context.Context, remote string) (string, bool) {
	peer, err := netip.ParseAddrPort(remote)
	if err != nil || peer.Addr().Zone() != "" {
		return "", false
	}

	ctx, cancel := context.WithTimeout(ctx, tailnetLookupTimeout)
	defer cancel()
	select {
	case a.lookups <- struct{}{}:
		defer func() { <-a.lookups }()
	case <-ctx.Done():
		return "", false
	}

	var status struct {
		BackendState   string
		Self           *struct{ ID string }
		CurrentTailnet *struct{ StableID string }
	}
	var whois struct {
		Node *struct {
			StableID     string
			User, Sharer int64
			Tags         []string
			Hostinfo     *struct{ ShareeNode bool }
		}
		UserProfile *struct{ ID int64 }
	}
	if !a.tailscale(ctx, &status, "status", "--json", "--peers=false") || !a.tailscale(ctx, &whois, "whois", "--json", peer.String()) {
		return "", false
	}

	t := a.settings.Tailnet
	node := whois.Node
	owner := status.BackendState == "Running" && status.Self != nil && status.CurrentTailnet != nil &&
		matches(t.TailnetID, status.CurrentTailnet.StableID) &&
		node != nil && whois.UserProfile != nil && status.Self.ID != "" && node.StableID != "" && node.StableID != status.Self.ID &&
		len(node.Tags) == 0 && node.Sharer == 0 && (node.Hostinfo == nil || !node.Hostinfo.ShareeNode) && t.Owner > 0 && node.User == t.Owner && whois.UserProfile.ID == t.Owner
	if !owner {
		return "", false
	}
	return node.StableID, true
}

// PrivateHandler serves approval, upload client registration and, with
// uploads, the draft upload page and the paired Mac's upload intake on the
// dedicated tailnet listener. Each request checks its peer, and only POST
// can approve, register or upload.
func (a *Authority) PrivateHandler(uploads DraftUploads) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.serve(w, r, func(w http.ResponseWriter, r *http.Request) error {
			switch r.URL.EscapedPath() {
			case a.settings.BasePath + "/owner/draft-upload":
				a.routeUpload(w, r, uploads)
				return nil
			case a.settings.BasePath + "/owner/agent-upload":
				a.routeAgentUpload(w, r, uploads)
				return nil
			case a.settings.BasePath + "/register":
				return a.registerUpload(w, r)
			}
			return a.routePrivate(w, r)
		})
	})
}

// registerUpload registers a native client for draft.upload alone, bound to
// the owner's device that sent it over TLS to the private origin's exact Host.
// A browser's cross-origin request carries another Origin and is refused.
func (a *Authority) registerUpload(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusNotFound)
		return nil
	}
	t := a.settings.Tailnet
	if origins := r.Header.Values("Origin"); a.uploadResource() == "" || r.TLS == nil || "https://"+r.Host != t.Origin || len(origins) > 1 || len(origins) == 1 && origins[0] != t.Origin {
		return errDenied
	}
	node, ok := a.tailnetPeer(r.Context(), r.RemoteAddr)
	if !ok {
		return errDenied
	}
	return a.registerHTTP(w, r, node, "user "+strconv.FormatInt(t.Owner, 10)+" in tailnet "+t.TailnetID)
}

func (a *Authority) routePrivate(w http.ResponseWriter, r *http.Request) error {
	approvePath := a.settings.BasePath + "/owner/approve"
	if r.URL.EscapedPath() != approvePath || (r.Method != http.MethodGet && r.Method != http.MethodPost) {
		w.WriteHeader(http.StatusNotFound)
		return nil
	}
	if r.TLS == nil || (r.Method == http.MethodPost && r.Header.Get("Origin") != a.settings.Tailnet.Origin) || !a.tailnetOwner(r.Context(), r.RemoteAddr) {
		return errDenied
	}

	if r.Method == http.MethodGet {
		reviews := a.tailnetReviews()
		if len(reviews) == 0 {
			return errDenied
		}

		renderPage(w, http.StatusOK, privateApprovePage, pageData{Reviews: reviews})
		return nil
	}

	form, err := readForm(w, r)
	if err != nil {
		return err
	}
	switch form.Get("decision") {
	case "approve":
		if err := a.approve(r.Context(), form.Get("request"), form.Get("code"), nil, true); err != nil {
			return err
		}
		renderPage(w, http.StatusOK, privateApprovedPage, pageData{})
	case "deny":
		closed, err := a.deny(form.Get("request"))
		if err != nil {
			return err
		}
		renderPage(w, http.StatusOK, privateDeniedPage, pageData{TailnetOnly: !closed})
	default:
		return errInvalid
	}
	return nil
}

// tailnetReviewable reports whether the private page may act on the terminal
// request with id.
func (a *Authority) tailnetReviewable(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	r := a.requests[id]
	return r != nil && r.signed && a.admitting(r)
}

// tailnetReviews lists the read-only requests the owner may approve here.
func (a *Authority) tailnetReviews() []review {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lane.Lock()
	defer a.lane.Unlock()

	var reviews []review
	a.pruneRequests()
	for _, r := range a.requests {
		if r.signed && a.admitting(r) && slices.Equal(r.Scopes, oauth2.Arguments{ScopeRead}) {
			reviews = append(reviews, r.details())
		}
	}
	a.pruneUnattended()
	for _, u := range a.unattended {
		if u.request != nil && !u.approved {
			reviews = append(reviews, u.request.details())
		}
	}
	return reviews
}

// deny closes the open window that admitted the request and drops its pending
// requests, or drops the unattended registration, so the waiting browser
// cannot collect a code. It reports whether it closed the pairing window.
func (a *Authority) deny(id string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lane.Lock()
	defer a.lane.Unlock()

	a.pruneRequests()
	if r := a.requests[id]; r != nil && r.signed && a.admitting(r) {
		a.audit(AuditEvent{Event: "oauth_deny", ClientID: r.Client, ClientName: r.name, Redirect: r.Redirect})
		a.window = window{}
		maps.DeleteFunc(a.requests, func(_ string, other *authorization) bool { return other.window == r.window })
		a.forgetWindow()
		return true, nil
	}
	u := a.unattendedRequest(id)
	if u == nil {
		return false, errDenied
	}
	a.audit(AuditEvent{Event: "oauth_deny", ClientID: u.request.Client, ClientName: u.Name, Redirect: u.request.Redirect})
	delete(a.unattended, u.request.Client)
	a.forgetPending(u.request.Client)
	return false, nil
}
