package mcpserver

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
)

const (
	unsubscribeTool = "unsubscribe"
	// errNoOneClick reports a message whose only unsubscribe targets are web
	// links without List-Unsubscribe-Post, which Croton never follows.
	errNoOneClick = "no_one_click"
	// errRefusedAddress reports a one-click host that resolves to an address
	// that is not public.
	errRefusedAddress = "refused_address"

	oneClickTimeout = 10 * time.Second
	oneClickBody    = "List-Unsubscribe=One-Click"
)

var errNonPublicAddress = errors.New("one-click host is not public")

// reservedRanges are not public though Go counts them global unicast:
// Tailscale's IPv4 CGNAT and IPv6 ULA ranges, "this network", benchmarking,
// reserved IPv4 and local-use NAT64.
var reservedRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b:1::/48"),
}

// IPv6 forms that carry an IPv4 address: well-known NAT64, 6to4 and
// IPv4-compatible.
var (
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour  = netip.MustParsePrefix("2002::/16")
	compatible = netip.MustParsePrefix("::/96")
)

// oneClickDialer opens the TLS connection for one one-click POST. Production
// uses dialPublicTLS; only tests substitute a dialer for their loopback
// server.
type oneClickDialer func(ctx context.Context, network, address string) (net.Conn, error)

// registerUnsubscribe adds unsubscribe on either transport. The client owns
// approval, including Always allow, so Croton sends no form and keeps no handle.
func registerUnsubscribe(server *mcp.Server, options Options, mail *bridge.Adapter, cfg bridge.ForwardConfig) {
	dial := options.oneClickDial
	if dial == nil {
		dial = dialPublicTLS
	}
	server.AddTool(&mcp.Tool{
		Name:        unsubscribeTool,
		Description: "Immediately leave the mailing list of one message by the method its List-Unsubscribe header advertises: one RFC 8058 one-click HTTPS POST when List-Unsubscribe-Post offers it, otherwise one plain message to its mailto: address through local Bridge. A web link without one-click is never followed and returns no_one_click. Call only for a message the user chose.",
		InputSchema: objectSchema(map[string]json.RawMessage{
			"messageId": stringSchema(maxMessageIDArgumentBytes),
		}, []string{"messageId"}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(true)},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return unsubscribe(ctx, mail, cfg, dial, toolArguments(req), options.Audit), nil
	})
}

// unsubscribe reads the selected message's list headers and uses the one
// method they advertise, writing one audit line.
func unsubscribe(ctx context.Context, mail *bridge.Adapter, cfg bridge.ForwardConfig, dial oneClickDialer, args json.RawMessage, audit *Auditor) *mcp.CallToolResult {
	refuse := func(code string) *mcp.CallToolResult {
		audit.ToolCall(unsubscribeTool, "error", code, false)
		return errorResult(code)
	}
	var in struct {
		MessageID string `json:"messageId"`
	}
	if !decodeArguments(args, &in) || !exactFields(args, "messageId") || !validMessageIdentifier(in.MessageID) {
		return refuse(errInvalidArgument)
	}
	if mail == nil {
		return refuse(errUnavailable)
	}

	offer, err := mail.ReadListUnsubscribe(ctx, in.MessageID)
	if err != nil {
		return refuse(mapAdapterError(err))
	}
	target, code := unsubscribeTarget(offer)
	if code != "" {
		return refuse(code)
	}
	if target.Scheme == "mailto" {
		message := forwardPreview{From: offer.Login, To: target.Opaque, Subject: "unsubscribe", Body: "unsubscribe"}
		return submitOnce(ctx, unsubscribeTool, mail, cfg, message, offer.ConnectionClosed, "", nil, audit)
	}

	// A remote bearer is rechecked just before the POST, which runs outside
	// its guard so a slow list server never holds the owner's authority.
	if !bridge.DispatchWrite(ctx, func() {}) {
		return refuse(errAccessDenied)
	}
	status, code := postOneClick(ctx, dial, target)
	if code != "" {
		return refuse(code)
	}
	outcome := "posted"
	if status == 0 {
		outcome = "unknown"
	}
	audit.ToolCall(unsubscribeTool, outcome, "", false)
	encoded, _ := json.Marshal(struct {
		Method  string `json:"method"`
		Outcome string `json:"outcome"`
		Status  int    `json:"status,omitempty"`
	}{"one_click", outcome, status})
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}}}
}

// unsubscribeTarget chooses the method one message advertises. It needs at
// most one List-Unsubscribe and one List-Unsubscribe-Post field. With a
// List-Unsubscribe-Post of exactly List-Unsubscribe=One-Click, the first web
// target is the one-click target and must be HTTPS. Otherwise the first
// mailto: target, which must name one bare mailbox, is used; its subject,
// body and other fields are ignored. Web targets alone are never followed.
// The returned mailto: URL holds the bare mailbox in Opaque.
func unsubscribeTarget(offer bridge.ListUnsubscribe) (*url.URL, string) {
	if len(offer.Targets) != 1 || len(offer.Post) > 1 {
		return nil, errUnsupported
	}
	targets, ok := listTargets(offer.Targets[0])
	if !ok {
		return nil, errUnsupported
	}
	oneClick := len(offer.Post) == 1 && strings.Trim(offer.Post[0], " \t") == oneClickBody

	var web, mailto *url.URL
	for _, raw := range targets {
		target, err := url.Parse(raw)
		if err != nil {
			return nil, errUnsupported
		}
		switch {
		case (target.Scheme == "https" || target.Scheme == "http") && web == nil:
			web = target
		case target.Scheme == "mailto" && mailto == nil:
			mailto = target
		}
	}
	switch {
	case web != nil && oneClick:
		if web.Scheme != "https" || web.Opaque != "" || web.User != nil || web.Hostname() == "" {
			return nil, errUnsupported
		}
		web.Fragment, web.RawFragment = "", ""
		return web, ""
	case mailto != nil:
		address, err := url.PathUnescape(mailto.Opaque)
		if err != nil || !bridge.ValidForwardMailbox(address) {
			return nil, errUnsupported
		}
		return &url.URL{Scheme: "mailto", Opaque: address}, ""
	case web != nil:
		return nil, errNoOneClick
	}
	return nil, errUnsupported
}

// listTargets splits one unfolded List-Unsubscribe value into its
// angle-bracketed, comma-separated URIs (RFC 2369), dropping whitespace
// inside the brackets. Anything else, such as a comment, is refused.
func listTargets(value string) ([]string, bool) {
	var targets []string
	rest := strings.TrimLeft(value, " \t")
	for {
		if !strings.HasPrefix(rest, "<") {
			return nil, false
		}
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return nil, false
		}
		targets = append(targets, strings.NewReplacer(" ", "", "\t", "").Replace(rest[1:end]))
		rest = strings.TrimLeft(rest[end+1:], " \t")
		if rest == "" {
			return targets, true
		}
		var comma bool
		if rest, comma = strings.CutPrefix(rest, ","); !comma {
			return nil, false
		}
		rest = strings.TrimLeft(rest, " \t")
	}
}

// postOneClick sends exactly one RFC 8058 POST to target. It follows no
// redirect, keeps no cookie, sends no credential and gives up after
// oneClickTimeout. It returns the response status, or 0 when the request
// was written but no response arrived, so the list may have acted on it.
// A failure before the request was written returns a code.
func postOneClick(ctx context.Context, dial oneClickDialer, target *url.URL) (int, string) {
	client := &http.Client{
		Transport: &http.Transport{
			DialTLSContext:         dial,
			DisableKeepAlives:      true,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       oneClickTimeout,
	}
	var written atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) {
		written.Store(info.Err == nil)
	}})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), strings.NewReader(oneClickBody))
	if err != nil {
		return 0, errUnsupported
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	response, err := client.Do(request)
	switch {
	case errors.Is(err, errNonPublicAddress):
		return 0, errRefusedAddress
	case err != nil && written.Load():
		return 0, ""
	case err != nil:
		return 0, errUnavailable
	}
	_ = response.Body.Close()
	return response.StatusCode, ""
}

// dialPublicTLS resolves the host once, refuses it unless every address is
// public, then connects to those addresses only, so a second lookup cannot
// substitute another, and verifies the host's certificate against the system
// roots.
func dialPublicTLS(ctx context.Context, _, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, resolved := range addresses {
		if !publicAddress(resolved) {
			return nil, errNonPublicAddress
		}
	}

	var dialer net.Dialer
	var conn net.Conn
	err = &net.AddrError{Err: "no address", Addr: host}
	for _, resolved := range addresses {
		if conn, err = dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(resolved.Unmap(), uint16(number)).String()); err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	session := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := session.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return session, nil
}

// publicAddress refuses loopback, private, link-local, tailnet, multicast,
// unspecified and reserved addresses, and an IPv6 address whose embedded
// IPv4 address it refuses, IPv4-mapped forms included.
func publicAddress(address netip.Addr) bool {
	address = address.Unmap()
	bytes := address.As16()
	switch {
	case address.Is6() && (nat64.Contains(address) || compatible.Contains(address)):
		return publicAddress(netip.AddrFrom4([4]byte(bytes[12:])))
	case sixToFour.Contains(address):
		return publicAddress(netip.AddrFrom4([4]byte(bytes[2:6])))
	case !address.IsGlobalUnicast() || address.IsPrivate():
		return false
	}
	for _, reserved := range reservedRanges {
		if reserved.Contains(address) {
			return false
		}
	}
	return true
}
