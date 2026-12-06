package mcpserver

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"golang.org/x/net/idna"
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
	// maxOneClickResponseBytes bounds all of the response read back,
	// including bytes buffered past the final status line.
	maxOneClickResponseBytes = 16 << 10
	// maxUnsubscribeBodyBytes bounds a mailto: body command.
	maxUnsubscribeBodyBytes = 1024
)

var errNonPublicAddress = errors.New("one-click host is not public")

// reservedRanges are not public though Go counts them global unicast:
// Tailscale's IPv4 CGNAT and IPv6 ULA ranges, "this network", benchmarking,
// reserved IPv4, local-use NAT64 and deprecated IPv6 site-local.
var reservedRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("fec0::/10"),
}

// IPv6 forms that carry an IPv4 address: well-known NAT64, 6to4 and
// IPv4-compatible.
var (
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour  = netip.MustParsePrefix("2002::/16")
	compatible = netip.MustParsePrefix("::/96")
)

// oneClickDialer opens the TLS connection for one one-click POST.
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
		audit.ToolCall(ctx, unsubscribeTool, "error", code, false)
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
		message, code := mailtoMessage(target)
		message.From = offer.Login
		return submitOnce(ctx, unsubscribeTool, mail, cfg, message, offer.ConnectionClosed, code, nil, audit)
	}

	status, code := postOneClick(ctx, dial, target)
	if code != "" {
		return refuse(code)
	}
	outcome := "posted"
	if status == 0 {
		outcome = "unknown"
	}
	audit.ToolCall(ctx, unsubscribeTool, outcome, "", false)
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
// mailto: target, which must parse with no authority or path and name one
// bare mailbox before its query or, with
// nothing there, in its only to field, is used. Web targets alone are never
// followed. The returned mailto: URL holds the bare mailbox in Opaque and
// keeps the URI's query.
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
	var mailtoSeen bool
	for _, raw := range targets {
		// The first mailto: URI is refused only if it is chosen: one that
		// does not parse, or has an authority or path, which RFC 6068
		// forbids, cannot stop one-click.
		if scheme, rest, colon := strings.Cut(raw, ":"); colon && strings.EqualFold(scheme, "mailto") {
			if !mailtoSeen {
				mailtoSeen = true
				if target, err := url.Parse(raw); err == nil && validQuery(target.RawQuery) && !strings.HasPrefix(rest, "/") {
					mailto = target
				}
			}
			continue
		}
		// Every entry must be an absolute URI: a relative reference, such as
		// a bare mailto token, is refused rather than skipped. url.Parse
		// leaves an opaque part, as in urn:example:%zz, unchecked; it never
		// holds a '?', so the query check covers its path characters.
		target, err := url.Parse(raw)
		if err != nil || target.Scheme == "" || !validQuery(target.Opaque) || !validQuery(target.RawQuery) {
			return nil, errUnsupported
		}
		if (target.Scheme == "https" || target.Scheme == "http") && web == nil {
			web = target
		}
	}
	switch {
	case web != nil && oneClick:
		if web.Scheme != "https" || web.User != nil || web.Hostname() == "" {
			return nil, errUnsupported
		}
		if host, port := web.Hostname(), web.Port(); !isASCII(host) {
			ascii, ok := asciiDomain(host)
			if !ok {
				return nil, errUnsupported
			}
			web.Host = ascii
			if port != "" {
				web.Host = net.JoinHostPort(ascii, port)
			}
		}
		return web, ""
	case mailtoSeen && mailto == nil:
		return nil, errUnsupported
	case mailto != nil:
		address, err := url.PathUnescape(mailto.Opaque)
		if address == "" && err == nil {
			var to []string
			for field := range strings.SplitSeq(mailto.RawQuery, "&") {
				name, value, _ := strings.Cut(field, "=")
				if name, _ = url.PathUnescape(name); strings.EqualFold(name, "to") {
					to = append(to, value)
				}
			}
			if len(to) == 1 {
				address, err = url.PathUnescape(to[0])
			}
		}
		if local, domain, found := strings.Cut(address, "@"); found && !isASCII(domain) && err == nil {
			ascii, ok := asciiDomain(domain)
			if !ok {
				return nil, errUnsupported
			}
			address = local + "@" + ascii
		}
		if err != nil || !bridge.ValidForwardMailbox(address) {
			return nil, errUnsupported
		}
		return &url.URL{Scheme: "mailto", Opaque: address, RawQuery: mailto.RawQuery}, ""
	case web != nil:
		return nil, errNoOneClick
	}
	return nil, errUnsupported
}

// validQuery reports whether query holds only RFC 3986 query characters and
// complete percent escapes. url.Parse keeps the raw query unchecked, and a
// one-click request sends it verbatim.
func validQuery(query string) bool {
	for i := 0; i < len(query); i++ {
		switch c := query[i]; {
		case c == '%':
			if i+2 >= len(query) || !isHex(query[i+1]) || !isHex(query[i+2]) {
				return false
			}
			i += 2
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', strings.IndexByte("-._~!$&'()*+,;=:@/?", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func isASCII(text string) bool {
	return !strings.ContainsFunc(text, func(r rune) bool { return r >= utf8.RuneSelf })
}

// asciiDomain converts an internationalized domain name to the ASCII form
// that is looked up, verified and addressed (RFC 5891). It fails on a name
// that does not convert or converts to nothing.
func asciiDomain(name string) (string, bool) {
	ascii, err := idna.Lookup.ToASCII(name)
	return ascii, err == nil && ascii != ""
}

// mailtoMessage addresses one plain message to the mailto: target's one
// mailbox. Its subject and body come from the URI's subject and body fields
// (RFC 6068), as list managers such as Sympa expect, or are "unsubscribe"
// when absent or empty; every other field, such as cc, is ignored. The
// subject must fit maxSendSubjectBytes and the body maxUnsubscribeBodyBytes,
// both valid UTF-8 without control characters other than a tab, or a CRLF
// or LF line end in the body.
func mailtoMessage(target *url.URL) (forwardPreview, string) {
	fields := map[string]string{}
	for field := range strings.SplitSeq(target.RawQuery, "&") {
		name, value, _ := strings.Cut(field, "=")
		name, err := url.PathUnescape(name)
		if err != nil {
			return forwardPreview{}, errUnsupported
		}
		name = strings.ToLower(name)
		if _, seen := fields[name]; seen || name != "subject" && name != "body" {
			continue
		}
		if fields[name], err = url.PathUnescape(value); err != nil {
			return forwardPreview{}, errUnsupported
		}
	}
	subject := cmp.Or(fields["subject"], "unsubscribe")
	decoded := cmp.Or(fields["body"], "unsubscribe")
	body := strings.ReplaceAll(decoded, "\r\n", "\n")
	invalid := func(text string, newline bool) bool {
		return !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool {
			return unicode.IsControl(r) && r != '\t' && (r != '\n' || !newline)
		})
	}
	if len(subject) > maxSendSubjectBytes || len(decoded) > maxUnsubscribeBodyBytes || invalid(subject, false) || invalid(body, true) {
		return forwardPreview{}, errUnsupported
	}
	return forwardPreview{To: target.Opaque, Subject: subject, Body: strings.ReplaceAll(body, "\n", "\r\n")}, ""
}

// listTargets splits one unfolded List-Unsubscribe value into its
// angle-bracketed, comma-separated URIs (RFC 2369), dropping whitespace
// inside the brackets and comments around them. Anything else, an empty
// pair of brackets included, is refused.
func listTargets(value string) ([]string, bool) {
	var targets []string
	rest, ok := skipComments(value)
	for ok {
		if !strings.HasPrefix(rest, "<") {
			return nil, false
		}
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return nil, false
		}
		target := strings.NewReplacer(" ", "", "\t", "").Replace(rest[1:end])
		if target == "" {
			return nil, false
		}
		targets = append(targets, target)
		if rest, ok = skipComments(rest[end+1:]); ok && rest == "" {
			return targets, true
		}
		var comma bool
		if rest, comma = strings.CutPrefix(rest, ","); !comma {
			return nil, false
		}
		rest, ok = skipComments(rest)
	}
	return nil, false
}

// skipComments drops leading whitespace and comments, which may nest and
// escape a character with a backslash (RFC 5322 section 3.2.2). It fails on
// an unterminated comment.
func skipComments(value string) (string, bool) {
	depth := 0
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case depth > 0 && c == '\\':
			i++
		case c == '(':
			depth++
		case depth > 0 && c == ')':
			depth--
		case depth > 0, c == ' ', c == '\t':
		default:
			return value[i:], true
		}
	}
	return "", depth == 0
}

// postOneClick sends exactly one RFC 8058 POST to target within
// oneClickTimeout. It connects first, then writes the request through the
// remote bearer's guard, so a revocation during DNS, TCP or TLS setup stops
// the POST, and stops parsing at the final status line. It follows no
// redirect, keeps no cookie and sends no credential. It returns the response
// status, or 0 when any of the request was written but no complete final
// status line arrived, so the list may have acted on it. A failure before any byte was written returns a code.
func postOneClick(ctx context.Context, dial oneClickDialer, target *url.URL) (int, string) {
	ctx, cancel := context.WithTimeout(ctx, oneClickTimeout)
	defer cancel()
	conn, err := dial(ctx, "tcp", net.JoinHostPort(target.Hostname(), cmp.Or(target.Port(), "443")))
	switch {
	case errors.Is(err, errNonPublicAddress):
		return 0, errRefusedAddress
	case err != nil:
		return 0, errUnavailable
	}
	// The deadline bounds socket I/O itself, and closing the socket rather
	// than the TLS session skips the close alert, which a peer that stops
	// reading could hold for five more seconds.
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	socket := conn
	if session, ok := conn.(*tls.Conn); ok {
		socket = session.NetConn()
	}
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()

	request, err := http.NewRequest(http.MethodPost, target.String(), strings.NewReader(oneClickBody))
	if err != nil {
		return 0, errUnsupported
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Close = true
	var encoded bytes.Buffer
	if err := request.Write(&encoded); err != nil {
		return 0, errUnsupported
	}
	var written int
	if !bridge.DispatchWrite(ctx, func() { written, err = conn.Write(encoded.Bytes()) }) {
		return 0, errAccessDenied
	}
	switch {
	case err != nil && written == 0:
		return 0, errUnavailable
	case err != nil:
		return 0, ""
	}

	// Only status lines and interim headers are read, so the final header,
	// the body and its framing, such as a Transfer-Encoding Go does not
	// decode, are never checked. A final status counts once its line ends.
	buffered := bufio.NewReader(io.LimitReader(conn, maxOneClickResponseBytes))
	reader := textproto.NewReader(buffered)
	for {
		line, err := buffered.ReadString('\n')
		if err != nil {
			return 0, ""
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		proto, status, _ := strings.Cut(line, " ")
		code, _, _ := strings.Cut(strings.TrimLeft(status, " "), " ")
		number, err := strconv.Atoi(code)
		if _, _, ok := http.ParseHTTPVersion(proto); !ok || len(code) != 3 || err != nil || number < 100 {
			return 0, ""
		}
		// Interim responses (RFC 9110 section 15.2) precede the final one.
		if number >= 200 || number == http.StatusSwitchingProtocols {
			return number, ""
		}
		if _, err := reader.ReadMIMEHeader(); err != nil {
			return 0, ""
		}
	}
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
	case nat64.Contains(address) || compatible.Contains(address):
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
