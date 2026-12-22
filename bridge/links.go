package bridge

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/html"
)

const (
	maxLinkRows     = 10
	maxCaptionBytes = 80
	maxHostBytes    = 253
	maxLabelBytes   = 63
)

// walkHTML visits node and its descendants in document order, skipping the
// descendants of elements that never render as body content. It appends each
// text node to fragments and gives each node to links, either of which may
// be nil.
func walkHTML(node *html.Node, fragments *[]string, links *linkCollector) {
	switch node.Type {
	case html.TextNode:
		if fragments != nil {
			*fragments = append(*fragments, node.Data)
		}
		if links != nil {
			links.text(node.Data)
		}
	case html.ElementNode:
		switch strings.ToLower(node.Data) {
		case "script", "style", "head", "template", "noscript":
			return
		}
	}

	if links != nil {
		links.enter(node)
	}
	for child := range node.ChildNodes() {
		walkHTML(child, fragments, links)
	}
	if links != nil {
		links.leave(node)
	}
}

// linkCollector lists the destination hosts of the first maxLinkRows
// supported anchors in document order. Captions are built only for listed
// rows, so its work stays linear in the section.
type linkCollector struct {
	rows    []*linkRow
	active  []*linkRow
	open    map[*html.Node]bool
	partial bool
}

// linkRow is one listed anchor and its caption so far, whitespace collapsed.
type linkRow struct {
	node    *html.Node
	host    string
	caption strings.Builder
	space   bool
	long    bool
}

func (links *linkCollector) enter(node *html.Node) {
	if !isAnchor(node) {
		return
	}
	if links.open[node] {
		links.partial = true
		return
	}

	host, ambiguous := anchorHost(node.Attr)
	switch {
	case ambiguous:
		links.partial = true
	case host == "":
	case len(links.rows) >= maxLinkRows:
		links.partial = true
	default:
		row := &linkRow{node: node, host: host}
		links.rows = append(links.rows, row)
		links.active = append(links.active, row)
	}
}

func (links *linkCollector) leave(node *html.Node) {
	if last := len(links.active) - 1; last >= 0 && links.active[last].node == node {
		links.active = links.active[:last]
	}
}

// text appends data to every listed anchor enclosing it, separated from
// earlier text as the flattened text is, so separate text never joins into
// one host name.
func (links *linkCollector) text(data string) {
	for _, row := range links.active {
		row.space = row.caption.Len() > 0
		for _, character := range data {
			if row.long {
				break
			}
			if unicode.IsSpace(character) {
				row.space = row.caption.Len() > 0
				continue
			}
			if row.space {
				row.caption.WriteByte(' ')
				row.space = false
			}
			row.caption.WriteRune(character)
			row.long = row.caption.Len() > maxCaptionBytes
		}
	}
}

func (links *linkCollector) result() ([]LinkHost, LinkStatus) {
	var hosts []LinkHost
	for _, row := range links.rows {
		host := LinkHost{Host: row.host}
		if !row.long {
			host.Caption = captionText(row.caption.String())
		}
		hosts = append(hosts, host)
	}
	if links.partial {
		return hosts, LinkStatusPartial
	}

	return hosts, LinkStatusComplete
}

// collectCut lists the anchors of source, a cut section, from a parse of its
// complete tokens followed by a sentinel template element carrying a random
// nonce the sender cannot write. The anchors enclosing the sentinel were
// still open where source was cut, so their captions may be cut and they are
// skipped. Without the sentinel no anchor is listed.
func (links *linkCollector) collectCut(source string) {
	links.partial = true
	nonce := strconv.FormatUint(rand.Uint64(), 36)
	document, err := html.Parse(strings.NewReader(source[:completeTokens(source)] + `<template data-croton-cut="` + nonce + `"></template>`))
	if err != nil {
		return
	}

	var sentinel *html.Node
	for node := range document.Descendants() {
		if node.Type == html.ElementNode && node.Data == "template" && slices.Contains(node.Attr, html.Attribute{Key: "data-croton-cut", Val: nonce}) {
			sentinel = node
		}
	}
	if sentinel == nil {
		return
	}

	links.open = make(map[*html.Node]bool)
	for node := range sentinel.Ancestors() {
		if isAnchor(node) {
			links.open[node] = true
		}
	}
	walkHTML(document, nil, links)
}

// completeTokens returns the length of source's longest prefix of whole
// tokens that ends outside every tag, comment, doctype, CDATA section and raw
// text element, and without a trailing "<" or "</", so markup appended there
// parses as markup in the elements open at that point.
func completeTokens(source string) int {
	tokenizer := html.NewTokenizer(strings.NewReader(source))
	offset, complete, rawStart := 0, 0, -1
tokens:
	for {
		tokenType := tokenizer.Next()
		if tokenType == html.ErrorToken {
			break
		}

		raw := tokenizer.Raw()
		start := offset
		offset += len(raw)
		switch tokenType {
		case html.StartTagToken, html.SelfClosingTagToken:
			name, _ := tokenizer.TagName()
			switch string(name) {
			case "iframe", "noembed", "noframes", "noscript", "plaintext", "script", "style", "textarea", "title", "xmp":
				rawStart = start
			}
		case html.EndTagToken:
			rawStart = -1
		case html.CommentToken, html.DoctypeToken:
			// The parser may read past where the tokenizer ends an
			// unclosed one, so nothing from it on is complete.
			if !closedComment(raw) {
				break tokens
			}
		}
		if rawStart < 0 {
			complete = offset
		}
	}

	for _, partial := range []string{"</", "<"} {
		if strings.HasSuffix(source[:complete], partial) {
			return complete - len(partial)
		}
	}
	return complete
}

// closedComment reports whether raw, a comment, doctype or bogus comment
// token, was closed before its input ended.
func closedComment(raw []byte) bool {
	switch {
	case bytes.HasPrefix(raw, []byte("<!--")):
		return bytes.HasSuffix(raw, []byte("-->")) || bytes.HasSuffix(raw, []byte("--!>"))
	case bytes.HasPrefix(raw, []byte("<![CDATA[")):
		return bytes.HasSuffix(raw, []byte("]]>"))
	default:
		return bytes.HasSuffix(raw, []byte(">"))
	}
}

func isAnchor(node *html.Node) bool {
	return node.Type == html.ElementNode && node.Namespace == "" && node.Data == "a"
}

// anchorHost reads the href of an anchor, the first one as the parser keeps
// it. It returns the lower-cased host of an absolute http or https URL whose
// authority is an ASCII DNS name with at most a port. An anchor without href,
// or whose href is relative or names another scheme, has no host and is not
// ambiguous. An href with a control or backslash, no "//" after its scheme, a scheme-relative
// form, userinfo, a percent escape in its authority, a bad port or a host
// that is not an ASCII DNS name, is ambiguous.
func anchorHost(attributes []html.Attribute) (string, bool) {
	index := slices.IndexFunc(attributes, func(attribute html.Attribute) bool {
		return attribute.Namespace == "" && attribute.Key == "href"
	})
	if index < 0 {
		return "", false
	}

	href := strings.Trim(attributes[index].Val, " ")
	if strings.ContainsFunc(href, func(character rune) bool {
		return character < 0x20 || character == 0x7f || character == '\\'
	}) || strings.HasPrefix(href, "//") {
		return "", true
	}

	scheme, rest, found := strings.Cut(href, ":")
	if !found || !validScheme(scheme) {
		return "", false
	}
	if !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https") {
		return "", false
	}

	rest, found = strings.CutPrefix(rest, "//")
	if !found {
		return "", true
	}
	authority := rest
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority = rest[:end]
	}
	if strings.ContainsAny(authority, "@%") {
		return "", true
	}

	host := authority
	if colon := strings.LastIndexByte(authority, ':'); colon >= 0 {
		host = authority[:colon]
		if port := authority[colon+1:]; port != "" {
			if _, err := strconv.ParseUint(port, 10, 16); err != nil || len(port) > 5 {
				return "", true
			}
		}
	}

	if !dnsName(host) {
		return "", true
	}

	return strings.ToLower(host), false
}

func validScheme(scheme string) bool {
	if scheme == "" || !isASCIILetter(scheme[0]) {
		return false
	}
	for index := 1; index < len(scheme); index++ {
		character := scheme[index]
		if !isASCIILetter(character) && !isASCIIDigit(character) && character != '+' && character != '-' && character != '.' {
			return false
		}
	}

	return true
}

// dnsName reports whether host is an ASCII DNS name of letter, digit and
// hyphen labels, in any case, whose last label is not a number a URL parser
// would read as part of an IPv4 address.
func dnsName(host string) bool {
	if host == "" || len(host) > maxHostBytes {
		return false
	}

	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > maxLabelBytes || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for index := range len(label) {
			character := label[index]
			if !isASCIILetter(character) && !isASCIIDigit(character) && character != '-' {
				return false
			}
		}
	}

	last := strings.ToLower(labels[len(labels)-1])
	hex, found := strings.CutPrefix(last, "0x")
	return strings.Trim(last, "0123456789") != "" && (!found || strings.Trim(hex, "0123456789abcdef") != "")
}

// captionText returns caption when it is one bare host name or simple words
// of letters, marks, digits, hyphens and apostrophes, of at most
// maxCaptionBytes; any other caption, such as a URL, is "".
func captionText(caption string) string {
	if len(caption) > maxCaptionBytes {
		return ""
	}
	if strings.Contains(caption, ".") && dnsName(caption) {
		return caption
	}
	for _, character := range caption {
		if !unicode.IsLetter(character) && !unicode.IsMark(character) && !unicode.IsDigit(character) && !strings.ContainsRune(" -'", character) {
			return ""
		}
	}

	return caption
}

func isASCIILetter(character byte) bool {
	return 'a' <= character && character <= 'z' || 'A' <= character && character <= 'Z'
}

func isASCIIDigit(character byte) bool {
	return '0' <= character && character <= '9'
}
