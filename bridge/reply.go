package bridge

import (
	"bytes"
	"context"
	"io"
	"mime"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// ReplyParent is the threading context of one selected message and the
// lifetime of the authenticated connection on which it was read. Only
// ReadReplyAllParent sets To and Cc, the canonical envelope a reply to all
// must name exactly. A reply goes only to the recipients its caller names.
type ReplyParent struct {
	Login, Subject, MessageID string
	To                        string
	Cc                        []string
	ConnectionClosed          <-chan struct{}
}

// An RFC 5322 msg-id without CFWS: a dot-atom left side and a dot-atom or
// no-fold-literal right side.
var replyMessageID = regexp.MustCompile("^<[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@" +
	"(?:[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*|\\[[!-Z^-~]*\\])>$")

// maxReplyMessageIDBytes keeps "In-Reply-To: " and the ID on one 998-octet line.
const maxReplyMessageIDBytes = 998 - len("In-Reply-To: ")

// ReadReplyParent confirms the selected UIDVALIDITY and UID with EXAMINE,
// then reads only the root header with one bounded BODY.PEEK[HEADER]. The
// selection must come from the account still authenticated. The complete
// raw header must carry exactly one Message-ID field holding one valid
// msg-id, so a later duplicate cannot hide behind a first-value projection.
// Only Subject and Message-ID are decoded.
func (adapter *Adapter) ReadReplyParent(ctx context.Context, identifier string) (ReplyParent, error) {
	return adapter.readReplyParent(ctx, "read_reply_parent", identifier, false)
}

// ReadReplyAllParent is ReadReplyParent that also projects the expected
// reply-all envelope from the same header and the login that read it (see
// replyAllEnvelope). A header it cannot project is CodeUnsupported.
func (adapter *Adapter) ReadReplyAllParent(ctx context.Context, identifier string) (ReplyParent, error) {
	return adapter.readReplyParent(ctx, "read_reply_all_parent", identifier, true)
}

func (adapter *Adapter) readReplyParent(ctx context.Context, operation, identifier string, all bool) (ReplyParent, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return ReplyParent{}, err
	}

	limit := adapter.config.Bounds.MaxHeaderBytes
	var parent ReplyParent
	err = adapter.execute(ctx, operation, func(ctx context.Context, worker *bridgeWorker) error {
		session := worker.session
		// This session may have reopened as another login since the ID was issued.
		if id.Account != worker.account {
			return errorCode(CodeStaleMessageID)
		}
		if err := id.checkUID(ctx, session); err != nil {
			return err
		}

		raw, err := session.fetchMIMEHeader(ctx, id.UID, nil, limit)
		if err != nil {
			return err
		}
		if headerTerminatorEnd(raw) != len(raw) {
			return errorCode(CodeIMAPProtocol)
		}
		if _, truncated := boundedHeaderCount(raw, defaultMaxHeaderCount); truncated {
			return errorCode(CodeBoundsExceeded)
		}

		ids := rawHeaderFields(raw, "Message-ID")
		if len(ids) != 1 {
			return errorCode(CodeUnsupported)
		}
		messageID, ok := replyParentID(ids[0])
		if !ok {
			return errorCode(CodeUnsupported)
		}
		subject := ""
		if subjects := rawHeaderFields(raw, "Subject"); len(subjects) > 0 {
			subject, _, err = canonicalHeaderValue(mail.Header{"Subject": subjects[:1]}, "Subject", limit)
			if err != nil || !validForwardHeader(subjects[0], subject) {
				return errorCode(CodeUnsupported)
			}
		}

		parent = ReplyParent{Login: worker.login, ConnectionClosed: worker.connectionClosed,
			Subject: subject, MessageID: messageID}
		if all {
			if parent.To, parent.Cc, ok = replyAllEnvelope(raw, worker.login); !ok {
				return errorCode(CodeUnsupported)
			}
		}
		return nil
	})

	return parent, err
}

// replyAllParser keeps only addresses, so a display name in any charset
// passes undecoded.
var replyAllParser = mail.AddressParser{WordDecoder: &mime.WordDecoder{
	CharsetReader: func(_ string, input io.Reader) (io.Reader, error) { return input, nil },
}}

// replyAllEnvelope projects the reply-all envelope from a complete raw
// header whose every line is a well-formed field or continuation. From must
// appear once; Reply-To, To and Cc at most once, and none of the four may be
// blank. To is the one mailbox of Reply-To when present, otherwise of From,
// and must not be login. A From that does not supply To may name several
// authors (RFC 6854), but then Sender must name the one mailbox that sent it
// (RFC 5322 section 3.6.2). Sender is validated but never a recipient. Cc is every mailbox of the original To then Cc without To or login,
// first occurrence kept. Every mailbox must be a valid bare address and is
// returned in canonical form. Aliases of login are not inferred, and Bcc and
// list headers are never read.
func replyAllEnvelope(header []byte, login string) (string, []string, bool) {
	self, ok := CanonicalForwardMailbox(login)
	if !ok || !wellFormedFields(header) {
		return "", nil, false
	}
	routing := make(map[string][]string, 4)
	for _, name := range []string{"From", "Sender", "Reply-To", "To", "Cc"} {
		values := rawHeaderFields(header, name)
		if len(values) > 1 {
			return "", nil, false
		}
		for _, value := range values {
			if routing[name], ok = replyAllMailboxes(value); !ok {
				return "", nil, false
			}
		}
	}
	from, ok := routing["From"]
	if !ok {
		return "", nil, false
	}
	if sender, ok := routing["Sender"]; ok && len(sender) != 1 || !ok && len(from) != 1 {
		return "", nil, false
	}
	primary, ok := routing["Reply-To"]
	if !ok {
		primary = routing["From"]
	}
	if len(primary) != 1 || primary[0] == self {
		return "", nil, false
	}

	var cc []string
	seen := map[string]bool{primary[0]: true, self: true}
	for _, address := range slices.Concat(routing["To"], routing["Cc"]) {
		if !seen[address] {
			seen[address] = true
			cc = append(cc, address)
		}
	}
	return primary[0], cc, true
}

// replyAllMailboxes returns the canonical mailboxes of one unfolded address
// list, flattening groups. A blank value or invalid UTF-8 is refused; an empty
// group holds none.
func replyAllMailboxes(value string) ([]string, bool) {
	// Comments are discarded unparsed, so check the whole field (RFC 6532).
	if !utf8.ValidString(value) {
		return nil, false
	}
	value, ok := stripAddressCFWS(value)
	if !ok {
		return nil, false
	}
	addresses, err := replyAllParser.ParseList(value)
	if err != nil {
		return nil, false
	}
	mailboxes := make([]string, 0, len(addresses))
	for _, address := range addresses {
		mailbox, ok := CanonicalForwardMailbox(address.Address)
		if !ok {
			return nil, false
		}
		mailboxes = append(mailboxes, mailbox)
	}
	return mailboxes, true
}

// stripAddressCFWS reads every comment outside quoted strings and domain
// literals as one space, then drops CFWS only where net/mail refuses it at a
// legal boundary: after '<', before '>' and around '@' (RFC 5322 sections
// 3.2.2 and 3.4.1). CFWS inside an atom stays a space, so net/mail refuses
// the split address. It fails on an unterminated comment, quoted string or
// literal, or a control byte in a comment.
func stripAddressCFWS(value string) (string, bool) {
	var out []byte
	depth := 0
	trim := false // after '<' or '@', until the next token
	space := func() {
		if !trim {
			out = append(out, ' ')
		}
	}
	var quote byte // '"' or ']' while inside a quoted string or literal
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case depth > 0 && c == '\\':
			i++
			if i == len(value) || value[i] < ' ' && value[i] != '\t' || value[i] == 0x7f {
				return "", false
			}
		case depth > 0 && c == '(':
			depth++
		case depth > 0 && c == ')':
			depth--
			if depth == 0 {
				space()
			}
		case depth > 0 && (c < ' ' && c != '\t' || c == 0x7f):
			return "", false
		case depth > 0:
		case quote != 0:
			out = append(out, c)
			if c == '\\' && i+1 < len(value) {
				i++
				out = append(out, value[i])
			} else if c == quote {
				quote = 0
			}
		case c == '(':
			depth++
		case c == ' ' || c == '\t':
			space()
		case c == '@' || c == '>':
			out = append(bytes.TrimRight(out, " "), c)
			trim = c == '@'
		default:
			switch c {
			case '"':
				quote = '"'
			case '[':
				quote = ']'
			}
			out = append(out, c)
			trim = c == '<'
		}
	}
	return string(out), depth == 0 && quote == 0
}

// wellFormedFields reports whether every line of a complete header before
// its terminator continues a field or starts one with a printable ASCII name
// and a colon, allowing whitespace before the colon (RFC 5322 sections 2.2
// and 4.5.4). A line that names no field cannot then hide a routing field.
func wellFormedFields(header []byte) bool {
	started := false
	for raw := range bytes.Lines(header) {
		line := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\r'})
		if len(line) == 0 {
			return true
		}
		if line[0] == ' ' || line[0] == '\t' {
			if !started {
				return false
			}
			continue
		}
		name, _, found := bytes.Cut(line, []byte{':'})
		name = bytes.TrimRight(name, " \t")
		if !found || len(name) == 0 || bytes.ContainsFunc(name, func(r rune) bool { return r < '!' || r > '~' }) {
			return false
		}
		started = true
	}
	return false
}

// rawHeaderFields returns the unfolded value of every field in a complete
// header named name in any case, including the obsolete form with
// whitespace before the colon (RFC 5322 section 4.5.4). Each field is
// unfolded into one growing buffer, so the work stays linear in the header.
func rawHeaderFields(header []byte, name string) []string {
	var values []string
	var unfolded []byte
	current := false
	flush := func() {
		if current {
			values = append(values, string(unfolded))
		}
	}
	for raw := range bytes.Lines(header) {
		line := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\r'})
		if len(line) == 0 {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			if current {
				unfolded = append(unfolded, line...)
			}
			continue
		}

		flush()
		field, value, found := bytes.Cut(line, []byte{':'})
		current = found && strings.EqualFold(string(bytes.TrimRight(field, " \t")), name)
		unfolded = append(unfolded[:0], value...)
	}
	flush()
	return values
}

// replyParentID returns the one msg-id in a Message-ID value. Only CFWS
// may surround it (RFC 5322 sections 3.2.2 and 3.6.4).
func replyParentID(value string) (string, bool) {
	rest, ok := skipCFWS(value)
	if !ok || !strings.HasPrefix(rest, "<") {
		return "", false
	}
	// The left side cannot hold '@', but a literal right side may hold '>'.
	start := 0
	if at := strings.IndexByte(rest, '@'); at >= 0 && strings.HasPrefix(rest[at+1:], "[") {
		if closing := strings.IndexByte(rest[at:], ']'); closing >= 0 {
			start = at + closing
		}
	}
	end := strings.IndexByte(rest[start:], '>')
	if end < 0 {
		return "", false
	}
	id := rest[:start+end+1]
	tail, ok := skipCFWS(rest[start+end+1:])
	return id, ok && tail == "" && len(id) <= maxReplyMessageIDBytes && replyMessageID.MatchString(id)
}

// skipCFWS skips leading ASCII whitespace and nested comments. It fails on
// an unterminated comment or a byte that a comment cannot contain.
func skipCFWS(value string) (string, bool) {
	depth := 0
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case c == ' ' || c == '\t':
		case c == '(':
			depth++
		case depth > 0 && c == ')':
			depth--
		case depth > 0 && c == '\\':
			i++
			if i == len(value) || value[i] < ' ' && value[i] != '\t' || value[i] > '~' {
				return "", false
			}
		case depth > 0 && c > ' ' && c <= '~':
		case depth > 0:
			return "", false
		default:
			return value[i:], true
		}
	}
	return "", depth == 0
}
