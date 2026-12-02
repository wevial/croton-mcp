package bridge

import (
	"bytes"
	"context"
	"net/mail"
	"regexp"
	"strings"
)

// ReplyParent is the threading context of one selected message and the
// lifetime of the authenticated connection on which it was read. It carries
// no address: a reply goes only to the recipient its caller names.
type ReplyParent struct {
	Login, Subject, MessageID string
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
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return ReplyParent{}, err
	}

	limit := adapter.config.Bounds.MaxHeaderBytes
	var parent ReplyParent
	err = adapter.execute(ctx, func(ctx context.Context, session bridgeSession) error {
		// This session may have reopened as another login since the ID was issued.
		if id.Account != adapter.account {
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

		parent = ReplyParent{Login: adapter.login, ConnectionClosed: adapter.connectionClosed,
			Subject: subject, MessageID: messageID}
		return nil
	})

	return parent, err
}

// rawHeaderFields returns the unfolded value of every field in a complete
// header named name in any case, including the obsolete form with
// whitespace before the colon (RFC 5322 section 4.5.4).
func rawHeaderFields(header []byte, name string) []string {
	var values []string
	current := false
	for raw := range bytes.Lines(header) {
		line := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\r'})
		if len(line) == 0 {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			if current {
				values[len(values)-1] += string(line)
			}
			continue
		}

		field, value, found := bytes.Cut(line, []byte{':'})
		current = found && strings.EqualFold(string(bytes.TrimRight(field, " \t")), name)
		if current {
			values = append(values, string(value))
		}
	}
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
