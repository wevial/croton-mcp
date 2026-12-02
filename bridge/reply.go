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
// complete raw header must carry exactly one Message-ID field holding one
// valid msg-id, so a later duplicate cannot hide behind the first-value
// projection.
func (adapter *Adapter) ReadReplyParent(ctx context.Context, identifier string) (ReplyParent, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return ReplyParent{}, err
	}

	limit := adapter.config.Bounds.MaxHeaderBytes
	var parent ReplyParent
	err = adapter.execute(ctx, func(ctx context.Context, session bridgeSession) error {
		if err := id.checkUID(ctx, session); err != nil {
			return err
		}

		raw, err := session.fetchMIMEHeader(ctx, id.UID, nil, limit)
		if err != nil {
			return err
		}
		record, err := selectedHeaderRecord(MessageMetadata{}, raw, limit)
		if err != nil {
			return err
		}
		if record.Truncation.Headers || record.Truncation.HeaderCount {
			return errorCode(CodeBoundsExceeded)
		}

		message, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			return errorCode(CodeUnsupported)
		}
		ids := message.Header["Message-Id"]
		if len(ids) != 1 {
			return errorCode(CodeUnsupported)
		}
		messageID := strings.TrimSpace(ids[0])
		if len(messageID) > maxReplyMessageIDBytes || !replyMessageID.MatchString(messageID) ||
			!validForwardHeader(message.Header.Get("Subject"), record.Headers.Subject) {
			return errorCode(CodeUnsupported)
		}

		parent = ReplyParent{Login: adapter.login, ConnectionClosed: adapter.connectionClosed,
			Subject: record.Headers.Subject, MessageID: messageID}
		return nil
	})

	return parent, err
}
