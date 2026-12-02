package bridge

import (
	"bytes"
	"context"
	"net/mail"
	"strings"
)

// DraftNotSaved reports an APPEND that ended before its final write, so it
// definitely stored nothing.
const DraftNotSaved = "not_saved"

// AppendDraft saves one frozen message to the one selectable mailbox that a
// fresh LIST on the writing session marks \Drafts, under the rules of
// resolveAttributeDestination. login and closed are the Bridge login and
// session lifetime that Sender returned when the message was composed; a
// message composed for another login or session is refused before LIST. It
// issues one APPEND with only the \Draft flag and never submits, replays or
// cleans up. "accepted" is Bridge's tagged OK only: it carries no message ID
// and does not promise that the draft has synced. Once the final write has
// begun, any other ending is OutcomeUnknown and drops the session: Bridge can
// store the draft and still answer NO, for example when a later fetch fails.
func (adapter *Adapter) AppendDraft(ctx context.Context, login, message string, closed <-chan struct{}) (string, error) {
	if closed == nil || !ValidForwardMailbox(login) || message == "" ||
		len(message) > MaxForwardMIMEBytes || !strings.HasSuffix(message, "\r\n") {
		return "", errorCode(CodeInvalidRequest)
	}

	if err := adapter.acquire(ctx); err != nil {
		return "", err
	}
	defer func() { adapter.gate <- struct{}{} }()

	session := adapter.session
	if adapter.closed || session == nil || adapter.connectionClosed != closed || adapter.login != login || !sessionOpen(closed) {
		return "", errorCode(CodeAuthentication)
	}

	listContext, cancel := adapter.operationContext(ctx)
	listing, err := session.ListMailboxes(listContext, "*", adapter.config.Bounds.MaxFolderResults)
	err = mapIMAPError(listContext, err)
	cancel()
	if err != nil {
		if adapter.invalidatesSession(err) {
			adapter.invalidate(session)
		}
		return "", err
	}
	target, ok := resolveAttributeDestination(listing, `\Drafts`)
	if !ok {
		return "", errorCode(CodeUnsupported)
	}

	appendContext, cancel := adapter.operationContext(ctx)
	defer cancel()
	// A remote call starts the APPEND only while its bearer is authorized and
	// sends the literal's final byte through its guard. The guard can wait for
	// the owner's authority, so check the session again inside it.
	live := true
	if !dispatchWrite(appendContext, func() { live = sessionOpen(closed) }) {
		return "", errorCode(CodeAccessDenied)
	}
	if !live {
		return "", errorCode(CodeAuthentication)
	}
	final, err := session.AppendDraft(appendContext, target, message)
	if err == nil {
		return "accepted", nil
	}

	// Never reuse a session with an APPEND that failed or may be in flight.
	adapter.invalidate(session)
	switch {
	case CodeOf(err) == CodeAccessDenied:
		return "", err
	case !final:
		return DraftNotSaved, nil
	default:
		return OutcomeUnknown, nil
	}
}

// Draft is one complete plain-text draft read for sending, and the login and
// lifetime of the authenticated connection that read it. To is canonical.
type Draft struct {
	Login, To, Subject, Text string
	ConnectionClosed         <-chan struct{}
}

// ReadDraft reads one selected draft whole for send_draft. The selection must
// come from the account still authenticated and name the one selectable
// mailbox that a fresh LIST marks \Drafts, under the rules of
// resolveAttributeDestination, before EXAMINE confirms its UIDVALIDITY and
// UID. The draft must be one complete text/plain entity with no file or
// attached message, a complete root header whose every line is a field or
// continuation, exactly one To field naming one mailbox, no Cc or Bcc field
// and at most one Subject field. Every fetch is a PEEK, so Seen is unchanged.
// It never writes: the draft stays in place whatever happens to the send.
func (adapter *Adapter) ReadDraft(ctx context.Context, identifier string) (Draft, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return Draft{}, err
	}

	bounds := adapter.config.Bounds
	var draft Draft
	err = adapter.execute(ctx, func(ctx context.Context, session bridgeSession) error {
		// This session may have reopened as another login since the ID was issued.
		if id.Account != adapter.account {
			return errorCode(CodeStaleMessageID)
		}
		listing, err := session.ListMailboxes(ctx, "*", bounds.MaxFolderResults)
		if err != nil {
			return err
		}
		if target, ok := resolveAttributeDestination(listing, `\Drafts`); !ok || !mailboxIdentityMatches(id.Mailbox, target) {
			return errorCode(CodeUnsupported)
		}
		if err := id.checkUID(ctx, session); err != nil {
			return err
		}

		structure, err := session.fetchUIDStructure(ctx, id.UID)
		if err != nil {
			return err
		}
		if _, single := structure.(*singlePartStructure); !single {
			return errorCode(CodeUnsupported)
		}
		plan := forwardSelection{remaining: bounds.MaxMimeParts}
		if err := plan.visit(structure, nil, ""); err != nil {
			return err
		}
		section := plan.section
		if section == nil {
			return errorCode(CodeUnsupported)
		}
		// Reserve one octet in both read budgets to detect an underdeclared
		// section. The root header and the body share the source MIME budget.
		if uint64(section.size) >= uint64(min(bounds.MaxBodyBytes, MaxForwardMIMEBytes)) {
			return errPreflightBounds
		}
		probe := int(section.size) + 1

		limit := min(bounds.MaxHeaderBytes, MaxForwardMIMEBytes-probe)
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
		message, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil || !wellFormedFields(raw) || !(inlineEntity{mediaType: "text/plain"}).validHeader(message.Header, section) {
			return errorCode(CodeUnsupported)
		}

		to := rawHeaderFields(raw, "To")
		if len(to) != 1 || len(rawHeaderFields(raw, "Cc")) != 0 || len(rawHeaderFields(raw, "Bcc")) != 0 {
			return errorCode(CodeUnsupported)
		}
		mailboxes, ok := replyAllMailboxes(to[0])
		if !ok || len(mailboxes) != 1 {
			return errorCode(CodeUnsupported)
		}
		subject := ""
		subjects := rawHeaderFields(raw, "Subject")
		if len(subjects) > 1 {
			return errorCode(CodeUnsupported)
		}
		if len(subjects) == 1 {
			// Unfold as get_message does, so the subject it shows matches.
			parsed := message.Header["Subject"]
			if len(parsed) != 1 {
				return errorCode(CodeUnsupported)
			}
			var truncated bool
			subject, truncated, err = canonicalHeaderValue(message.Header, "Subject", limit)
			// create_draft keeps every subject character but CR and LF, and
			// the decoded subject is only compared, never sent.
			if err != nil || !validDecodedHeader(parsed[0], subject) {
				return errorCode(CodeUnsupported)
			}
			// A decoded prefix is not the stored subject, so it can never
			// be approved in its place.
			if truncated {
				return errPreflightBounds
			}
		}

		body, err := session.UIDFetchBody(ctx, id.UID, section.part, probe)
		if err != nil {
			return err
		}
		if len(body) != int(section.size) {
			return errorCode(CodeIMAPProtocol)
		}
		// create_draft keeps every character but CR, so the text may hold a
		// form feed or another control. It is only compared, never sent.
		text, err := decodeForwardText(body, section)
		if err != nil {
			return err
		}
		// Another client may store a bare CR. As in the caller's text, CR,
		// CRLF and LF each end one line.
		text = strings.ReplaceAll(text, "\r", "\n")

		draft = Draft{Login: adapter.login, ConnectionClosed: adapter.connectionClosed,
			To: mailboxes[0], Subject: subject, Text: text}
		return nil
	})

	return draft, err
}
