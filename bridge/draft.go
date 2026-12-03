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

	return adapter.appendDraft(ctx, session, closed, target, message)
}

// appendDraft issues the one APPEND of message to target on session for
// AppendDraft and EditDraft.
func (adapter *Adapter) appendDraft(ctx context.Context, session bridgeSession, closed <-chan struct{}, target, message string) (string, error) {
	appendContext, cancel := adapter.operationContext(ctx)
	defer cancel()
	// A remote call starts the APPEND only while its bearer is authorized and
	// sends the literal's final byte through its guard. The guard can wait for
	// the owner's authority, so check the session again inside it.
	live := true
	if !DispatchWrite(appendContext, func() { live = sessionOpen(closed) }) {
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

		plain, err := readPlainDraft(ctx, session, id.UID, bounds)
		if err != nil {
			return err
		}

		to := rawHeaderFields(plain.raw, "To")
		if len(to) != 1 || len(rawHeaderFields(plain.raw, "Cc")) != 0 || len(rawHeaderFields(plain.raw, "Bcc")) != 0 {
			return errorCode(CodeUnsupported)
		}
		mailboxes, ok := replyAllMailboxes(to[0])
		if !ok || len(mailboxes) != 1 {
			return errorCode(CodeUnsupported)
		}
		subject := ""
		subjects := rawHeaderFields(plain.raw, "Subject")
		if len(subjects) > 1 {
			return errorCode(CodeUnsupported)
		}
		if len(subjects) == 1 {
			// Unfold as get_message does, so the subject it shows matches.
			parsed := plain.message.Header["Subject"]
			if len(parsed) != 1 {
				return errorCode(CodeUnsupported)
			}
			var truncated bool
			subject, truncated, err = canonicalHeaderValue(plain.message.Header, "Subject", plain.limit)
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

		// create_draft keeps every character but CR, so the text may hold a
		// form feed or another control. It is only compared, never sent.
		text, err := plain.text(ctx, session, id.UID)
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

// plainDraft is the checked structure and complete root header of one
// selected draft, and the header budget it was read under.
type plainDraft struct {
	raw     []byte
	message *mail.Message
	section *textSection
	limit   int
}

// readPlainDraft reads, by PEEK, the structure and root header of the draft
// at uid in the selected mailbox. The draft must be one complete text/plain
// entity with no file or attached message, under the prepare_forward charset,
// transfer-encoding and declaration checks, and a complete root header whose
// every line is a field or continuation. The root header and the declared body
// share the source MIME budget.
func readPlainDraft(ctx context.Context, session bridgeSession, uid uint32, bounds Bounds) (plainDraft, error) {
	structure, err := session.fetchUIDStructure(ctx, uid)
	if err != nil {
		return plainDraft{}, err
	}
	if _, single := structure.(*singlePartStructure); !single {
		return plainDraft{}, errorCode(CodeUnsupported)
	}
	plan := forwardSelection{remaining: bounds.MaxMimeParts}
	if err := plan.visit(structure, nil, ""); err != nil {
		return plainDraft{}, err
	}
	section := plan.section
	if section == nil {
		return plainDraft{}, errorCode(CodeUnsupported)
	}
	// Reserve one octet in both read budgets to detect an underdeclared
	// section.
	if uint64(section.size) >= uint64(min(bounds.MaxBodyBytes, MaxForwardMIMEBytes)) {
		return plainDraft{}, errPreflightBounds
	}

	limit := min(bounds.MaxHeaderBytes, MaxForwardMIMEBytes-int(section.size)-1)
	raw, err := session.fetchMIMEHeader(ctx, uid, nil, limit)
	if err != nil {
		return plainDraft{}, err
	}
	if headerTerminatorEnd(raw) != len(raw) {
		return plainDraft{}, errorCode(CodeIMAPProtocol)
	}
	if _, truncated := boundedHeaderCount(raw, defaultMaxHeaderCount); truncated {
		return plainDraft{}, errorCode(CodeBoundsExceeded)
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || !wellFormedFields(raw) || !(inlineEntity{mediaType: "text/plain"}).validHeader(message.Header, section) {
		return plainDraft{}, errorCode(CodeUnsupported)
	}

	return plainDraft{raw: raw, message: message, section: section, limit: limit}, nil
}

// text reads the draft's whole body by PEEK, one octet past its declared
// size, and decodes it. A body of another length or one that does not decode
// under its declarations is refused.
func (plain plainDraft) text(ctx context.Context, session bridgeSession, uid uint32) (string, error) {
	body, err := session.UIDFetchBody(ctx, uid, plain.section.part, int(plain.section.size)+1)
	if err != nil {
		return "", err
	}
	if len(body) != int(plain.section.size) {
		return "", errorCode(CodeIMAPProtocol)
	}
	return decodeForwardText(body, plain.section)
}

// DraftEdit reports the two writes of one EditDraft separately. Replacement
// is the AppendDraft outcome. Original is the single MOVE of the selected
// draft to Trash, under the per-UID triage vocabulary; it is
// OutcomeNotAttempted whenever the replacement was not accepted.
type DraftEdit struct {
	Replacement string
	Original    TriageResult
}

// EditDraft saves message as a complete replacement of one selected draft,
// then moves that draft to Trash. It is not an in-place or atomic edit, and it
// never deletes, expunges or stores a flag on the original.
//
// login and closed are those that Sender returned when the message was
// composed, and the ID must have been issued for the same account. On that
// one session a fresh LIST must show a unique selectable \Drafts holder
// holding the ID's mailbox and a different unique \Trash holder, under the
// rules of resolveAttributeDestination, and the server must advertise native
// MOVE. SELECT then confirms the UIDVALIDITY, a nonempty Drafts and the UID,
// the original must be a complete plain-text draft whose whole body decodes,
// under readPlainDraft and its text, with one well-formed Message-ID, and
// checkTrashCopy must find no copy of it in Trash. Any failure so far is returned and nothing is
// written.
//
// The single APPEND follows AppendDraft. Only after its tagged OK does
// EditDraft recheck the session, login and account, Trash under
// checkTrashCopy, the source UID and both roles from a fresh LIST, then issue one native UID MOVE to the same Trash
// mailbox through the write guard. A tagged NO to that MOVE, or an OK whose
// COPYUID does not name the original as moved, is OutcomeUnknown, not a
// refusal. Neither command is ever repeated, and a
// lost APPEND completion leaves the original untouched.
func (adapter *Adapter) EditDraft(ctx context.Context, identifier, login, message string, closed <-chan struct{}) (DraftEdit, error) {
	if closed == nil || !ValidForwardMailbox(login) || message == "" ||
		len(message) > MaxForwardMIMEBytes || !strings.HasSuffix(message, "\r\n") {
		return DraftEdit{}, errorCode(CodeInvalidRequest)
	}
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return DraftEdit{}, err
	}

	if err := adapter.acquire(ctx); err != nil {
		return DraftEdit{}, err
	}
	defer func() { adapter.gate <- struct{}{} }()

	session := adapter.session
	if adapter.closed || session == nil || adapter.connectionClosed != closed || adapter.login != login || !sessionOpen(closed) {
		return DraftEdit{}, errorCode(CodeAuthentication)
	}
	if id.Account != adapter.account {
		return DraftEdit{}, errorCode(CodeStaleMessageID)
	}

	readContext, cancel := adapter.operationContext(ctx)
	drafts, trash, messageID, err := adapter.selectEditedDraft(readContext, session, id)
	if err == errPreflightBounds {
		err = errorCode(CodeBoundsExceeded)
	}
	err = mapIMAPError(readContext, err)
	cancel()
	if err != nil {
		if adapter.invalidatesSession(err) {
			adapter.invalidate(session)
		}
		return DraftEdit{}, err
	}

	outcome, err := adapter.appendDraft(ctx, session, closed, drafts, message)
	if err != nil {
		return DraftEdit{}, err
	}
	edit := DraftEdit{Replacement: outcome, Original: TriageResult{UID: id.UID, Outcome: OutcomeNotAttempted}}
	// Never move the original after an APPEND that failed or may be in flight.
	if outcome != "accepted" {
		return edit, nil
	}

	// Tagged OK is not sync. The replacement is saved whatever happens next.
	if adapter.session != session || adapter.login != login || adapter.account != id.Account || !sessionOpen(closed) {
		edit.Original.Code = CodeAuthentication
		return edit, nil
	}
	checkContext, cancel := adapter.operationContext(ctx)
	err = mapIMAPError(checkContext, checkTrashCopy(checkContext, session, id, drafts, trash, messageID))
	cancel()
	if err != nil {
		if adapter.invalidatesSession(err) {
			adapter.invalidate(session)
		}
		edit.Original.Code = CodeOf(err)
		if edit.Original.Code == CodeUnsupported || edit.Original.Code == CodeStaleMessageID {
			edit.Original.Outcome = OutcomeRefused
		}
		return edit, nil
	}
	edit.Original, _ = adapter.moveUID(ctx, session, id.UID, func(listing []listedMailbox) (string, bool) {
		target, ok := draftEditRoles(listing, id.Mailbox)
		return target, ok && target == trash
	}, true)
	// Bridge can label the original Trash and still answer NO when removing
	// its Drafts label fails, so a tagged NO leaves its place unknown.
	if edit.Original.Outcome == OutcomeRefused && edit.Original.Code == CodeIMAPCommand {
		edit.Original.Outcome = OutcomeUnknown
	}
	return edit, nil
}

// selectEditedDraft checks the roles and selects the draft's mailbox
// read-write on session, then confirms the UID, reads the original whole, as
// readPlainDraft and its text do, and runs checkTrashCopy. It returns the
// Drafts and Trash mailbox names and the original's Message-ID.
func (adapter *Adapter) selectEditedDraft(ctx context.Context, session bridgeSession, id messageIDPayload) (string, string, string, error) {
	if !session.SupportsMove() {
		return "", "", "", errorCode(CodeUnsupported)
	}
	listing, err := session.ListMailboxes(ctx, "*", adapter.config.Bounds.MaxFolderResults)
	if err != nil {
		return "", "", "", err
	}
	trash, ok := draftEditRoles(listing, id.Mailbox)
	if !ok {
		return "", "", "", errorCode(CodeUnsupported)
	}
	drafts, _ := resolveAttributeDestination(listing, `\Drafts`)

	snapshot, err := session.SelectSource(ctx, drafts)
	if err != nil {
		return "", "", "", err
	}
	// Gluon fails a UID search in an empty mailbox, so an empty Drafts is
	// stale before any search.
	if snapshot.UIDValidity != id.UIDValidity || snapshot.Messages == 0 {
		return "", "", "", errorCode(CodeStaleMessageID)
	}
	if err := requireMessageUID(ctx, session, id.UID); err != nil {
		return "", "", "", err
	}
	plain, err := readPlainDraft(ctx, session, id.UID, adapter.config.Bounds)
	if err != nil {
		return "", "", "", err
	}
	if _, err := plain.text(ctx, session, id.UID); err != nil {
		return "", "", "", err
	}
	// Without one well-formed Message-ID, a copy in Trash cannot be ruled out.
	values := rawHeaderFields(plain.raw, "Message-ID")
	if len(values) != 1 {
		return "", "", "", errorCode(CodeUnsupported)
	}
	messageID, ok := replyParentID(values[0])
	if !ok {
		return "", "", "", errorCode(CodeUnsupported)
	}
	if err := checkTrashCopy(ctx, session, id, drafts, trash, messageID); err != nil {
		return "", "", "", err
	}

	return drafts, trash, messageID, nil
}

// checkTrashCopy refuses with CodeUnsupported when the Trash mailbox shows a
// message whose Message-ID contains the original's, then selects Drafts again
// and confirms its generation, that it is not empty and the original's UID. Gluon removes a
// message's existing Trash membership before it moves the message to Trash,
// and Bridge can then delete the message permanently, so the original must
// not already be in Trash. Another message with the same Message-ID refuses
// too. An empty Trash is not searched: Bridge's Gluon fails a UID search
// there.
func checkTrashCopy(ctx context.Context, session bridgeSession, id messageIDPayload, drafts, trash, messageID string) error {
	snapshot, err := session.Examine(ctx, trash)
	if err != nil {
		return err
	}
	if snapshot.Messages > 0 {
		if snapshot.UIDNext < 2 {
			return errorCode(CodeIMAPProtocol)
		}
		// Every UID in Trash is below UIDNEXT. Any match, or more matches
		// than the limit, refuses.
		window := uidWindow{Start: 1, End: snapshot.UIDNext - 1}
		uids, err := session.UIDSearchWindow(ctx, SearchQuery{messageID: messageID}, window, min(16, window.width()))
		if err != nil {
			return err
		}
		if len(uids) != 0 {
			return errorCode(CodeUnsupported)
		}
	}
	selected, err := session.SelectSource(ctx, drafts)
	if err != nil {
		return err
	}
	if selected.UIDValidity != id.UIDValidity || selected.Messages == 0 {
		return errorCode(CodeStaleMessageID)
	}
	return requireMessageUID(ctx, session, id.UID)
}

// draftEditRoles returns the Trash mailbox when listing shows that mailbox is
// the one \Drafts holder and a different mailbox is the one \Trash holder,
// each under the rules of resolveAttributeDestination.
func draftEditRoles(listing []listedMailbox, mailbox string) (string, bool) {
	drafts, ok := resolveAttributeDestination(listing, `\Drafts`)
	if !ok || !mailboxIdentityMatches(mailbox, drafts) {
		return "", false
	}
	trash, ok := resolveAttributeDestination(listing, `\Trash`)
	if !ok || mailboxIdentityMatches(drafts, trash) {
		return "", false
	}

	return trash, true
}
