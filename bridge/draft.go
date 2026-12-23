package bridge

import (
	"bytes"
	"cmp"
	"context"
	"net/mail"
	"slices"
	"strings"
	"time"
)

// DraftNotSaved reports an APPEND that ended before its final write, so it
// definitely stored nothing.
const DraftNotSaved = "not_saved"

// AppendDraft saves one frozen message to the one selectable mailbox that a
// fresh LIST on the writing session marks \Drafts, under the rules of
// resolveAttributeDestination. login and closed are the Bridge login and
// session lifetime that Sender returned when the message was composed; a
// message composed for another login or session, or on a session whose login
// is no longer current or changed while the write queued, is refused before
// LIST, as is a sender other than login or an address DraftSender approves
// for it. sender is the message's From; Croton does not parse it here. It
// issues one APPEND with only the \Draft flag and never submits, replays or
// cleans up. "accepted" is Bridge's tagged OK only: it carries no message ID
// and does not promise that the draft has synced. Once the final write has
// begun, any other ending is OutcomeUnknown and drops the session: Bridge can
// store the draft and still answer NO, for example when a later fetch fails.
func (adapter *Adapter) AppendDraft(ctx context.Context, login, sender, message string, closed <-chan struct{}) (string, error) {
	if closed == nil || !ValidForwardMailbox(login) || !adapter.sendsAs(login, sender) || message == "" ||
		len(message) > MaxDraftMIMEBytes || !strings.HasSuffix(message, "\r\n") {
		return "", errorCode(CodeInvalidRequest)
	}

	worker, release, err := adapter.lease(ctx, "append_draft", true, closed)
	if err != nil {
		return "", err
	}
	defer release()

	if adapter.closed || !adapter.pinnedCurrent(worker) || worker.session == nil || worker.login != login || !sessionOpen(closed) {
		return "", errorCode(CodeAuthentication)
	}
	session := worker.session

	listContext, cancel := adapter.operationContext(ctx)
	listing, err := session.ListMailboxes(listContext, adapter.config.Bounds.MaxFolderResults)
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

// DraftTimeout is the allowance for one draft APPEND or SMTP submission,
// Bounds.DraftTimeoutMs.
func (adapter *Adapter) DraftTimeout() time.Duration {
	return time.Duration(adapter.config.Bounds.DraftTimeoutMs) * time.Millisecond
}

// appendDraft issues the one APPEND of message to target on session for
// AppendDraft and EditDraft, within DraftTimeout and any earlier deadline of
// ctx.
func (adapter *Adapter) appendDraft(ctx context.Context, session bridgeSession, closed <-chan struct{}, target, message string) (string, error) {
	appendContext, cancel := context.WithTimeout(ctx, adapter.DraftTimeout())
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
	final, err := session.AppendDraft(appendContext, target, message, closed)
	if err == nil {
		return "accepted", nil
	}

	// Never reuse a session with an APPEND that failed or may be in flight.
	adapter.invalidate(session)
	switch {
	case CodeOf(err) == CodeAccessDenied, CodeOf(err) == CodeAuthentication:
		return "", err
	case !final:
		return DraftNotSaved, nil
	default:
		return OutcomeUnknown, nil
	}
}

// Draft is one complete plain-text draft read for sending, with any files in
// wire order, and the login and lifetime of the authenticated connection
// that read it. From is the one canonical From mailbox, and To and Cc hold
// the canonical To and Cc mailboxes in field order.
type Draft struct {
	Login, From, Subject, Text string
	To, Cc                     []string
	Files                      []DraftFile
	ConnectionClosed           <-chan struct{}
}

// ReadDraft reads one selected draft whole for send_draft. The selection must
// come from the account still authenticated and name the one selectable
// mailbox that a fresh LIST marks \Drafts, under the rules of
// resolveAttributeDestination, before EXAMINE confirms its UIDVALIDITY and
// UID. The draft must be one complete text/plain entity with no file or
// attached message, a complete root header whose every line is a field or
// continuation, exactly one From field naming one mailbox, exactly one To
// field and at most one Cc field under the rules of draftEnvelope, no Bcc
// field and at most one Subject field. Every fetch is a PEEK, so Seen is
// unchanged. It never writes: the draft stays in place whatever happens to
// the send.
func (adapter *Adapter) ReadDraft(ctx context.Context, identifier string) (Draft, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return Draft{}, err
	}

	bounds := adapter.config.Bounds
	var draft Draft
	err = adapter.execute(ctx, "read_draft", func(ctx context.Context, worker *bridgeWorker) error {
		session := worker.session
		// This session may have reopened as another login since the ID was issued.
		if id.Account != worker.account {
			return errorCode(CodeStaleMessageID)
		}
		listing, err := session.ListMailboxes(ctx, bounds.MaxFolderResults)
		if err != nil {
			return err
		}
		if target, ok := resolveAttributeDestination(listing, `\Drafts`); !ok || !mailboxIdentityMatches(id.Mailbox, target) {
			return errorCode(CodeUnsupported)
		}
		if err := id.checkUID(ctx, worker); err != nil {
			return err
		}

		plain, err := readPlainDraft(ctx, session, id.UID, bounds)
		if err != nil {
			return err
		}

		envelope, err := draftEnvelope(plain.raw, plain.message, plain.limit)
		if err != nil {
			return err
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

		envelope.Login, envelope.ConnectionClosed, envelope.Text = worker.login, worker.connectionClosed, text
		draft = envelope
		return nil
	})

	return draft, err
}

// draftEnvelope returns the canonical From mailbox, the canonical To and Cc
// mailboxes, each in field order, and the decoded subject of a draft's
// complete root header raw, parsed as message and read under limit. The
// header must hold exactly one From field naming one mailbox outside any
// group, exactly one To field and at most one Cc field naming together one
// to MaxForwardRecipients mailboxes, a Cc naming at least one, none
// repeated within it or in To, no Bcc field and at most one Subject field.
func draftEnvelope(raw []byte, message *mail.Message, limit int) (Draft, error) {
	from := rawHeaderFields(raw, "From")
	to := rawHeaderFields(raw, "To")
	cc := rawHeaderFields(raw, "Cc")
	if len(from) != 1 || len(to) != 1 || len(cc) > 1 || len(rawHeaderFields(raw, "Bcc")) != 0 {
		return Draft{}, errorCode(CodeUnsupported)
	}
	senders, ok := fromMailboxes(from[0])
	if !ok || len(senders) != 1 {
		return Draft{}, errorCode(CodeUnsupported)
	}
	mailboxes, ok := replyAllMailboxes(to[0])
	if !ok || len(mailboxes) == 0 || len(mailboxes) > MaxForwardRecipients {
		return Draft{}, errorCode(CodeUnsupported)
	}
	draft := Draft{From: senders[0], To: mailboxes}
	if len(cc) == 1 {
		copies, ok := replyAllMailboxes(cc[0])
		if !ok || len(copies) == 0 || len(mailboxes)+len(copies) > MaxForwardRecipients {
			return Draft{}, errorCode(CodeUnsupported)
		}
		// A copy is sent once, in the one role it was approved in.
		for index, mailbox := range copies {
			if slices.Contains(mailboxes, mailbox) || slices.Contains(copies[:index], mailbox) {
				return Draft{}, errorCode(CodeUnsupported)
			}
		}
		draft.Cc = copies
	}
	subjects := rawHeaderFields(raw, "Subject")
	if len(subjects) > 1 {
		return Draft{}, errorCode(CodeUnsupported)
	}
	if len(subjects) == 0 {
		return draft, nil
	}
	// Unfold as get_message does, so the subject it shows matches.
	parsed := message.Header["Subject"]
	if len(parsed) != 1 {
		return Draft{}, errorCode(CodeUnsupported)
	}
	subject, truncated, err := canonicalHeaderValue(message.Header, "Subject", limit)
	// create_draft keeps every subject character but CR and LF, and the
	// decoded subject is only compared, never sent.
	if err != nil || !validDecodedHeader(parsed[0], subject) {
		return Draft{}, errorCode(CodeUnsupported)
	}
	// A decoded prefix is not the stored subject, so it can never be
	// approved in its place.
	if truncated {
		return Draft{}, errPreflightBounds
	}
	draft.Subject = subject
	return draft, nil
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
	raw, err := readDraftHeader(ctx, session, uid, nil, limit, nil)
	if err != nil {
		return plainDraft{}, err
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || !(inlineEntity{mediaType: "text/plain"}).validHeader(message.Header, section) {
		return plainDraft{}, errorCode(CodeUnsupported)
	}

	return plainDraft{raw: raw, message: message, section: section, limit: limit}, nil
}

// readDraftHeader reads, by PEEK, the complete header of the draft at uid in
// the selected mailbox, the root's when part is nil, in at most limit octets.
// Every line must be a field or continuation.
func readDraftHeader(ctx context.Context, session bridgeSession, uid uint32, part []int, limit int, budget *sectionBudget) ([]byte, error) {
	raw, err := session.fetchMIMEHeader(ctx, uid, part, limit, budget)
	if err != nil {
		return nil, err
	}
	if headerTerminatorEnd(raw) != len(raw) {
		return nil, errorCode(CodeIMAPProtocol)
	}
	if _, truncated := boundedHeaderCount(raw, defaultMaxHeaderCount); truncated {
		return nil, errorCode(CodeBoundsExceeded)
	}
	if !wellFormedFields(raw) {
		return nil, errorCode(CodeUnsupported)
	}
	return raw, nil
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

// DraftChoice is one file of a replacement draft: Keep, a part ID of the
// selected original, or Part, a part ID of the message Source names.
// Filename is the name the caller approved for the file and ContentType,
// only beside a Filename, its approved bare media type. A kept file may be
// named alone, as application/octet-stream; an added file only with both.
type DraftChoice struct {
	Keep, Source, Part, Filename, ContentType string
}

// EditDraft saves a complete replacement of one selected draft, then moves
// that draft to Trash. It is not an in-place or atomic edit, and it never
// deletes, expunges or stores a flag on the original.
//
// files chooses, in order, at most maxFiles files of the replacement, each
// exactly a Keep or a Source and Part. A nil files keeps nothing and is
// refused for a multipart original; an empty one drops every file.
// Before any Bridge command, each kept part must be of the selected original
// and each added part of its Source, and no part may be chosen twice under
// any spelling. A kept part with a Filename must, in the original's whole
// read, be listed under exactly that decoded name, declared whole in its
// BODYSTRUCTURE, and as its ContentType, or application/octet-stream
// without one. An added part with a Filename is read under the approval
// rules of ReadSelectedFiles for that name and ContentType. compose names
// each so. Unless addressed, the
// replacement has no To, so an original naming more than one To mailbox is
// refused: its recipients must be given again explicitly. Unless copied, the replacement has no Cc, so an original
// with any Cc field is refused the same way. An original with any Bcc field
// is always refused. compose returns the replacement's complete MIME for the
// decoded files in order. It runs inside this operation, so it must not call
// the adapter.
//
// login and closed are those that Sender returned when compose was
// prepared, and sender is the From of compose: login itself or an address
// DraftSender approves for it. The IDs must have been issued for the same
// account, which must still be current and unchanged since the edit queued.
// The server must advertise native MOVE. On that one session, each added file is first read
// in order under the rules of ReadSelectedFiles, with no replay. Then a fresh
// LIST must show a unique selectable \Drafts holder holding the ID's mailbox
// and a different unique \Trash holder, under the rules of
// resolveAttributeDestination. SELECT then confirms the UIDVALIDITY, a
// nonempty Drafts and the UID, and the original must be read whole under the
// rules of InspectDraftAttachments, within MaxDraftMIMEBytes and its own
// section budget, with at most maxFiles files and one well-formed Message-ID, after
// BODYSTRUCTURE shows it is not multipart when files is nil, no Bcc field,
// at most one To mailbox unless addressed, no Cc field unless copied, and
// a From that editSender matches to sender, since the replacement is from
// sender and never switches one.
// checkTrashCopy must then find no copy of it in Trash. Reads of the kept and
// added files share one section budget of maxBytes, capped at MaxDraftMIMEBytes,
// and the composed message must fit MaxDraftMIMEBytes. Any failure so far
// is returned and nothing is written.
//
// The single APPEND follows AppendDraft. Only after its tagged OK does
// EditDraft recheck the session, login and account, Trash under
// checkTrashCopy, the source UID and both roles from a fresh LIST, then issue one native UID MOVE to the same Trash
// mailbox through the write guard. A tagged NO to that MOVE, or an OK whose
// COPYUID does not name the original as moved, is OutcomeUnknown, not a
// refusal. Neither command is ever repeated, and a
// lost APPEND completion leaves the original untouched.
func (adapter *Adapter) EditDraft(ctx context.Context, identifier, login, sender string, closed <-chan struct{}, addressed, copied bool, files []DraftChoice, maxFiles, maxBytes int, compose func([][]byte) string) (DraftEdit, error) {
	if closed == nil || !ValidForwardMailbox(login) || !adapter.sendsAs(login, sender) || compose == nil || len(files) > maxFiles {
		return DraftEdit{}, errorCode(CodeInvalidRequest)
	}
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return DraftEdit{}, err
	}
	parts, err := adapter.draftChoices(id, files)
	if err != nil {
		return DraftEdit{}, err
	}

	worker, release, err := adapter.lease(ctx, "edit_draft", true, closed)
	if err != nil {
		return DraftEdit{}, err
	}
	defer release()

	if adapter.closed || !adapter.pinnedCurrent(worker) || worker.session == nil || worker.login != login || !sessionOpen(closed) {
		return DraftEdit{}, errorCode(CodeAuthentication)
	}
	session := worker.session
	if id.Account != worker.account {
		return DraftEdit{}, errorCode(CodeStaleMessageID)
	}
	if !session.SupportsMove() {
		return DraftEdit{}, errorCode(CodeUnsupported)
	}

	// Added files are read first, so the original is selected and checked
	// last before the APPEND.
	contents := make([][]byte, len(files))
	var keptSections []string
	selectionBudget := &sectionBudget{remaining: min(maxBytes, MaxDraftMIMEBytes)}
	err = adapter.editRead(ctx, session, func(ctx context.Context) error {
		for index, part := range parts {
			if files[index].Keep != "" {
				keptSections = append(keptSections, part.Part)
				continue
			}
			var approved []AttachmentMetadata
			if files[index].Filename != "" {
				approved = []AttachmentMetadata{{Filename: files[index].Filename, ContentType: files[index].ContentType}}
			}
			added, err := adapter.readSelectedFiles(ctx, worker, part, []string{part.Part}, approved, selectionBudget)
			if err != nil {
				return err
			}
			contents[index] = added[0]
		}
		return nil
	})
	if err != nil {
		return DraftEdit{}, err
	}

	var drafts, trash, messageID string
	err = adapter.editRead(ctx, session, func(ctx context.Context) error {
		var whole wholeDraft
		drafts, trash, messageID, err = adapter.selectTrashableDraft(ctx, session, id, func(ctx context.Context, session bridgeSession) ([]byte, error) {
			structure, err := session.fetchUIDStructure(ctx, id.UID)
			if err != nil {
				return nil, err
			}
			// A multipart original needs an explicit choice of files.
			if _, multipart := structure.(*multiPartStructure); multipart && files == nil {
				return nil, errorCode(CodeInvalidRequest)
			}
			whole, err = adapter.readWholeDraft(ctx, session, id, structure, &sectionBudget{remaining: MaxDraftMIMEBytes}, maxFiles, keptSections, selectionBudget)
			// The replacement never carries or silently drops a Bcc.
			if err == nil && len(rawHeaderFields(whole.raw, "Bcc")) != 0 {
				return nil, errorCode(CodeUnsupported)
			}
			// Several To mailboxes, or any Cc field, need an explicit
			// replacement.
			if err == nil && ((!addressed && !singleDraftTo(whole.raw)) || (!copied && len(rawHeaderFields(whole.raw, "Cc")) != 0)) {
				return nil, errorCode(CodeInvalidRequest)
			}
			// The replacement never silently drops or switches a sender.
			if err == nil {
				err = editSender(whole.raw, login, sender)
			}
			return whole.raw, err
		})
		if err != nil {
			return err
		}
		for index, part := range parts {
			if files[index].Keep == "" {
				continue
			}
			kept := slices.Index(whole.sections, part.Part)
			if kept < 0 {
				return errorCode(CodeUnsupported)
			}
			file := whole.files[kept]
			if named := files[index].Filename; named != "" && (whole.names[kept] != named ||
				file.ContentType != cmp.Or(files[index].ContentType, "application/octet-stream")) {
				return errorCode(CodeInvalidRequest)
			}
			contents[index] = file.Content
		}
		return nil
	})
	if err != nil {
		return DraftEdit{}, err
	}

	message := compose(contents)
	if message == "" || !strings.HasSuffix(message, "\r\n") {
		return DraftEdit{}, errorCode(CodeInvalidRequest)
	}
	if len(message) > MaxDraftMIMEBytes {
		return DraftEdit{}, &Error{Code: CodeBoundsExceeded, EncodedBytes: len(message)}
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
	if worker.session != session || worker.login != login || worker.account != id.Account || !sessionOpen(closed) {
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
	edit.Original = adapter.trashDraft(ctx, session, id, trash)
	return edit, nil
}

// singleDraftTo reports whether a draft's complete root header raw names at
// most one To mailbox, in at most one To field that parses.
func singleDraftTo(raw []byte) bool {
	to := rawHeaderFields(raw, "To")
	if len(to) == 0 {
		return true
	}
	mailboxes, ok := replyAllMailboxes(to[0])
	return len(to) == 1 && ok && len(mailboxes) <= 1
}

// editSender checks the From of a draft's complete root header raw against
// sender, the From of its replacement: under loginDraft for login, otherwise
// as the one From mailbox ReadDraft requires. A malformed or repeated From is
// unsupported, and any other sender is an invalid request.
func editSender(raw []byte, login, sender string) error {
	if sender == login {
		if !loginDraft(raw, login) {
			return errorCode(CodeUnsupported)
		}
		return nil
	}
	from := rawHeaderFields(raw, "From")
	if len(from) != 1 {
		return errorCode(CodeUnsupported)
	}
	mailboxes, ok := fromMailboxes(from[0])
	if !ok || len(mailboxes) != 1 {
		return errorCode(CodeUnsupported)
	}
	if approved, _ := CanonicalForwardMailbox(sender); mailboxes[0] != approved {
		return errorCode(CodeInvalidRequest)
	}
	return nil
}

// loginDraft reports whether every From field of a draft's complete root
// header raw parses under fromMailboxes and names only login.
func loginDraft(raw []byte, login string) bool {
	owner, _ := CanonicalForwardMailbox(login)
	for _, from := range rawHeaderFields(raw, "From") {
		mailboxes, ok := fromMailboxes(from)
		if !ok || len(mailboxes) == 0 || slices.ContainsFunc(mailboxes, func(mailbox string) bool { return mailbox != owner }) {
			return false
		}
	}
	return true
}

// fromMailboxes returns the canonical mailboxes of one unfolded From value
// under replyAllMailboxes, but refuses group syntax, which From never allows
// (RFC 5322 section 3.6.2): a colon outside a comment, quoted string or
// domain literal.
func fromMailboxes(value string) ([]string, bool) {
	stripped, ok := stripAddressCFWS(value)
	if !ok {
		return nil, false
	}
	var quote byte // '"' or ']' while inside a quoted string or literal
	for i := 0; i < len(stripped); i++ {
		switch c := stripped[i]; {
		case quote != 0 && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"':
			quote = '"'
		case c == '[':
			quote = ']'
		case c == ':':
			return nil, false
		}
	}
	return replyAllMailboxes(value)
}

// draftChoices returns, in order, the part each of files chooses, checked
// before any Bridge command: a kept part of the original id names, or an
// added part of its Source, each chosen once under any spelling.
func (adapter *Adapter) draftChoices(id messageIDPayload, files []DraftChoice) ([]messageIDPayload, error) {
	parts := make([]messageIDPayload, 0, len(files))
	chosen := make([]messageIDPayload, 0, len(files))
	for _, file := range files {
		message, partID := id, file.Keep
		switch {
		case (file.Keep == "") == (file.Source == "" && file.Part == ""), file.Filename == "" && file.ContentType != "",
			file.Keep == "" && file.Filename != "" && file.ContentType == "":
			return nil, errorCode(CodeInvalidRequest)
		case file.Keep == "":
			source, err := adapter.decodeMessageID(file.Source)
			if err != nil {
				return nil, err
			}
			message, partID = source, file.Part
		}
		sections, err := adapter.selectedSections(message, []string{partID})
		if err != nil {
			return nil, err
		}
		part := message
		part.Part = sections[0]
		key := part
		key.Mailbox = canonicalMailbox(key.Mailbox)
		if slices.Contains(chosen, key) {
			return nil, errorCode(CodeInvalidRequest)
		}
		parts, chosen = append(parts, part), append(chosen, key)
	}
	return parts, nil
}

// editRead runs one group of EditDraft reads on session under its own
// command deadline, and drops the session after an error that leaves it
// unusable. A local bounds refusal leaves no response pending, so it keeps
// the session.
func (adapter *Adapter) editRead(ctx context.Context, session bridgeSession, read func(context.Context) error) error {
	readContext, cancel := adapter.operationContext(ctx)
	defer cancel()
	err := read(readContext)
	if err == errPreflightBounds {
		return errorCode(CodeBoundsExceeded)
	}
	err = mapIMAPError(readContext, err)
	if err != nil && adapter.invalidatesSession(err) {
		adapter.invalidate(session)
	}
	return err
}

// DiscardDraft moves one selected draft to Trash with one native UID MOVE.
// Discarding is reversible: it never deletes, expunges, copies or stores a
// flag, and never empties Trash.
//
// On the session that will write, the ID must have been issued for the
// current account, the server must advertise native MOVE, and a fresh LIST
// must show a unique selectable \Drafts holder holding the ID's mailbox and a
// different unique \Trash holder, under the rules of
// resolveAttributeDestination. SELECT then confirms the UIDVALIDITY, a
// nonempty Drafts and the UID, the draft's complete root header must hold one
// well-formed Message-ID, and checkTrashCopy must find no copy of it in Trash.
// Any failure so far is returned and nothing is written.
//
// The MOVE follows the same checks as EditDraft's, through the write guard.
// It returns OutcomeApplied only for an OK whose COPYUID names the draft as
// moved. Any MOVE sent without that confirmation, including a tagged NO, is
// OutcomeUnknown and drops the session; it is never repeated and nothing
// else is tried. Every other ending wrote nothing and is returned as an
// error.
func (adapter *Adapter) DiscardDraft(ctx context.Context, identifier string) (string, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return "", err
	}

	release, err := adapter.acquire(ctx, "discard_draft")
	if err != nil {
		return "", err
	}
	defer release()

	var session bridgeSession
	var trash string
	// Only the reads before the MOVE are replayed, and only once.
	for attempt := 0; ; attempt++ {
		readContext, cancel := adapter.operationContext(ctx)
		session, err = adapter.sessionForOperation(readContext)
		switch {
		case err != nil:
		case !sessionOpen(adapter.workers[0].connectionClosed):
			// A session Bridge already closed no longer reports MOVE.
			err = errorCode(CodeBridgeUnreachable)
		case id.Account != adapter.workers[0].account:
			// This session may have reopened as another login since the ID was issued.
			err = errorCode(CodeStaleMessageID)
		default:
			_, trash, _, err = adapter.selectTrashableDraft(readContext, session, id, func(ctx context.Context, session bridgeSession) ([]byte, error) {
				return readDraftHeader(ctx, session, id.UID, nil, adapter.config.Bounds.MaxHeaderBytes, nil)
			})
		}
		err = mapIMAPError(readContext, err)
		retry := attempt == 0 && adapter.canReplay(readContext, err)
		cancel()
		if err == nil {
			break
		}
		if session != nil && (retry || adapter.invalidatesSession(err)) {
			adapter.invalidate(session)
		}
		if !retry {
			return "", err
		}
	}

	result := adapter.trashDraft(ctx, session, id, trash)
	switch result.Outcome {
	case OutcomeApplied:
		return OutcomeApplied, nil
	case OutcomeUnknown:
		// Never reuse a session with a MOVE whose effect is uncertain.
		adapter.invalidate(session)
		return OutcomeUnknown, nil
	}
	if result.Code == CodeMessageNotFound {
		return "", errorCode(CodeStaleMessageID)
	}
	return "", errorCode(result.Code)
}

// trashDraft issues the one native UID MOVE of the draft to trash after
// prepareMove rechecks its UID and, from a fresh LIST, that the same Drafts
// and Trash mailboxes still hold their roles. Bridge can label the draft
// Trash and still answer NO when removing its Drafts label fails, so a tagged
// NO leaves its place unknown, as does an OK whose COPYUID does not name it.
func (adapter *Adapter) trashDraft(ctx context.Context, session bridgeSession, id messageIDPayload, trash string) TriageResult {
	result, _ := adapter.moveUID(ctx, session, id.UID, func(listing []listedMailbox) (string, bool) {
		target, ok := draftEditRoles(listing, id.Mailbox)
		return target, ok && target == trash
	}, true)
	if result.Outcome == OutcomeRefused && result.Code == CodeIMAPCommand {
		result.Outcome = OutcomeUnknown
	}
	return result
}

// selectTrashableDraft requires native MOVE and, from a fresh LIST, the
// draft's mailbox to be the one Drafts and a different mailbox the one Trash,
// under draftEditRoles. It then selects Drafts read-write on session and
// confirms the UIDVALIDITY, that Drafts is not empty and the UID. It reads
// the draft with read, which returns its complete root header, and runs
// checkTrashCopy. It returns the Drafts and Trash mailbox names and the
// draft's Message-ID.
func (adapter *Adapter) selectTrashableDraft(ctx context.Context, session bridgeSession, id messageIDPayload, read func(context.Context, bridgeSession) ([]byte, error)) (string, string, string, error) {
	if !session.SupportsMove() {
		return "", "", "", errorCode(CodeUnsupported)
	}
	listing, err := session.ListMailboxes(ctx, adapter.config.Bounds.MaxFolderResults)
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

	raw, err := read(ctx, session)
	if err != nil {
		return "", "", "", err
	}
	messageID, err := draftMessageID(raw)
	if err != nil {
		return "", "", "", err
	}
	if err := checkTrashCopy(ctx, session, id, drafts, trash, messageID); err != nil {
		return "", "", "", err
	}

	return drafts, trash, messageID, nil
}

// draftMessageID returns the one well-formed Message-ID of a draft's root
// header. Without it, a copy in Trash cannot be ruled out.
func draftMessageID(raw []byte) (string, error) {
	values := rawHeaderFields(raw, "Message-ID")
	if len(values) != 1 {
		return "", errorCode(CodeUnsupported)
	}
	messageID, ok := replyParentID(values[0])
	if !ok {
		return "", errorCode(CodeUnsupported)
	}
	return messageID, nil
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
