package bridge

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// labelsPrefix is the only namespace ApplyLabel writes to.
const labelsPrefix = "Labels/"

// OutcomeAlreadyLabelled reports that the label view already held the message
// at check time, so no COPY was sent.
const OutcomeAlreadyLabelled = "already_labelled"

// OutcomeLabelStateUnknown reports that the bounded membership check could not
// settle whether the label view held the message, or that another mailbox took
// the label's name during it, so no COPY was sent.
const OutcomeLabelStateUnknown = "label_state_unknown"

// OutcomeStaleID reports that the message's UID was gone from its source at
// check time, so no COPY was sent for it.
const OutcomeStaleID = "stale_id"

// protonIDHeader carries the Proton message ID. Bridge sets it on every IMAP
// literal, replacing any sender-supplied field, so every label view of one
// message carries the same value.
const protonIDHeader = "X-Pm-Internal-Id"

var protonMessageID = regexp.MustCompile(`^[A-Za-z0-9_=-]{1,256}$`)

// importantAttribute is the special-use role rootSystemAttributes leaves out,
// as no move is authorized by it. Neither end of a label COPY may carry it.
const importantAttribute = `\Important`

// ApplyLabel adds one exact existing label to the 1 to MaxTriageUIDs
// messages that opaque IDs of one source mailbox generation select, with one
// UID COPY of their UID set into that label's Labels/ view, and reports an
// outcome for each ID in request order. It never sends a MOVE, STORE or
// EXPUNGE, and never copies to a folder, so each message keeps its folder,
// UID, flags and other labels. IDs from more than one source generation or
// selecting one UID twice fail as CodeInvalidRequest with nothing sent; INBOX
// matches case-insensitively.
//
// Every check runs read-only on the writing session: EXAMINE confirms the
// source's UIDVALIDITY and login and each ID's UID, one fresh LIST must show
// a role-free INBOX or ordinary Folders/ source and an exact selectable,
// role-free Labels/ entry, and the label view's messages of each source
// message's exact size are checked for its Proton ID. Bridge re-adds a label
// it already holds by first removing it through Proton, so a held label is
// reported as OutcomeAlreadyLabelled without a COPY, and a label the bounded
// check cannot settle as OutcomeLabelStateUnknown without one. Bridge resets
// a message's flags from Proton when the label syncs, so a message still to
// be copied with a flag that reset would change then fails the call as
// CodeUnsupported. Only then, once the source's generation and UIDs are
// rechecked read-only, and for a remote call only while its bearer is
// authorized, is the source selected read-write, as Bridge requires for COPY,
// which clears its \Recent flags. A UID gone from its source, including from a source
// that emptied or changed generation, or from a source the session no longer
// logs in to, is reported as OutcomeStaleID without a COPY. Any other
// mismatch fails as CodeUnsupported, with nothing written. Each check phase has one command
// timeout for each message, and each IMAP step in it one command timeout; a
// batch's checks, every recovery pass included, share all but the COPY's one
// of the LabelBatchTimeouts its size counts. A sent COPY is
// reported, never replayed: each message is applied when the OK's COPYUID
// names its source UID and the label generation the checks verified, and a
// read-only readback of the source on the same session, within the COPY's
// command timeout, still shows the ID's generation and UID, and otherwise
// unknown, because Bridge applies the label through Proton before it can
// still answer NO, an OK without that COPYUID may have copied nothing, one
// naming another generation went to whichever mailbox took the label's name
// after the last check, and a copy whose source no longer shows the message
// may not have kept it there.
//
// A batch call, made with messageIds, also reports each UID as OutcomeStaleID
// when a listing confirms its source is gone, and recovers from a FETCH that
// a move left without a UID's row. A call made with one messageId keeps the
// error either fails with.
func (adapter *Adapter) ApplyLabel(ctx context.Context, identifiers []string, label string, batch bool) ([]TriageResult, error) {
	source, messages, err := adapter.decodeLabelSource(identifiers)
	if err != nil {
		return nil, err
	}
	if err := validateLabel(label); err != nil {
		return nil, err
	}

	release, err := adapter.acquire(ctx, "apply_label")
	if err != nil {
		return nil, err
	}
	defer release()

	// A FETCH that another client's move leaves without a requested UID's row
	// fails as CodeIMAPProtocol and closes the connection. Each UID is then
	// confirmed on a fresh session, and the checks run again, before any
	// write, for the UIDs left only when one was found gone, so every pass
	// settles at least one more UID. Every pass shares the batch's one check
	// budget, so the slot is held no longer than LabelBatchTimeouts counts.
	checks := ctx
	if batch {
		timeout := time.Duration(adapter.config.IMAP.CommandTimeoutMs) * time.Millisecond
		var stop context.CancelFunc
		checks, stop = context.WithTimeout(ctx, timeout*time.Duration(LabelBatchTimeouts(len(messages))-1))
		defer stop()
	}
	session, target, generation, err := adapter.checkLabelCopy(checks, source, messages, label, batch)
	for batch && CodeOf(err) == CodeIMAPProtocol && adapter.settleGoneLabelUIDs(checks, source, messages) {
		if len(messages.pending()) == 0 {
			return messages.results(), nil
		}
		session, target, generation, err = adapter.checkLabelCopy(checks, source, messages, label, batch)
	}
	if err != nil {
		return nil, err
	}
	uids := messages.pending()
	if len(uids) == 0 {
		return messages.results(), nil
	}

	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	copied, err := session.CopyUIDs(operationContext, uids, target, generation)
	if err == nil {
		adapter.confirmCopiedSources(operationContext, session, source, messages, copied)
		if len(copied) == len(uids) {
			return messages.results(), nil
		}
		// The OK's COPYUID left out a UID that may or may not have copied.
		adapter.invalidate(session)
		messages.settle(OutcomeUnknown, CodeIMAPProtocol)
		return messages.results(), nil
	}

	// Nothing is sent when the write dispatch or the guard refuses, so either
	// is a request error.
	if CodeOf(err) == CodeAccessDenied {
		return nil, err
	}
	err = mapIMAPError(operationContext, err)
	adapter.invalidate(session)
	if CodeOf(err) == CodeUnsupported {
		// The guard refused the write and closed the connection.
		return nil, err
	}

	// The COPY may or may not have applied, even after a tagged NO or an OK
	// without a COPYUID naming the source UIDs in the verified generation.
	// Drop the session so the in-flight command cannot complete later, and
	// never replay it.
	messages.settle(OutcomeUnknown, CodeOf(err))
	return messages.results(), nil
}

// confirmCopiedSources settles each message whose UID copied names. A
// COPYUID shows the label received a copy, not that the source still holds
// the message, so it is OutcomeApplied only when one read-only EXAMINE of the
// source shows the ID's generation, a UID search still finds the UID and
// Settle shows the searches' replies were whole.
func (adapter *Adapter) confirmCopiedSources(ctx context.Context, session bridgeSession, source messageIDPayload, messages labelMessages, copied []uint32) {
	code := ""
	var gone []uint32
	snapshot, err := session.Examine(ctx, source.Mailbox)
	switch {
	case err != nil:
		adapter.invalidate(session)
		code = CodeOf(mapIMAPError(ctx, err))
	case snapshot.UIDValidity != source.UIDValidity || snapshot.Messages == 0:
		// Bridge answers NO to a UID SEARCH in an empty mailbox, so an
		// emptied source, like one of another generation, shows no UID.
		code = CodeIMAPProtocol
	default:
		for _, uid := range copied {
			err := requireMessageUID(ctx, session, uid)
			if CodeOf(err) == CodeStaleMessageID {
				gone = append(gone, uid)
				continue
			}
			if err != nil {
				adapter.invalidate(session)
				code = CodeOf(mapIMAPError(ctx, err))
				break
			}
		}
		// go-imap returns a search before it reads its tagged line's end, so
		// the searches count only once Settle shows that line was whole.
		if code == "" {
			if err := session.Settle(ctx); err != nil {
				adapter.invalidate(session)
				code = CodeOf(mapIMAPError(ctx, err))
			}
		}
	}
	for index := range messages {
		uid := messages[index].uid
		switch {
		case !slices.Contains(copied, uid):
		case code != "":
			messages[index].outcome, messages[index].code = OutcomeUnknown, code
		case slices.Contains(gone, uid):
			messages[index].outcome, messages[index].code = OutcomeUnknown, CodeIMAPProtocol
		default:
			messages[index].outcome = OutcomeApplied
		}
	}
}

// checkLabelCopy opens the source and runs every check before the COPY,
// settling each message ApplyLabel reports without one. It returns the
// session, the exact label and its verified generation for the rest.
func (adapter *Adapter) checkLabelCopy(ctx context.Context, source messageIDPayload, messages labelMessages, label string, batch bool) (bridgeSession, string, uint32, error) {
	// A changed generation, a session reopened as another login since the
	// IDs were issued, and an emptied source, where Bridge answers NO to a UID
	// SEARCH, each leave every requested UID stale, as does, for a batch, a
	// source that EXAMINE refuses and a listing shows is gone.
	session, snapshot, err := adapter.openSource(ctx, source.Mailbox, source.UIDValidity, bridgeSession.Examine)
	if CodeOf(err) == CodeStaleMessageID || err == nil && (source.Account != adapter.workers[0].account || snapshot.Messages == 0) ||
		batch && CodeOf(err) == CodeIMAPCommand && adapter.sourceAbsent(ctx, source.Mailbox) {
		messages.settle(OutcomeStaleID, "")
		return nil, "", 0, nil
	}
	if err != nil {
		return nil, "", 0, err
	}

	target, err := adapter.resolveLabelTarget(ctx, session, source, messages, label)
	if err != nil || target == "" {
		return nil, "", 0, err
	}
	generation, err := adapter.prepareLabelCopy(ctx, session, source, messages, target, batch)
	return session, target, generation, err
}

// settleGoneLabelUIDs confirms each UID that may still be copied on a fresh
// session, settles one that is gone as OutcomeStaleID, and reports whether it
// settled any.
func (adapter *Adapter) settleGoneLabelUIDs(ctx context.Context, source messageIDPayload, messages labelMessages) bool {
	pending := len(messages.pending())
	session, snapshot, err := adapter.openSource(ctx, source.Mailbox, source.UIDValidity, bridgeSession.Examine)
	switch {
	case CodeOf(err) == CodeStaleMessageID || err == nil && (source.Account != adapter.workers[0].account || snapshot.Messages == 0) ||
		CodeOf(err) == CodeIMAPCommand && adapter.sourceAbsent(ctx, source.Mailbox):
		messages.settle(OutcomeStaleID, "")
	case err == nil:
		deadline := adapter.labelDeadline(ctx, messages)
		defer deadline.end()
		if adapter.confirmSourceUIDs(deadline, session, source, messages) != nil {
			return false
		}
	}
	return len(messages.pending()) < pending
}

// sourceAbsent reports whether one complete, bounded LIST shows no mailbox
// named mailbox, as when it was renamed or deleted. A listing that fails or
// outgrows its bound shows nothing.
func (adapter *Adapter) sourceAbsent(ctx context.Context, mailbox string) bool {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	session, err := adapter.sessionForOperation(operationContext)
	if err != nil {
		return false
	}
	listing, err := session.ListMailboxes(operationContext, adapter.config.Bounds.MaxFolderResults)
	if err != nil {
		adapter.invalidate(session)
		return false
	}
	return !slices.ContainsFunc(listing, func(entry listedMailbox) bool { return mailboxIdentityMatches(mailbox, entry.Name) })
}

// decodeLabelSource decodes 1 to MaxTriageUIDs IDs that select distinct UIDs
// of one source generation under one login.
func (adapter *Adapter) decodeLabelSource(identifiers []string) (messageIDPayload, labelMessages, error) {
	if len(identifiers) == 0 || len(identifiers) > MaxTriageUIDs {
		return messageIDPayload{}, nil, errorCode(CodeInvalidRequest)
	}
	var source messageIDPayload
	messages := make(labelMessages, len(identifiers))
	for index, identifier := range identifiers {
		id, err := adapter.decodeMessageID(identifier)
		if err != nil {
			return messageIDPayload{}, nil, err
		}
		if index == 0 {
			source = id
		}
		if !mailboxIdentityMatches(source.Mailbox, id.Mailbox) || id.UIDValidity != source.UIDValidity || id.Account != source.Account ||
			slices.ContainsFunc(messages[:index], func(message labelMessage) bool { return message.uid == id.UID }) {
			return messageIDPayload{}, nil, errorCode(CodeInvalidRequest)
		}
		messages[index].uid = id.UID
	}
	return source, messages, nil
}

// resolveLabelTarget confirms each UID in its source, then, unless none is
// left, resolves the exact label from one fresh LIST that also shows an
// ordinary source.
func (adapter *Adapter) resolveLabelTarget(ctx context.Context, session bridgeSession, source messageIDPayload, messages labelMessages, label string) (string, error) {
	deadline := adapter.labelDeadline(ctx, messages)
	defer deadline.end()

	if err := adapter.confirmSourceUIDs(deadline, session, source, messages); err != nil || len(messages.pending()) == 0 {
		return "", err
	}
	listing, err := session.ListMailboxes(deadline.next(), adapter.config.Bounds.MaxFolderResults)
	if err != nil {
		adapter.invalidate(session)
		return "", mapIMAPError(deadline.step, err)
	}
	if _, ok := resolveOrdinaryDestination(listing, source.Mailbox); !ok ||
		hasAttribute(selectableDestination(listing, source.Mailbox).Attributes, []string{importantAttribute}) {
		return "", errorCode(CodeUnsupported)
	}
	target, ok := resolveLabel(listing, label)
	if !ok {
		return "", errorCode(CodeUnsupported)
	}
	return target, nil
}

// confirmSourceUIDs confirms each pending UID in the open source, in request
// order, and reports one that is gone as OutcomeStaleID. Any other failure
// drops the session.
func (adapter *Adapter) confirmSourceUIDs(deadline *labelDeadline, session bridgeSession, source messageIDPayload, messages labelMessages) error {
	for index := range messages {
		if messages[index].outcome != "" {
			continue
		}
		id := source
		id.UID = messages[index].uid
		err := requireSourceUID(deadline.next(), session, id)
		if CodeOf(err) == CodeStaleMessageID {
			messages[index].outcome = OutcomeStaleID
			continue
		}
		if err != nil {
			adapter.invalidate(session)
			return mapIMAPError(deadline.step, err)
		}
	}
	return nil
}

// requireSourceUID confirms the ID's UID in the open source. Bridge answers NO
// to a UID SEARCH in an empty mailbox, so a NO for a source a read-only STATUS
// then shows empty in the ID's own generation, as when its last message left
// after it was opened, is a stale ID. STATUS names the mailbox, so an empty
// one of another generation, as when the source was renamed and another took
// its name, shows nothing about the source.
func requireSourceUID(ctx context.Context, session bridgeSession, id messageIDPayload) error {
	err := requireMessageUID(ctx, session, id.UID)
	if err == nil || CodeOf(err) == CodeStaleMessageID || CodeOf(mapIMAPError(ctx, err)) != CodeIMAPCommand {
		return err
	}
	if status, statusErr := session.Status(ctx, id.Mailbox); statusErr == nil && status.Messages == 0 && status.UIDValidity == id.UIDValidity {
		return errorCode(CodeStaleMessageID)
	}
	return err
}

// validateLabel bounds the decoded name. Unlike a move destination, '*' and
// '%' are allowed: a label is matched exactly against the listing, never used
// as a LIST pattern.
func validateLabel(label string) error {
	if label == "" || !utf8.ValidString(label) || strings.ContainsFunc(label, unicode.IsControl) {
		return errorCode(CodeInvalidRequest)
	}
	if len(label) > maxMailboxNameBytes {
		return errorCode(CodeBoundsExceeded)
	}
	return nil
}

// resolveLabel accepts only the one listed, selectable, non-virtual mailbox
// named exactly label that is a user label: a "/"-delimited Labels/ entry
// below the hierarchy root without a system role attribute or \Important. A
// folder, the Labels root and a bare or differently cased name are refused.
func resolveLabel(listing []listedMailbox, label string) (string, bool) {
	match := selectableDestination(listing, label)
	if match == nil || hasAttribute(match.Attributes, rootSystemAttributes) ||
		hasAttribute(match.Attributes, []string{importantAttribute}) || match.Delimiter != '/' ||
		!strings.HasPrefix(match.Name, labelsPrefix) || len(match.Name) == len(labelsPrefix) {
		return "", false
	}

	return match.Name, true
}
