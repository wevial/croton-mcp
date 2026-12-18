package bridge

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"
)

// foldersPrefix is the only user-folder namespace accepted as a destination.
const foldersPrefix = "Folders/"

// rootSystemAttributes are the protocol attributes that authorize a
// hierarchy-root destination. An English name alone never does.
var rootSystemAttributes = []string{`\Sent`, `\Drafts`, `\Junk`, `\Archive`, `\Trash`}

// refusedDestinationAttributes mark nonselectable mailboxes and virtual views.
var refusedDestinationAttributes = []string{`\Noselect`, `\NonExistent`, `\All`, `\Flagged`}

// Move natively moves each UID of one source mailbox generation to one exact,
// existing destination. Self-moves are refused for every UID before any
// connection is used; the shared batch rules are those of move.
func (adapter *Adapter) Move(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, destination string) ([]TriageResult, error) {
	return adapter.moveToName(ctx, "move", mailbox, uidValidity, uids, destination, resolveMoveDestination)
}

// MoveToFolder is Move limited to an ordinary destination: exactly INBOX or a
// Folders/ folder, never one carrying a system role attribute. A remote call
// can name only these, whatever the mail it read suggests.
func (adapter *Adapter) MoveToFolder(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, destination string) ([]TriageResult, error) {
	return adapter.moveToName(ctx, "move_to_folder", mailbox, uidValidity, uids, destination, resolveOrdinaryDestination)
}

// RestoreFromTrash is MoveToFolder from a source that each fresh listing on
// the writing session shows is the one selectable mailbox marked \Trash. A
// name alone never identifies Trash, and the original folder is never
// inferred: the caller names the ordinary destination.
func (adapter *Adapter) RestoreFromTrash(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32, destination string) ([]TriageResult, error) {
	return adapter.moveFromRole(ctx, "restore_from_trash", mailbox, uidValidity, uids, `\Trash`, destination)
}

// MarkSpam natively moves each UID from INBOX or an ordinary Folders/ source to
// the one selectable mailbox the fresh listing marks \Junk, at any hierarchy
// level. The caller never names the destination, and the first
// resolved Junk mailbox is kept for the batch: a source that gains a role or a
// Junk role that moves or becomes ambiguous refuses that UID and every later
// one. It changes no sender policy.
func (adapter *Adapter) MarkSpam(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]TriageResult, error) {
	if err := validateTriageRequest(mailbox, uidValidity, uids); err != nil {
		return nil, err
	}

	pinned := ""
	return adapter.move(ctx, "mark_spam", mailbox, uidValidity, uids, func(listing []listedMailbox) (string, bool) {
		if _, ok := resolveOrdinaryDestination(listing, mailbox); !ok {
			return "", false
		}
		holder := roleHolder(listing, `\Junk`)
		if holder == nil || pinned != "" && holder.Name != pinned {
			return "", false
		}
		pinned = holder.Name

		return holder.Name, true
	})
}

// UnmarkSpam natively moves each UID to INBOX from a source that each fresh
// listing on the writing session shows is the one selectable mailbox marked
// \Junk. The caller never names the destination, and no earlier folder is
// inferred.
func (adapter *Adapter) UnmarkSpam(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]TriageResult, error) {
	return adapter.moveFromRole(ctx, "unmark_spam", mailbox, uidValidity, uids, `\Junk`, "INBOX")
}

func (adapter *Adapter) moveFromRole(ctx context.Context, operation, mailbox string, uidValidity uint32, uids []uint32, role, destination string) ([]TriageResult, error) {
	return adapter.moveToName(ctx, operation, mailbox, uidValidity, uids, destination, func(listing []listedMailbox, destination string) (string, bool) {
		if !isRoleSource(listing, mailbox, role) {
			return "", false
		}

		return resolveOrdinaryDestination(listing, destination)
	})
}

func (adapter *Adapter) moveToName(ctx context.Context, operation, mailbox string, uidValidity uint32, uids []uint32, destination string, resolve func([]listedMailbox, string) (string, bool)) ([]TriageResult, error) {
	if err := validateTriageRequest(mailbox, uidValidity, uids); err != nil {
		return nil, err
	}
	if err := validateMoveDestination(destination); err != nil {
		return nil, err
	}

	if mailboxIdentityMatches(mailbox, destination) {
		results := pendingResults(uids)
		refuseRemaining(results)
		return results, nil
	}

	return adapter.move(ctx, operation, mailbox, uidValidity, uids, func(listing []listedMailbox) (string, bool) {
		return resolve(listing, destination)
	})
}

// Archive natively moves each UID to the one mailbox the fresh listing marks
// with the \Archive attribute. See moveToAttribute.
func (adapter *Adapter) Archive(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]TriageResult, error) {
	return adapter.moveToAttribute(ctx, "archive", mailbox, uidValidity, uids, `\Archive`)
}

// Trash natively moves each UID to the one mailbox the fresh listing marks
// with the \Trash attribute. It never deletes, expunges or empties anything.
// See moveToAttribute.
func (adapter *Adapter) Trash(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]TriageResult, error) {
	return adapter.moveToAttribute(ctx, "trash", mailbox, uidValidity, uids, `\Trash`)
}

// Resolve the attribute from each fresh listing before checking for a self-move.
func (adapter *Adapter) moveToAttribute(ctx context.Context, operation, mailbox string, uidValidity uint32, uids []uint32, attribute string) ([]TriageResult, error) {
	if err := validateTriageRequest(mailbox, uidValidity, uids); err != nil {
		return nil, err
	}

	return adapter.move(ctx, operation, mailbox, uidValidity, uids, func(listing []listedMailbox) (string, bool) {
		target, ok := resolveAttributeDestination(listing, attribute)
		if !ok || mailboxIdentityMatches(mailbox, target) {
			return "", false
		}

		return target, true
	})
}

// destinationResolver picks the exact move target from one fresh listing, or
// reports that the destination is unsupported.
type destinationResolver func([]listedMailbox) (string, bool)

// Confirm each UID and resolve its destination on the writing session. An
// unsupported destination refuses the rest of the batch. An uncertain MOVE
// stops the batch without replay.
func (adapter *Adapter) move(ctx context.Context, operation, mailbox string, uidValidity uint32, uids []uint32, resolve destinationResolver) ([]TriageResult, error) {
	results := pendingResults(uids)

	release, err := adapter.acquire(ctx, operation)
	if err != nil {
		return nil, err
	}
	defer release()

	session, err := adapter.openTriageSource(ctx, mailbox, uidValidity)
	if err != nil {
		return nil, err
	}

	if !session.SupportsMove() {
		refuseRemaining(results)
		return results, nil
	}

	written := false
	for index, uid := range uids {
		result, stop := adapter.moveUID(ctx, session, uid, resolve, false)
		results[index] = result
		if result.Code == CodeUnsupported {
			refuseRemaining(results[index+1:])
			break
		}
		if stop && !written && result.Outcome == OutcomeNotAttempted {
			return nil, errorCode(result.Code)
		}
		if stop {
			break
		}
		written = written || result.Outcome == OutcomeApplied
	}

	return results, nil
}

func pendingResults(uids []uint32) []TriageResult {
	results := make([]TriageResult, len(uids))
	for index, uid := range uids {
		results[index] = TriageResult{UID: uid, Outcome: OutcomeNotAttempted}
	}

	return results
}

// Validate the decoded mailbox name. The LIST parser checks wire encoding.
func validateMoveDestination(destination string) error {
	if destination == "" || !utf8.ValidString(destination) {
		return errorCode(CodeInvalidRequest)
	}
	if len(destination) > maxMailboxNameBytes {
		return errorCode(CodeBoundsExceeded)
	}

	for _, character := range destination {
		if unicode.IsControl(character) || character == '*' || character == '%' {
			return errorCode(CodeInvalidRequest)
		}
	}

	return nil
}

func refuseRemaining(results []TriageResult) {
	for index := range results {
		results[index] = TriageResult{UID: results[index].UID, Outcome: OutcomeRefused, Code: CodeUnsupported}
	}
}

// moveUID dispatches one UID MOVE after prepareMove validated it. It reports
// whether every later UID must be left unattempted. With confirm, an OK whose
// COPYUID does not name uid as moved is OutcomeUnknown: Gluon answers a bare
// OK when the UID was no longer there to move.
func (adapter *Adapter) moveUID(ctx context.Context, session bridgeSession, uid uint32, resolve destinationResolver, confirm bool) (TriageResult, bool) {
	target, refusal, stop := adapter.prepareMove(ctx, session, uid, resolve)
	if target == "" {
		return refusal, stop
	}

	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	moved, err := session.MoveUID(operationContext, uid, target)
	if err == nil && confirm && !moved {
		return TriageResult{UID: uid, Outcome: OutcomeUnknown, Code: CodeIMAPProtocol}, false
	}
	if err == nil {
		return TriageResult{UID: uid, Outcome: OutcomeApplied}, false
	}

	if CodeOf(err) == CodeAccessDenied {
		return TriageResult{UID: uid, Outcome: OutcomeNotAttempted, Code: CodeAccessDenied}, true
	}

	err = mapIMAPError(operationContext, err)
	switch CodeOf(err) {
	case CodeUnsupported:
		// MOVE stopped being advertised and nothing was sent: the check
		// refused first, or the dispatch guard refused a fallback write and
		// closed the connection, so the session is discarded.
		adapter.invalidate(session)
		return TriageResult{UID: uid, Outcome: OutcomeRefused, Code: CodeUnsupported}, false
	case CodeIMAPCommand:
		// A tagged NO or BAD is a definite refusal of this UID only, for
		// example when the destination disappeared after validation.
		return TriageResult{UID: uid, Outcome: OutcomeRefused, Code: CodeIMAPCommand}, false
	}

	// The MOVE may or may not have applied. Drop the session so the in-flight
	// command cannot complete later, and never replay it.
	adapter.invalidate(session)
	return TriageResult{UID: uid, Outcome: OutcomeUnknown, Code: CodeOf(err)}, true
}

// Recheck membership and the destination on the dispatch session before each MOVE.
func (adapter *Adapter) prepareMove(ctx context.Context, session bridgeSession, uid uint32, resolve destinationResolver) (string, TriageResult, bool) {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	if err := requireMessageUID(operationContext, session, uid); err != nil {
		if CodeOf(err) == CodeStaleMessageID {
			return "", TriageResult{UID: uid, Outcome: OutcomeRefused, Code: CodeMessageNotFound}, false
		}

		return "", adapter.abandonUID(operationContext, session, uid, err), true
	}

	listing, err := session.ListMailboxes(operationContext, adapter.config.Bounds.MaxFolderResults)
	if err != nil {
		return "", adapter.abandonUID(operationContext, session, uid, err), true
	}

	target, ok := resolve(listing)
	if !ok {
		return "", TriageResult{UID: uid, Outcome: OutcomeRefused, Code: CodeUnsupported}, false
	}

	return target, TriageResult{}, false
}

// abandonUID reports a UID for which nothing was dispatched on a session that
// is no longer trustworthy, so no later UID is attempted either.
func (adapter *Adapter) abandonUID(ctx context.Context, session bridgeSession, uid uint32, err error) TriageResult {
	adapter.invalidate(session)
	return TriageResult{UID: uid, Outcome: OutcomeNotAttempted, Code: CodeOf(mapIMAPError(ctx, err))}
}

// resolveMoveDestination accepts exactly one listed, selectable, non-virtual
// mailbox that is INBOX, an exact Folders/ entry or a hierarchy root carrying
// a system protocol attribute. Everything else, including Labels/, is refused.
func resolveMoveDestination(listing []listedMailbox, destination string) (string, bool) {
	match := selectableDestination(listing, destination)
	if target, ok := ordinaryDestination(match); ok {
		return target, true
	}
	if match != nil && isHierarchyRoot(*match) && hasAttribute(match.Attributes, rootSystemAttributes) {
		return match.Name, true
	}

	return "", false
}

// resolveOrdinaryDestination accepts only INBOX or an exact Folders/ entry,
// and refuses either when it carries a system role attribute.
func resolveOrdinaryDestination(listing []listedMailbox, destination string) (string, bool) {
	match := selectableDestination(listing, destination)
	if match == nil || hasAttribute(match.Attributes, rootSystemAttributes) {
		return "", false
	}

	return ordinaryDestination(match)
}

// selectableDestination returns the one listed, selectable, non-virtual match.
func selectableDestination(listing []listedMailbox, destination string) *listedMailbox {
	var match *listedMailbox
	for index := range listing {
		if !mailboxIdentityMatches(destination, listing[index].Name) {
			continue
		}
		if match != nil {
			return nil
		}
		match = &listing[index]
	}
	if match == nil || hasAttribute(match.Attributes, refusedDestinationAttributes) {
		return nil
	}

	return match
}

func ordinaryDestination(match *listedMailbox) (string, bool) {
	switch {
	case match == nil:
		return "", false
	case strings.EqualFold(match.Name, "INBOX"):
		return "INBOX", true
	case match.Delimiter == '/' && strings.HasPrefix(match.Name, foldersPrefix) && len(match.Name) > len(foldersPrefix):
		return match.Name, true
	default:
		return "", false
	}
}

// resolveAttributeDestination maps attribute to the one listed mailbox that
// carries it. Several holders, selectable or not, are ambiguous. The holder
// must then pass every explicit destination rule, so Labels/, virtual views
// and nonselectable mailboxes are refused, and it must not be a Bridge
// aggregate view even when that view's \All or \Flagged attribute is missing.
// A name only ever narrows the mapping; it never authorizes one.
func resolveAttributeDestination(listing []listedMailbox, attribute string) (string, bool) {
	var holder *listedMailbox
	for index := range listing {
		if !hasAttribute(listing[index].Attributes, []string{attribute}) {
			continue
		}
		if holder != nil {
			return "", false
		}
		holder = &listing[index]
	}
	if holder == nil || strings.EqualFold(holder.Name, "All Mail") || strings.EqualFold(holder.Name, "Starred") {
		return "", false
	}

	return resolveMoveDestination(listing, holder.Name)
}

// isRoleSource reports whether mailbox is the one selectable mailbox listing
// marks with the role attribute. A source is not a move destination, so no
// destination namespace rule applies.
func isRoleSource(listing []listedMailbox, mailbox, attribute string) bool {
	holder := roleHolder(listing, attribute)
	return holder != nil && mailboxIdentityMatches(mailbox, holder.Name)
}

// roleHolder returns the one selectable mailbox listing marks with the role
// attribute, as selectableRoleHolder does, unless it is a Bridge aggregate
// view, which never holds a role a move uses.
func roleHolder(listing []listedMailbox, attribute string) *listedMailbox {
	holder := selectableRoleHolder(listing, attribute)
	if holder == nil || hasAttribute(holder.Attributes, refusedDestinationAttributes) || strings.EqualFold(holder.Name, "All Mail") || strings.EqualFold(holder.Name, "Starred") {
		return nil
	}

	return holder
}

// selectableRoleHolder returns the one selectable mailbox listing marks with
// the role attribute, at any hierarchy level and whatever its name.
// Nonselectable holders are ignored and several selectable ones are
// ambiguous.
func selectableRoleHolder(listing []listedMailbox, attribute string) *listedMailbox {
	var holder *listedMailbox
	for index := range listing {
		attributes := listing[index].Attributes
		if !hasAttribute(attributes, []string{attribute}) || hasAttribute(attributes, []string{`\Noselect`, `\NonExistent`}) {
			continue
		}
		if holder != nil {
			return nil
		}
		holder = &listing[index]
	}

	return holder
}

func isHierarchyRoot(mailbox listedMailbox) bool {
	if strings.Contains(mailbox.Name, "/") {
		return false
	}

	return mailbox.Delimiter == 0 || !strings.ContainsRune(mailbox.Name, mailbox.Delimiter)
}

func hasAttribute(attributes, wanted []string) bool {
	for _, attribute := range attributes {
		for _, candidate := range wanted {
			if strings.EqualFold(attribute, candidate) {
				return true
			}
		}
	}

	return false
}
