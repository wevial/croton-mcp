package bridge

import (
	"context"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// CreateMailbox creates one folder or label with one CREATE. name is a full
// Folders/ or Labels/ name: a folder may be nested, and Bridge creates any
// missing parent folder with it, and a label is flat. A name outside the two
// roots, either root itself, a nested label, a blank part, a name or created
// parent Proton would see as a listed one's other than a placeholder, as
// sameName decides, and a name below a listed mailbox that is neither a
// role-free ordinary folder nor a placeholder fail as CodeInvalidRequest, the
// checks needing a fresh LIST, with nothing written.
// A sent CREATE is reported as RenameMailbox describes and never replayed.
func (adapter *Adapter) CreateMailbox(ctx context.Context, name string) (TriageResult, error) {
	if err := validateManagedName(name); err != nil {
		return TriageResult{}, err
	}

	return adapter.manageMailbox(ctx, "create_mailbox", func(_ context.Context, _ bridgeSession, listing []listedMailbox) error {
		return requireNewName(listing, placeholders(listing), name, "")
	}, func(ctx context.Context, session bridgeSession) error {
		return session.CreateMailbox(ctx, name)
	})
}

// RenameMailbox renames one existing folder or label with one RENAME. newName
// must be under the same root as name, and passes the checks CreateMailbox
// applies, except that a change of case only of name is no conflict; any
// other newName Proton sees as name is, and a folder is never moved below
// itself or onto a listed name through a folder below it. name must be
// listed, or the call fails as CodeMailboxNotFound, and must be a role-free
// ordinary folder or user label, or it fails as CodeInvalidRequest, with
// nothing written.
//
// Once the write is sent, a whole OK is applied, a whole NO or BAD is refused
// and anything else is unknown, and the write is never replayed. A write that
// never reached Bridge fails as a request error.
func (adapter *Adapter) RenameMailbox(ctx context.Context, name, newName string) (TriageResult, error) {
	if err := validateManagedName(name); err != nil {
		return TriageResult{}, err
	}
	if err := validateManagedName(newName); err != nil {
		return TriageResult{}, err
	}
	if strings.HasPrefix(name, labelsPrefix) != strings.HasPrefix(newName, labelsPrefix) || strings.HasPrefix(newName, name+"/") {
		return TriageResult{}, errorCode(CodeInvalidRequest)
	}

	return adapter.manageMailbox(ctx, "rename_mailbox", func(_ context.Context, _ bridgeSession, listing []listedMailbox) error {
		if err := requireManaged(listing, name); err != nil {
			return err
		}
		placeholders := placeholders(listing)
		if err := requireNewName(listing, placeholders, newName, name); err != nil {
			return err
		}
		// Bridge moves each folder below name with it, so none may land on a
		// name Proton would see as a listed mailbox's outside name.
		for _, child := range listing {
			rest, below := strings.CutPrefix(child.Name, name+"/")
			if !below {
				continue
			}
			for _, mailbox := range listing {
				if mailbox.Name != name && !strings.HasPrefix(mailbox.Name, name+"/") && !placeholders[mailbox.Name] && sameName(mailbox.Name, newName+"/"+rest) {
					return errorCode(CodeInvalidRequest)
				}
			}
		}
		return nil
	}, func(ctx context.Context, session bridgeSession) error {
		return session.RenameMailbox(ctx, name, newName)
	})
}

// DeleteMailbox deletes one existing folder or label with one DELETE, after
// the checks RenameMailbox applies to name. A folder is deleted only when a
// read-only STATUS just before the DELETE shows it holds no messages and the
// listing shows no folder below it; otherwise the call fails as
// CodeInvalidRequest with nothing written. Both show only this login's view:
// in Bridge's split-address mode a folder shared with another address, or
// one Bridge has not yet synced, can hold messages this view does not show. A label is deleted whatever it
// holds: Proton removes it from its messages, which stay in their folders. A
// sent DELETE is reported as RenameMailbox describes and never replayed.
func (adapter *Adapter) DeleteMailbox(ctx context.Context, name string) (TriageResult, error) {
	if err := validateManagedName(name); err != nil {
		return TriageResult{}, err
	}

	return adapter.manageMailbox(ctx, "delete_mailbox", func(ctx context.Context, session bridgeSession, listing []listedMailbox) error {
		if err := requireManaged(listing, name); err != nil {
			return err
		}
		if strings.HasPrefix(name, labelsPrefix) {
			return nil
		}
		for _, mailbox := range listing {
			if strings.HasPrefix(mailbox.Name, name+"/") {
				return errorCode(CodeInvalidRequest)
			}
		}
		status, err := session.Status(ctx, name)
		if err != nil {
			return err
		}
		if status.Messages != 0 {
			return errorCode(CodeInvalidRequest)
		}
		return nil
	}, func(ctx context.Context, session bridgeSession) error {
		return session.DeleteMailbox(ctx, name)
	})
}

// manageMailbox runs check against one fresh LIST, then sends write once
// under its own command deadline. Neither is retried, so no refusal follows a
// second LIST.
func (adapter *Adapter) manageMailbox(ctx context.Context, operation string, check func(context.Context, bridgeSession, []listedMailbox) error, write func(context.Context, bridgeSession) error) (TriageResult, error) {
	release, err := adapter.acquire(ctx, operation)
	if err != nil {
		return TriageResult{}, err
	}
	defer release()

	session, err := adapter.checkMailboxes(ctx, check)
	if err != nil {
		if session != nil && adapter.invalidatesSession(err) {
			adapter.invalidate(session)
		}
		return TriageResult{}, err
	}

	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	err = write(operationContext, session)
	switch {
	case err == nil:
		return TriageResult{Outcome: OutcomeApplied}, nil
	case errors.Is(err, errLostAfterOK):
		// The whole OK was read before the session ended.
		adapter.invalidate(session)
		return TriageResult{Outcome: OutcomeApplied}, nil
	case errors.Is(err, errNotSent):
		// Nothing reached Bridge, so the call fails as a request error. Only
		// a refused dispatch leaves the session usable.
		if CodeOf(err) != CodeAccessDenied {
			adapter.invalidate(session)
		}
		return TriageResult{}, errorCode(CodeOf(err))
	}
	adapter.invalidate(session)
	if CodeOf(err) == CodeIMAPCommand {
		return TriageResult{Outcome: OutcomeRefused, Code: CodeIMAPCommand}, nil
	}
	// The write may or may not have applied. Drop the session so it cannot
	// complete later, and never replay it.
	return TriageResult{Outcome: OutcomeUnknown, Code: CodeOf(mapIMAPError(operationContext, err))}, nil
}

// checkMailboxes runs check on the session against one fresh LIST. A retained
// session Bridge already closed is replaced first, as it would fail the LIST.
func (adapter *Adapter) checkMailboxes(ctx context.Context, check func(context.Context, bridgeSession, []listedMailbox) error) (bridgeSession, error) {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	session, err := adapter.sessionForOperation(operationContext)
	if err == nil && !sessionOpen(adapter.workers[0].connectionClosed) {
		adapter.invalidate(session)
		session, err = adapter.sessionForOperation(operationContext)
	}
	if err != nil {
		return nil, mapIMAPError(operationContext, err)
	}
	listing, err := session.ListMailboxes(operationContext, adapter.config.Bounds.MaxFolderResults)
	if err == nil {
		err = check(operationContext, session, listing)
	}
	return session, mapIMAPError(operationContext, err)
}

// validateManagedName accepts a bounded, printable name below Folders/ or
// Labels/ whose "/"-separated parts are all non-blank, with one part for a
// label. As for a label, '*' and '%' are allowed: names are matched exactly
// against the listing, never used as a LIST pattern.
func validateManagedName(name string) error {
	if len(name) > maxMailboxNameBytes || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
		return errorCode(CodeInvalidRequest)
	}
	path, folder := strings.CutPrefix(name, foldersPrefix)
	if !folder {
		var label bool
		if path, label = strings.CutPrefix(name, labelsPrefix); !label || strings.Contains(path, "/") {
			return errorCode(CodeInvalidRequest)
		}
	}
	for part := range strings.SplitSeq(path, "/") {
		if strings.TrimSpace(part) == "" {
			return errorCode(CodeInvalidRequest)
		}
	}
	return nil
}

// requireNewName applies CreateMailbox's listing checks to name, ignoring the
// listed mailbox source when name only changes its case, and every
// placeholder Gluon lists for a missing parent, as CREATE and RENAME see only
// real mailboxes. Bridge creates each parent folder of name that is unlisted,
// or listed only as such a placeholder, with the write, so each must pass the
// same checks; any other listed parent must be a role-free ordinary folder.
// placeholders is placeholders(listing).
func requireNewName(listing []listedMailbox, placeholders map[string]bool, name, source string) error {
	for target := name; target+"/" != foldersPrefix && target+"/" != labelsPrefix; target = target[:strings.LastIndex(target, "/")] {
		if target != name {
			err := requireManaged(listing, target)
			if err == nil {
				return nil
			}
			if CodeOf(err) != CodeMailboxNotFound && !placeholders[target] {
				return errorCode(CodeInvalidRequest)
			}
		}
		for _, mailbox := range listing {
			if mailbox.Name == source && target == name && name != source && strings.EqualFold(name, source) || placeholders[mailbox.Name] {
				continue
			}
			if sameName(mailbox.Name, target) {
				return errorCode(CodeInvalidRequest)
			}
		}
	}
	return nil
}

// sameName reports whether Proton sees listed and name as one name. It
// ignores case and the spaces around each part, and a folder conflicts only
// with the folders beside it, except that labels and top-level folders share
// one set of names.
func sameName(listed, name string) bool {
	listedRoot, listedPath, ok := cutRoot(listed)
	nameRoot, namePath, _ := cutRoot(name)
	if !ok || protonKey(listedPath) != protonKey(namePath) {
		return false
	}
	return listedRoot == nameRoot || !strings.Contains(namePath, "/")
}

func cutRoot(name string) (string, string, bool) {
	for _, root := range []string{foldersPrefix, labelsPrefix} {
		if path, ok := strings.CutPrefix(name, root); ok && path != "" {
			return root, path, true
		}
	}
	return "", "", false
}

// protonKey is path as Proton compares it: each part trimmed and lowercased.
func protonKey(path string) string {
	parts := strings.Split(path, "/")
	for index, part := range parts {
		parts[index] = strings.ToLower(strings.TrimSpace(part))
	}
	return strings.Join(parts, "/")
}

// placeholders returns each name listed once as the nonselectable, role-free
// Folders/ entry Gluon shows for the missing parent of a listed folder. It
// reads the listing a bounded number of times, so callers checking many
// names compute it once.
func placeholders(listing []listedMailbox) map[string]bool {
	counts := make(map[string]int, len(listing))
	parents := make(map[string]bool, len(listing))
	for _, mailbox := range listing {
		counts[mailbox.Name]++
		for index := strings.LastIndex(mailbox.Name, "/"); index > 0; index = strings.LastIndex(mailbox.Name[:index], "/") {
			parents[mailbox.Name[:index]] = true
		}
	}
	roles := slices.Concat(rootSystemAttributes, []string{importantAttribute, `\All`, `\Flagged`})
	names := make(map[string]bool)
	for _, mailbox := range listing {
		if counts[mailbox.Name] == 1 && parents[mailbox.Name] && strings.HasPrefix(mailbox.Name, foldersPrefix) &&
			hasAttribute(mailbox.Attributes, []string{`\Noselect`}) && !hasAttribute(mailbox.Attributes, roles) {
			names[mailbox.Name] = true
		}
	}
	return names
}

// requireManaged accepts only the one listed, selectable entry named exactly
// name that is a role-free ordinary folder or user label. An unlisted name is
// CodeMailboxNotFound.
func requireManaged(listing []listedMailbox, name string) error {
	if !slices.ContainsFunc(listing, func(mailbox listedMailbox) bool { return mailbox.Name == name }) {
		return errorCode(CodeMailboxNotFound)
	}
	if _, ok := resolveLabel(listing, name); ok {
		return nil
	}
	if _, ok := resolveOrdinaryDestination(listing, name); ok && !hasAttribute(selectableDestination(listing, name).Attributes, []string{importantAttribute}) {
		return nil
	}
	return errorCode(CodeInvalidRequest)
}
