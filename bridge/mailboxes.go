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
// roots, either root itself, a nested label, a name some listed mailbox
// already has in any case, a last part some mailbox under the other root
// ends in, as Proton names folders and labels in one namespace, and a name
// below a listed mailbox that is not a role-free ordinary folder fail as
// CodeInvalidRequest, the checks needing a fresh LIST, with nothing written.
// A sent CREATE is reported as RenameMailbox describes and never replayed.
func (adapter *Adapter) CreateMailbox(ctx context.Context, name string) (TriageResult, error) {
	if err := validateManagedName(name); err != nil {
		return TriageResult{}, err
	}

	return adapter.manageMailbox(ctx, "create_mailbox", func(_ context.Context, _ bridgeSession, listing []listedMailbox) error {
		return requireNewName(listing, name, "")
	}, func(ctx context.Context, session bridgeSession) error {
		return session.CreateMailbox(ctx, name)
	})
}

// RenameMailbox renames one existing folder or label with one RENAME. newName
// must be under the same root as name, and passes the checks CreateMailbox
// applies, except that name itself, as in a change of case only, is no
// conflict; a folder is never moved below itself. name must be listed, or the
// call fails as CodeMailboxNotFound, and must be a role-free ordinary folder
// or user label, or it fails as CodeInvalidRequest, with nothing written.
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
		return requireNewName(listing, newName, name)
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
// under its own command deadline. Only the read-only checks are retried, once,
// when Bridge was unreachable.
func (adapter *Adapter) manageMailbox(ctx context.Context, operation string, check func(context.Context, bridgeSession, []listedMailbox) error, write func(context.Context, bridgeSession) error) (TriageResult, error) {
	release, err := adapter.acquire(ctx, operation)
	if err != nil {
		return TriageResult{}, err
	}
	defer release()

	var session bridgeSession
	for attempt := 0; ; attempt++ {
		session, err = adapter.checkMailboxes(ctx, check)
		if err == nil {
			break
		}
		retry := attempt == 0 && adapter.canReplay(ctx, err)
		if session != nil && (retry || adapter.invalidatesSession(err)) {
			adapter.invalidate(session)
		}
		if !retry {
			return TriageResult{}, err
		}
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

// checkMailboxes runs check on the session against one fresh LIST.
func (adapter *Adapter) checkMailboxes(ctx context.Context, check func(context.Context, bridgeSession, []listedMailbox) error) (bridgeSession, error) {
	operationContext, cancel := adapter.operationContext(ctx)
	defer cancel()

	session, err := adapter.sessionForOperation(operationContext)
	if err != nil {
		return nil, mapIMAPError(operationContext, err)
	}
	listing, err := session.ListMailboxes(operationContext, adapter.config.Bounds.MaxFolderResults)
	if err == nil {
		err = check(operationContext, session, listing)
	}
	if err != nil {
		return session, mapIMAPError(operationContext, err)
	}
	return session, nil
}

// validateManagedName accepts a bounded, printable name below Folders/ or
// Labels/ whose "/"-separated parts are all non-empty, with one part for a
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
		if part == "" {
			return errorCode(CodeInvalidRequest)
		}
	}
	return nil
}

// requireNewName refuses a name some listed mailbox other than source has in
// any case, and a last part some mailbox under the other root ends in, in any
// case: Proton keeps folder and label names in one namespace. It also refuses
// a name below a listed mailbox that is not a role-free ordinary folder.
// Bridge creates a missing parent folder with the name.
func requireNewName(listing []listedMailbox, name, source string) error {
	other := foldersPrefix
	if strings.HasPrefix(name, foldersPrefix) {
		other = labelsPrefix
	}
	for _, mailbox := range listing {
		if mailbox.Name == source {
			continue
		}
		rest, crossRoot := strings.CutPrefix(mailbox.Name, other)
		if strings.EqualFold(mailbox.Name, name) || crossRoot && strings.EqualFold(lastPart(rest), lastPart(name)) {
			return errorCode(CodeInvalidRequest)
		}
	}
	for parent := name[:strings.LastIndex(name, "/")]; parent+"/" != foldersPrefix && parent+"/" != labelsPrefix; parent = parent[:strings.LastIndex(parent, "/")] {
		if CodeOf(requireManaged(listing, parent)) == CodeInvalidRequest {
			return errorCode(CodeInvalidRequest)
		}
	}
	return nil
}

func lastPart(name string) string {
	return name[strings.LastIndex(name, "/")+1:]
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
