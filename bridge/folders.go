package bridge

import (
	"context"
	"slices"
)

// Folder is one bounded mailbox result. Name originates from the configured
// local Bridge and is returned only after a successful LIST completion.
type Folder struct {
	Name      string
	Delimiter string
}

// MailboxStatus contains safe, read-only mailbox counters.
type MailboxStatus struct {
	Messages    int
	UIDNext     uint32
	UIDValidity uint32
	Unseen      int
}

// ListFolders returns at most the configured folder limit. The adapter never
// exposes IMAP LIST options or a caller-controlled wire pattern.
func (adapter *Adapter) ListFolders(ctx context.Context) ([]Folder, error) {
	var folders []Folder
	err := adapter.execute(ctx, "list_folders", func(operationContext context.Context, worker *bridgeWorker) error {
		result, err := adapter.listFolders(operationContext, worker)
		if err != nil {
			return err
		}

		folders = result
		return nil
	})
	if err != nil {
		return nil, err
	}

	return folders, nil
}

// FolderCounts returns the one mailbox the bounded LIST names exactly
// mailbox, only INBOX matching case-insensitively, with the counters one
// STATUS reads on the session that listed it. A name the complete listing
// lacks is CodeMailboxNotFound; a replay repeats both commands.
func (adapter *Adapter) FolderCounts(ctx context.Context, mailbox string) (Folder, MailboxStatus, error) {
	if mailbox == "" {
		return Folder{}, MailboxStatus{}, errorCode(CodeMailboxNotFound)
	}
	if len(mailbox) > maxMailboxNameBytes {
		return Folder{}, MailboxStatus{}, errorCode(CodeBoundsExceeded)
	}

	var folder Folder
	var status MailboxStatus
	err := adapter.execute(ctx, "list_folders", func(operationContext context.Context, worker *bridgeWorker) error {
		folders, err := adapter.listFolders(operationContext, worker)
		if err != nil {
			return err
		}
		index := slices.IndexFunc(folders, func(listed Folder) bool { return mailboxIdentityMatches(mailbox, listed.Name) })
		if index < 0 {
			return errorCode(CodeMailboxNotFound)
		}
		result, err := worker.session.Status(operationContext, folders[index].Name)
		if err != nil {
			return err
		}

		folder, status = folders[index], result
		return nil
	})
	if err != nil {
		return Folder{}, MailboxStatus{}, err
	}

	return folder, status, nil
}

func (adapter *Adapter) listFolders(ctx context.Context, worker *bridgeWorker) ([]Folder, error) {
	folders, err := worker.session.List(ctx, adapter.config.Bounds.MaxFolderResults)
	if err != nil {
		return nil, err
	}
	if len(folders) > adapter.config.Bounds.MaxFolderResults {
		return nil, errorCode(CodeBoundsExceeded)
	}

	return folders, nil
}

// Status returns selected counters without changing the selected mailbox.
func (adapter *Adapter) Status(ctx context.Context, mailbox string) (MailboxStatus, error) {
	if mailbox == "" {
		return MailboxStatus{}, errorCode(CodeMailboxNotFound)
	}
	if len(mailbox) > maxMailboxNameBytes {
		return MailboxStatus{}, errorCode(CodeBoundsExceeded)
	}

	var status MailboxStatus
	err := adapter.execute(ctx, "status", func(operationContext context.Context, worker *bridgeWorker) error {
		result, err := worker.session.Status(operationContext, mailbox)
		if err != nil {
			return err
		}

		status = result
		return nil
	})
	if err != nil {
		return MailboxStatus{}, err
	}

	return status, nil
}
