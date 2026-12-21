package bridge

import (
	"context"
	"slices"
	"time"
)

const (
	// maxThreadSeeds caps the msg-ids one thread link search looks for.
	maxThreadSeeds = 8
	// maxThreadSeedBytes keeps a link search, which names each seed three
	// times, to a few kilobytes.
	maxThreadSeedBytes = 256
)

// ThreadSeeds returns the exact msg-ids a link search may look for, from
// one message's own headers: its Message-ID, In-Reply-To, then References
// nearest parent first, each once and at most maxThreadSeeds. It reports a
// cut when it left out an ID that is longer than 256 bytes, is not a plain
// RFC 5322 msg-id, or exceeds the cap.
func ThreadSeeds(headers CanonicalHeaders) ([]string, bool) {
	candidates := []string{headers.MessageID, headers.InReplyTo}
	for _, reference := range slices.Backward(headers.References) {
		candidates = append(candidates, reference)
	}

	var seeds []string
	cut := false
	for _, candidate := range candidates {
		if candidate == "" || slices.Contains(seeds, candidate) {
			continue
		}
		if !searchableSeed(candidate) || len(seeds) == maxThreadSeeds {
			cut = true
			continue
		}
		seeds = append(seeds, candidate)
	}

	return seeds, cut
}

func searchableSeed(seed string) bool {
	return len(seed) <= maxThreadSeedBytes && replyMessageID.MatchString(seed)
}

// ReadBudgetSpent reports whether the read budget ctx carries has no Bridge
// work time left, so that a later link search would fail unattempted. It
// reports false without a budget or before the budget's first lease, and
// for any single command's own timeout.
func ReadBudgetSpent(ctx context.Context) bool {
	budget, ok := ctx.Value(readBudgetKey{}).(*readBudget)
	return ok && !budget.execution.IsZero() && !time.Now().Before(budget.execution)
}

// ThreadLinkQuery searches one mailbox for messages linked to Seeds.
// SameLoginAs is a message ID from this adapter: the search is refused as
// stale before EXAMINE unless it runs under the login that issued it, and
// before any SEARCH when it names Mailbox under another UIDVALIDITY. Limit
// caps the returned IDs.
type ThreadLinkQuery struct {
	Mailbox     string
	Seeds       []string
	SameLoginAs string
	Limit       int
}

// ThreadLinks holds opaque IDs of the highest matching UIDs, highest first.
// Truncated reports matches left out or an older UID range left unexamined.
type ThreadLinks struct {
	IDs       []string
	Truncated bool
}

// SearchThreadLinks finds messages whose Message-ID, In-Reply-To or
// References header contains one of query.Seeds, with one UID SEARCH per
// descending UID window and no FETCH. IMAP matches substrings without
// regard to case, so a candidate is only a claim to check against its exact
// header tokens. An empty mailbox is not searched. A mailbox whose EXAMINE
// is refused and that a fresh LIST does not show as selectable, because it
// no longer lists it, lists it \Noselect or \NonExistent, or stops at its
// bounds, fails as CodeMailboxNotFound.
func (adapter *Adapter) SearchThreadLinks(ctx context.Context, query ThreadLinkQuery) (ThreadLinks, error) {
	if query.Mailbox == "" {
		return ThreadLinks{}, errorCode(CodeMailboxNotFound)
	}
	if len(query.Mailbox) > maxMailboxNameBytes || len(query.Seeds) == 0 || len(query.Seeds) > maxThreadSeeds || query.Limit < 1 || query.Limit > hardMaxSearchResults {
		return ThreadLinks{}, errorCode(CodeBoundsExceeded)
	}
	for _, seed := range query.Seeds {
		if !searchableSeed(seed) {
			return ThreadLinks{}, errorCode(CodeInvalidRequest)
		}
	}
	root, err := adapter.decodeMessageID(query.SameLoginAs)
	if err != nil {
		return ThreadLinks{}, err
	}

	var links ThreadLinks
	err = adapter.execute(ctx, "search_thread_links", func(operationContext context.Context, worker *bridgeWorker) error {
		session := worker.session
		if root.Account != worker.account {
			return errorCode(CodeStaleMessageID)
		}
		snapshot, err := session.Examine(operationContext, query.Mailbox)
		if CodeOf(mapIMAPError(operationContext, err)) == CodeIMAPCommand {
			// A refused EXAMINE of a mailbox a fresh, bounded LIST no
			// longer shows, as when it was renamed or removed after the
			// caller found it, or shows only as a nonselectable entry such
			// as a hierarchy root, names a missing mailbox.
			// A LIST cut at its bounds does not show it either, and leaves
			// the session unusable.
			listing, listErr := session.ListMailboxes(operationContext, adapter.config.Bounds.MaxFolderResults)
			if CodeOf(listErr) == CodeBoundsExceeded {
				adapter.invalidate(session)
				return errorCode(CodeMailboxNotFound)
			}
			if listErr != nil {
				return listErr
			}
			if !slices.ContainsFunc(listing, func(entry listedMailbox) bool {
				return mailboxIdentityMatches(query.Mailbox, entry.Name) && !hasAttribute(entry.Attributes, []string{`\Noselect`, `\NonExistent`})
			}) {
				return errorCode(CodeMailboxNotFound)
			}
		}
		if err != nil {
			return err
		}
		// A new generation of the root's own mailbox would return the root
		// again under another key.
		if mailboxIdentityMatches(root.Mailbox, query.Mailbox) && snapshot.UIDValidity != root.UIDValidity {
			return errorCode(CodeStaleMessageID)
		}

		remaining := snapshot.UIDNext
		if snapshot.Messages == 0 {
			remaining = 1
		}
		var found []uint32
		for windows := 0; remaining > 1 && windows < maxSearchWindows && len(found) < query.Limit; windows++ {
			start := uint32(1)
			if remaining > searchWindowWidth {
				start = remaining - searchWindowWidth
			}
			window := uidWindow{Start: start, End: remaining - 1}
			uids, err := session.UIDSearchWindow(operationContext, SearchQuery{linkSeeds: query.Seeds}, window, window.width())
			if err != nil {
				return err
			}
			selected, err := selectHighestUIDs(uids, window, query.Limit-len(found))
			if err != nil {
				return err
			}
			if len(selected) < len(uids) {
				start = selected[len(selected)-1]
			}
			found = append(found, selected...)
			remaining = start
		}

		links = ThreadLinks{Truncated: remaining > 1}
		for _, uid := range found {
			identifier, err := adapter.encodeMessageID(messageIDPayload{Mailbox: query.Mailbox, UIDValidity: snapshot.UIDValidity, UID: uid, Account: worker.account})
			if err != nil {
				return err
			}
			links.IDs = append(links.IDs, identifier)
		}
		return nil
	})
	if err != nil {
		return ThreadLinks{}, err
	}

	return links, nil
}

// SentMailbox returns the one selectable mailbox a fresh LIST marks \Sent,
// whatever its name, or fails as CodeMailboxNotFound when none or several
// do. It never guesses a name. When that mailbox is the one sameLoginAs, a
// message ID from this adapter, names, it returns that ID's own spelling. The
// LIST is refused as stale unless it runs under the login that issued
// sameLoginAs.
func (adapter *Adapter) SentMailbox(ctx context.Context, sameLoginAs string) (string, error) {
	root, err := adapter.decodeMessageID(sameLoginAs)
	if err != nil {
		return "", err
	}

	var sent string
	err = adapter.execute(ctx, "sent_mailbox", func(operationContext context.Context, worker *bridgeWorker) error {
		if root.Account != worker.account {
			return errorCode(CodeStaleMessageID)
		}
		listing, err := worker.session.ListMailboxes(operationContext, adapter.config.Bounds.MaxFolderResults)
		if err != nil {
			return err
		}
		holder := selectableRoleHolder(listing, `\Sent`)
		if holder == nil {
			return errorCode(CodeMailboxNotFound)
		}

		sent = holder.Name
		if mailboxIdentityMatches(root.Mailbox, holder.Name) {
			sent = root.Mailbox
		}
		return nil
	})
	if err != nil {
		return "", err
	}

	return sent, nil
}
