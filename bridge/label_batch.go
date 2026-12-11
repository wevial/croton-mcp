package bridge

import (
	"context"
	"slices"
	"strings"
	"time"
)

// labelMessage is one message an ApplyLabel call selects. Its outcome stays
// empty while the message may still be copied.
type labelMessage struct {
	uid      uint32
	size     int64
	protonID string
	outcome  string
	code     string
}

// labelMessages are an ApplyLabel call's messages in request order.
type labelMessages []labelMessage

// pending returns the UIDs that may still be copied, in request order.
func (messages labelMessages) pending() []uint32 {
	var uids []uint32
	for _, message := range messages {
		if message.outcome == "" {
			uids = append(uids, message.uid)
		}
	}
	return uids
}

// settle gives every message that may still be copied outcome and code.
func (messages labelMessages) settle(outcome, code string) {
	for index := range messages {
		if messages[index].outcome == "" {
			messages[index].outcome, messages[index].code = outcome, code
		}
	}
}

func (messages labelMessages) results() []TriageResult {
	results := make([]TriageResult, 0, len(messages))
	for _, message := range messages {
		results = append(results, TriageResult{UID: message.uid, Outcome: message.outcome, Code: message.code})
	}
	return results
}

// labelDeadline bounds one ApplyLabel check phase by one command timeout for
// each message the call selects, and each IMAP step within it by one command
// timeout, so a single message keeps the one phase deadline.
type labelDeadline struct {
	budget  context.Context
	stop    context.CancelFunc
	timeout time.Duration
	// step bounds the current IMAP step and maps its failure. It stays live
	// until the next step starts or the phase ends.
	step   context.Context
	cancel context.CancelFunc
}

func (adapter *Adapter) labelDeadline(ctx context.Context, messages labelMessages) *labelDeadline {
	timeout := time.Duration(adapter.config.IMAP.CommandTimeoutMs) * time.Millisecond
	budget, stop := context.WithTimeout(ctx, timeout*time.Duration(len(messages)))
	return &labelDeadline{budget: budget, stop: stop, timeout: timeout, step: budget, cancel: func() {}}
}

// LabelBatchTimeouts is the number of command timeouts a messageIds call of
// messages IDs may spend: one to open its source, one for each message in
// each of its two check phases, and one for the COPY.
func LabelBatchTimeouts(messages int) int {
	return 2*messages + 2
}

// next starts one IMAP step.
func (deadline *labelDeadline) next() context.Context {
	deadline.cancel()
	deadline.step, deadline.cancel = context.WithTimeout(deadline.budget, deadline.timeout)
	return deadline.step
}

// end ends the phase.
func (deadline *labelDeadline) end() {
	deadline.cancel()
	deadline.stop()
}

// prepareLabelCopy settles each message ApplyLabel reports without a COPY.
// For the rest it rechecks the label's generation, and the source's
// generation and UIDs before and after selecting it read-write, so the COPY
// that follows has the same source and label, and returns the verified label
// generation the COPY's completion must name.
func (adapter *Adapter) prepareLabelCopy(ctx context.Context, session bridgeSession, source messageIDPayload, messages labelMessages, label string, batch bool) (uint32, error) {
	deadline := adapter.labelDeadline(ctx, messages)
	defer deadline.end()
	abandon := func(err error) error {
		adapter.invalidate(session)
		return mapIMAPError(deadline.step, err)
	}
	protonIDOf := func(uid uint32) (string, error) {
		raw, err := session.fetchMIMEHeader(deadline.next(), uid, nil, adapter.config.Bounds.MaxHeaderBytes)
		if err != nil {
			return "", abandon(err)
		}
		if headerTerminatorEnd(raw) != len(raw) {
			return "", abandon(errorCode(CodeIMAPProtocol))
		}
		values := rawHeaderFields(raw, protonIDHeader)
		if len(values) != 1 {
			return "", errorCode(CodeUnsupported)
		}
		value := strings.Trim(values[0], " \t")
		if !protonMessageID.MatchString(value) {
			return "", errorCode(CodeUnsupported)
		}
		return value, nil
	}
	// fetchPending reads the metadata of every message that may still be
	// copied, in request order.
	fetchPending := func() ([]MessageMetadata, error) {
		uids := messages.pending()
		fetched, err := session.UIDFetchMetadata(deadline.next(), source.Mailbox, uids, adapter.config.Bounds.MaxHeaderBytes)
		if err != nil {
			return nil, abandon(err)
		}
		if len(fetched) != len(uids) {
			return nil, abandon(errorCode(CodeIMAPProtocol))
		}
		metadata := make([]MessageMetadata, 0, len(uids))
		for _, uid := range uids {
			for _, item := range fetched {
				if item.uid == uid {
					metadata = append(metadata, item)
				}
			}
		}
		if len(metadata) != len(uids) {
			return nil, abandon(errorCode(CodeIMAPProtocol))
		}
		return metadata, nil
	}

	metadata, err := fetchPending()
	if err != nil {
		return 0, err
	}
	for _, item := range metadata {
		if item.Size < 1 {
			return 0, abandon(errorCode(CodeIMAPProtocol))
		}
	}
	// A batch refuses every member, even one the scan then finds already
	// labelled, when any carries a flag Bridge's reset would change, so the
	// call writes nothing. One messageId keeps its already_labelled outcome.
	if batch && slices.ContainsFunc(metadata, func(item MessageMetadata) bool { return !item.labelSyncKeepsFlags }) {
		return 0, errorCode(CodeUnsupported)
	}
	next := 0
	for index := range messages {
		if messages[index].outcome != "" {
			continue
		}
		messages[index].size = metadata[next].Size
		next++
		if messages[index].protonID, err = protonIDOf(messages[index].uid); err != nil {
			return 0, err
		}
	}

	view, err := session.Examine(deadline.next(), label)
	if err != nil {
		return 0, abandon(err)
	}
	if view.Messages > 0 {
		if err := adapter.scanLabel(deadline, session, messages, protonIDOf); err != nil {
			return 0, err
		}
	}
	if len(messages.pending()) == 0 {
		return 0, nil
	}

	// Another mailbox may take the label's name during these checks, and COPY
	// resolves the name again, so the label's generation is compared before
	// the read-write SELECT, which clears \Recent, and again last, just
	// before the COPY. A changed generation leaves the named label unchecked.
	// One taking the name after the last STATUS can still receive the COPY,
	// so its COPYUID must name this generation.
	recheckLabel := func() error {
		status, err := session.Status(deadline.next(), label)
		if err != nil {
			return abandon(err)
		}
		if status.UIDValidity != view.UIDValidity {
			messages.settle(OutcomeLabelStateUnknown, "")
		}
		return nil
	}
	// The source may have changed during the scan, and the read-write SELECT
	// clears its \Recent flags even for a stale ID, so it is rechecked
	// read-only first. The SELECT is sent only through a remote call's write
	// dispatch, and the COPY dispatch checks again. As on the first open, a
	// batch's source that the server refuses and a listing shows is gone
	// leaves every UID stale. That listing is one more step of this phase.
	recheck := func(open func(context.Context, string) (mailboxSnapshot, error)) error {
		snapshot, err := open(deadline.next(), source.Mailbox)
		if CodeOf(err) == CodeAccessDenied {
			return err
		}
		if err != nil {
			refused := mapIMAPError(deadline.step, err)
			if batch && CodeOf(refused) == CodeIMAPCommand && adapter.sourceAbsent(deadline.next(), source.Mailbox) {
				messages.settle(OutcomeStaleID, "")
				return nil
			}
			adapter.invalidate(session)
			return refused
		}
		// Bridge answers NO to a UID SEARCH in an empty mailbox, so every UID
		// of an emptied source, like one of a changed generation, is stale
		// without one.
		if snapshot.UIDValidity != source.UIDValidity || snapshot.Messages == 0 {
			messages.settle(OutcomeStaleID, "")
			return nil
		}
		return adapter.confirmSourceUIDs(deadline, session, source, messages)
	}

	if err := recheckLabel(); err != nil || len(messages.pending()) == 0 {
		return 0, err
	}
	if err := recheck(session.Examine); err != nil || len(messages.pending()) == 0 {
		return 0, err
	}
	// Once the label's event syncs, Bridge resets each message's flags to the
	// ones it rebuilds from Proton, so the flags are read last before the
	// SELECT and must be ones that reset keeps.
	if metadata, err = fetchPending(); err != nil {
		return 0, err
	}
	for _, item := range metadata {
		if !item.labelSyncKeepsFlags {
			return 0, errorCode(CodeUnsupported)
		}
	}
	if err := recheck(session.SelectSource); err != nil || len(messages.pending()) == 0 {
		return 0, err
	}
	return view.UIDValidity, recheckLabel()
}

// scanLabel settles each message the open label view holds as
// OutcomeAlreadyLabelled, and each whose membership the bounded check cannot
// settle as OutcomeLabelStateUnknown. Bridge reads the full literal of every
// message a HEADER search covers, so the label is narrowed by each message's
// exact size, which Bridge answers from stored sizes, and only the first
// headers of that size, up to the search bound, are read until every message
// of that size is found. Any further candidate leaves the label's state
// unknown. When a read over its bound drops the session, every message that
// may still be copied is settled as OutcomeLabelStateUnknown.
func (adapter *Adapter) scanLabel(deadline *labelDeadline, session bridgeSession, messages labelMessages, protonIDOf func(uint32) (string, error)) error {
	searched := make(map[int64]bool)
	for index := range messages {
		size := messages[index].size
		if messages[index].outcome != "" || searched[size] {
			continue
		}
		searched[size] = true
		pendingOfSize := func(message labelMessage) bool { return message.outcome == "" && message.size == size }

		candidates, more, err := session.UIDSearchSize(deadline.next(), size, adapter.config.Bounds.MaxSearchResults)
		if CodeOf(err) == CodeBoundsExceeded {
			// The SEARCH response outgrew its bound mid-read.
			adapter.invalidate(session)
			messages.settle(OutcomeLabelStateUnknown, "")
			return nil
		}
		if err != nil {
			adapter.invalidate(session)
			return mapIMAPError(deadline.step, err)
		}
		unidentified := false
		for _, uid := range candidates {
			if !slices.ContainsFunc(messages, pendingOfSize) {
				break
			}
			candidate, err := protonIDOf(uid)
			if CodeOf(err) == CodeUnsupported {
				// A candidate without one valid Proton ID cannot be ruled
				// out, but a later one may still match.
				unidentified = true
				continue
			}
			if CodeOf(err) == CodeBoundsExceeded {
				// A candidate header over its bound cannot be ruled out,
				// and the session reading it is dropped.
				messages.settle(OutcomeLabelStateUnknown, "")
				return nil
			}
			if err != nil {
				return err
			}
			for held := range messages {
				if pendingOfSize(messages[held]) && messages[held].protonID == candidate {
					messages[held].outcome = OutcomeAlreadyLabelled
				}
			}
		}
		if more || unidentified {
			for unknown := range messages {
				if pendingOfSize(messages[unknown]) {
					messages[unknown].outcome = OutcomeLabelStateUnknown
				}
			}
		}
	}
	return nil
}
