package bridge

import (
	"context"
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
