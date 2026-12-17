package bridge

import "context"

// ListUnsubscribe is the unsubscribe offer of one selected message: the
// unfolded value of every List-Unsubscribe and List-Unsubscribe-Post field,
// undecoded, with the login and the lifetime of the authenticated connection
// that read them.
type ListUnsubscribe struct {
	Login            string
	Targets, Post    []string
	ConnectionClosed <-chan struct{}
}

// ReadListUnsubscribe confirms the selected UIDVALIDITY with EXAMINE and the
// UID with one UID SEARCH, then reads only the root header with one bounded
// BODY.PEEK[HEADER], as ReadReplyParent does. The selection must come from the account still
// authenticated, and the header must be complete and within the header count
// limit. It reads no body and changes no flags.
func (adapter *Adapter) ReadListUnsubscribe(ctx context.Context, identifier string) (ListUnsubscribe, error) {
	id, err := adapter.decodeMessageID(identifier)
	if err != nil {
		return ListUnsubscribe{}, err
	}

	var offer ListUnsubscribe
	err = adapter.execute(ctx, "read_list_unsubscribe", func(ctx context.Context, worker *bridgeWorker) error {
		session := worker.session
		if id.Account != worker.account {
			return errorCode(CodeStaleMessageID)
		}
		if err := id.checkUID(ctx, session); err != nil {
			return err
		}

		raw, err := session.fetchMIMEHeader(ctx, id.UID, nil, adapter.config.Bounds.MaxHeaderBytes)
		if err != nil {
			return err
		}
		if headerTerminatorEnd(raw) != len(raw) {
			return errorCode(CodeIMAPProtocol)
		}
		if _, truncated := boundedHeaderCount(raw, defaultMaxHeaderCount); truncated {
			return errorCode(CodeBoundsExceeded)
		}
		if !wellFormedFields(raw) {
			return errorCode(CodeUnsupported)
		}

		offer = ListUnsubscribe{Login: worker.login, ConnectionClosed: worker.connectionClosed,
			Targets: rawHeaderFields(raw, "List-Unsubscribe"), Post: rawHeaderFields(raw, "List-Unsubscribe-Post")}
		return nil
	})

	return offer, err
}
