package bridge

import "context"

// FlagState is the observed \Seen and \Flagged state of one requested UID.
// Present is false when the mailbox generation holds no such UID; Seen and
// Flagged are then false.
type FlagState struct {
	UID     uint32
	Present bool
	Seen    bool
	Flagged bool
}

// ObserveFlags reads, in input order, whether each UID of one source mailbox
// generation is present and holds \Seen and \Flagged. It opens the mailbox
// with a fresh read-only EXAMINE, fails the whole read with
// CodeStaleMessageID when its UIDVALIDITY differs, then sends one UID FETCH
// of UID and FLAGS only. A UID's first returned row without exactly one FLAGS
// item fails the whole read rather than guessing a state; later or unrelated
// rows are unsolicited updates and are discarded. Nothing is written, no other
// flag, header or body is returned, and the read is not atomic with any later
// write: another client may change the flags in between.
func (adapter *Adapter) ObserveFlags(ctx context.Context, mailbox string, uidValidity uint32, uids []uint32) ([]FlagState, error) {
	if err := validateTriageRequest(mailbox, uidValidity, uids); err != nil {
		return nil, err
	}

	var states []FlagState
	err := adapter.execute(ctx, "observe_flags", func(operationContext context.Context, worker *bridgeWorker) error {
		snapshot, err := worker.session.Examine(operationContext, mailbox)
		if err != nil {
			return err
		}
		if snapshot.UIDValidity != uidValidity {
			return errorCode(CodeStaleMessageID)
		}

		observed, err := worker.session.UIDFetchFlags(operationContext, uids)
		if err != nil {
			return err
		}

		states = make([]FlagState, 0, len(uids))
		for _, uid := range uids {
			flags, present := observed[uid]
			states = append(states, FlagState{UID: uid, Present: present, Seen: flags.Seen, Flagged: flags.Flagged})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return states, nil
}
