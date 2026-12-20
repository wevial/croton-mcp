package testkit

import "fmt"

// MutationFault selects one stateful mutation, NOOP, UID SEARCH, LIST,
// EXAMINE or STATUS, or one APPEND, for a one-shot fault. The fixture
// applies the target, then drops the connection without writing any
// response line, unless No asks for a tagged NO or Truncate for a cut reply
// instead. Refuse answers NO without applying the
// target, and with Truncate cuts that NO before its line feed. Reset answers
// a NOOP whole, then resets the connection.
type MutationFault struct {
	// Command is "UID STORE", "UID MOVE", "UID COPY", "UID EXPUNGE",
	// "CREATE", "RENAME", "DELETE", "NOOP", "UID SEARCH", "LIST", "EXAMINE",
	// "STATUS" or "APPEND". A NOOP has no target: it is dropped
	// or held without a reply, refused with Refuse, answered whole with
	// Reset, or with Truncate answered by part of an untagged line, cut
	// before its line feed. A UID SEARCH or
	// LIST is only truncated: its whole result is written and its tagged OK
	// cut before its line feed, and a LIST may then be held. An EXAMINE is
	// only dropped, without any reply. A STATUS is only dropped, without any
	// reply, refused or truncated. An APPEND is only refused, before any
	// continuation, so its literal is never sent.
	Command string
	// UIDs is the exact UID set operand as sent, for example "2" or "1:3",
	// and empty for CREATE, RENAME, DELETE, NOOP, UID SEARCH, LIST, EXAMINE,
	// STATUS and APPEND, which match the next such command.
	UIDs string
	// Hold keeps the connection open and silent until the client closes it,
	// instead of dropping it after the target applies or its reply is cut.
	Hold bool
	// No answers the applied target with a tagged NO and keeps the
	// connection open, as Bridge can after Proton accepted the change.
	No bool
	// Truncate writes the applied target's own response, then drops the
	// connection after the tagged line's carriage return, before its line
	// feed.
	Truncate bool
	// Refuse answers the target with a tagged NO without applying it and
	// keeps the connection open, unless Truncate drops it after the NO's
	// carriage return, before its line feed.
	Refuse bool
	// Reset answers a NOOP with a whole tagged OK, then closes the connection
	// with a TCP reset, so a later client write fails rather than reaching
	// the fixture.
	Reset bool
}

// FaultHandle observes one armed fault.
type FaultHandle struct {
	selector MutationFault
	finished chan struct{}
}

// InjectFault arms a one-shot fault on a stateful server. The first
// authenticated command whose verb and UID set equal the selector consumes
// it, whatever the outcome of dispatch. Armed faults are matched in the order
// they were injected.
func (server *Server) InjectFault(fault MutationFault) (*FaultHandle, error) {
	if server.stateful == nil {
		return nil, errNotStateful
	}

	switch fault.Command {
	case "UID STORE", "UID MOVE", "UID COPY", "UID EXPUNGE", "CREATE", "RENAME", "DELETE":
		if fault.Reset {
			return nil, fmt.Errorf("testkit: only a NOOP fault may reset")
		}
	case "NOOP":
		if fault.No || fault.UIDs != "" || fault.Reset && (fault.Hold || fault.Truncate || fault.Refuse) {
			return nil, fmt.Errorf("testkit: a NOOP fault may only drop, hold, refuse, truncate or reset")
		}
	case "UID SEARCH":
		if !fault.Truncate || fault.Hold || fault.No || fault.Refuse || fault.Reset || fault.UIDs != "" {
			return nil, fmt.Errorf("testkit: a UID SEARCH fault may only truncate")
		}
	case "LIST":
		if !fault.Truncate || fault.No || fault.Refuse || fault.Reset || fault.UIDs != "" {
			return nil, fmt.Errorf("testkit: a LIST fault may only truncate, then hold")
		}
	case "EXAMINE":
		if fault.Truncate || fault.Hold || fault.No || fault.Refuse || fault.Reset || fault.UIDs != "" {
			return nil, fmt.Errorf("testkit: an EXAMINE fault may only drop")
		}
	case "STATUS":
		if fault.Hold || fault.No || fault.Reset || fault.Refuse && fault.Truncate || fault.UIDs != "" {
			return nil, fmt.Errorf("testkit: a STATUS fault may only drop, refuse or truncate")
		}
	case "APPEND":
		if !fault.Refuse || fault.Truncate || fault.Hold || fault.No || fault.Reset || fault.UIDs != "" {
			return nil, fmt.Errorf("testkit: an APPEND fault may only refuse")
		}
	default:
		return nil, fmt.Errorf("testkit: fault command %q must be UID STORE, UID MOVE, UID COPY, UID EXPUNGE, CREATE, RENAME, DELETE, NOOP, UID SEARCH, LIST, EXAMINE, STATUS or APPEND", fault.Command)
	}

	handle := &FaultHandle{selector: fault, finished: make(chan struct{})}

	server.mu.Lock()
	server.faults = append(server.faults, handle)
	server.mu.Unlock()

	return handle, nil
}

// Finished is closed after the fixture has closed the faulted connection.
func (handle *FaultHandle) Finished() <-chan struct{} {
	return handle.finished
}

// claimFault removes and returns the first armed fault matching command.
func (server *Server) claimFault(command Command, authenticated bool) *FaultHandle {
	if !authenticated {
		return nil
	}

	parsed := ParseTranscriptCommand(command)

	server.mu.Lock()
	defer server.mu.Unlock()

	for index, handle := range server.faults {
		// A UID SEARCH's set operand follows its UID key, so it is not Set.
		if handle.selector.Command == parsed.Verb && (parsed.Verb == "UID SEARCH" || handle.selector.UIDs == parsed.Set) {
			server.faults = append(server.faults[:index], server.faults[index+1:]...)
			return handle
		}
	}

	return nil
}

// runFault applies the target and returns the response lines it withholds.
// The caller closes the connection and then calls finish.
func (server *Server) runFault(session *statefulSession, command Command, tag string) []string {
	arguments, err := tokenizeArguments(command.Raw)
	if err != nil {
		return nil
	}
	switch command.Name {
	case "LIST":
		return server.statefulList(tag, arguments)
	case "EXAMINE":
		return server.statefulSelect(session, tag, command.Name, arguments)
	case "STATUS":
		return server.statefulStatus(tag, arguments)
	case "CREATE", "RENAME", "DELETE":
		return server.statefulManage(tag, command.Name, arguments)
	}
	return server.statefulUID(session, tag, arguments)
}

func (handle *FaultHandle) finish() {
	close(handle.finished)
}
