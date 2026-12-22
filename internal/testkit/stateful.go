package testkit

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"net/mail"
	"net/textproto"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// StatefulOptions opts a Server into a mutable synthetic mailbox model. It is
// test infrastructure only: UID STORE of \Seen or \Flagged alone, UID MOVE,
// UID COPY, with UIDPlus, UID STORE of \Deleted alone and UID EXPUNGE, with
// ManageMailboxes, CREATE, RENAME and DELETE and, with MaxAppendBytes, APPEND
// change fixture state, while every other mutation is recorded and refused.
type StatefulOptions struct {
	// Mailboxes seeds the namespace in LIST order. INBOX is not implicit.
	Mailboxes []MailboxSeed
	// Move advertises the MOVE capability and enables UID MOVE.
	Move bool
	// UIDPlus advertises the UIDPLUS capability and enables UID STORE of
	// \Deleted alone and UID EXPUNGE. As in Gluon, \Deleted and UIDs are per
	// mailbox, so an expunge removes only the selected mailbox's message.
	UIDPlus bool
	// IMAP4rev2 also advertises IMAP4rev2, which implies UID EXPUNGE, and
	// leaves UIDPLUS to UIDPlus alone.
	IMAP4rev2 bool
	// BeforeUIDSearch runs before the fixture answers an authenticated UID SEARCH.
	BeforeUIDSearch func()
	// BeforeUIDFetch runs before the fixture answers an authenticated UID FETCH.
	BeforeUIDFetch func()
	// BeforeList runs before the fixture answers an authenticated LIST.
	BeforeList func()
	// BeforeExamine runs before the fixture answers an authenticated EXAMINE.
	BeforeExamine func()
	// BeforeUIDCopy runs before the fixture answers an authenticated UID COPY.
	BeforeUIDCopy func()
	// AfterUIDCopy runs after the fixture applies an authenticated UID COPY,
	// before it writes the reply.
	AfterUIDCopy func()
	// BeforeUIDStore runs before the fixture answers an authenticated UID STORE.
	BeforeUIDStore func()
	// BeforeLogin runs before the fixture answers a LOGIN over TLS.
	BeforeLogin func()
	// BeforeUIDExpunge runs before the fixture answers an authenticated UID
	// EXPUNGE. The untagged lines it returns, such as another session's
	// EXPUNGE, lead the reply.
	BeforeUIDExpunge func() []string
	// ManageMailboxes enables CREATE, RENAME and DELETE. CREATE of a listed
	// name, RENAME of an unlisted name or to a listed one and DELETE of an
	// unlisted name are answered NO. As in Gluon, CREATE and RENAME also
	// create each missing parent of the new name, RENAME renames every
	// mailbox below the old name, and DELETE removes only the named mailbox.
	// A nonselectable mailbox below the top level stands for the missing
	// parent Gluon lists but CREATE and RENAME do not see: either replaces it
	// with the new mailbox, or with a real parent when the new name is below
	// it, and RENAME and DELETE remove each one left with nothing below it.
	ManageMailboxes bool
	// RefuseEmptyUIDSearch answers a UID SEARCH with a UID key in an empty
	// mailbox with NO, as Bridge v3.27.2 does.
	RefuseEmptyUIDSearch bool
	// MaxAppendBytes enables APPEND of a mailbox, an optional flag list and
	// one synchronizing literal of at most this many octets. The fixture
	// reads the literal whole, records it for Appended and stores it at the
	// mailbox's UIDNEXT with exactly the flags given. A longer literal, a
	// date or a nonselectable mailbox is answered NO before any
	// continuation, as are invalid flags or exhausted UIDs. Zero refuses
	// every APPEND.
	MaxAppendBytes int
}

// MailboxSeed describes one synthetic mailbox.
type MailboxSeed struct {
	// Name is the exact wire name. INBOX matches case-insensitively.
	Name string
	// Attributes are returned verbatim by LIST, for example \Archive or
	// \Noselect. \Noselect and \NonExistent make a mailbox nonselectable.
	Attributes []string
	// UIDValidity is the mailbox generation. Zero assigns 1001 plus the seed index.
	UIDValidity uint32
	// Messages are stored in UID order.
	Messages []MessageSeed
	// ListedTwice makes LIST return this entry twice, as an inconsistent
	// server might.
	ListedTwice bool
}

// MessageSeed describes one synthetic message.
type MessageSeed struct {
	// UID zero assigns the previous UID plus one, starting at 1.
	UID uint32
	// Flags are system flags or keywords, for example \Seen or \Flagged.
	Flags []string
	// Body is the complete synthetic RFC 5322 message.
	Body string
	// InternalDate is the arrival time that INTERNALDATE, SINCE and BEFORE
	// observe. Zero means 2026-01-01T00:00:00Z.
	InternalDate time.Time
}

// MailboxState is a detached snapshot of one stateful mailbox.
type MailboxState struct {
	Name        string
	Attributes  []string
	UIDValidity uint32
	UIDNext     uint32
	Messages    []MessageState
}

// MessageState is a detached snapshot of one stateful message.
type MessageState struct {
	UID   uint32
	Flags []string
	Body  string
}

const statefulDelimiter = "/"

var (
	errNotStateful      = errors.New("testkit: server is not in stateful mode")
	errUnknownMailbox   = errors.New("testkit: unknown mailbox")
	trailingLiteral     = regexp.MustCompile(`\{[0-9]+(\+?)\}$`)
	permanentFlags      = "* OK [PERMANENTFLAGS (\\Seen \\Flagged)] only \\Seen and \\Flagged are mutable"
	storableFlags       = []string{"\\Seen", "\\Flagged"}
	systemFlagsResponse = "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)"
	defaultInternalDate = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
)

type mailboxStore struct {
	mu        sync.Mutex
	move      bool
	uidPlus   bool
	manage    bool
	mailboxes []*statefulMailbox
}

type statefulMailbox struct {
	name        string
	listedTwice bool
	attributes  []string
	uidValidity uint32
	uidNext     uint32
	messages    []*statefulMessage
}

type statefulMessage struct {
	uid          uint32
	flags        []string
	body         string
	internalDate time.Time
}

// statefulSession is connection-local; only mailbox contents are shared.
type statefulSession struct {
	selected string
	readOnly bool
}

func newMailboxStore(options StatefulOptions) (*mailboxStore, error) {
	store := &mailboxStore{move: options.Move, uidPlus: options.UIDPlus, manage: options.ManageMailboxes}

	for index, seed := range options.Mailboxes {
		if err := validateMailboxName(seed.Name); err != nil {
			return nil, err
		}

		if store.find(seed.Name) != nil {
			return nil, fmt.Errorf("testkit: duplicate mailbox %q", seed.Name)
		}

		attributes, err := validateAtoms(seed.Attributes, true)
		if err != nil {
			return nil, fmt.Errorf("testkit: mailbox %q attributes: %w", seed.Name, err)
		}

		mailbox := &statefulMailbox{name: seed.Name, listedTwice: seed.ListedTwice, attributes: attributes, uidValidity: seed.UIDValidity}
		if mailbox.uidValidity == 0 {
			mailbox.uidValidity = uint32(1001 + index)
		}

		previous := uint32(0)
		for _, messageSeed := range seed.Messages {
			uid := messageSeed.UID
			if uid == 0 {
				uid = previous + 1
			}
			if uid <= previous {
				return nil, fmt.Errorf("testkit: mailbox %q UIDs must strictly increase", seed.Name)
			}
			if uid == math.MaxUint32 {
				return nil, fmt.Errorf("testkit: mailbox %q UID %d leaves no valid UIDNEXT", seed.Name, uid)
			}

			flags, err := validateAtoms(messageSeed.Flags, false)
			if err != nil {
				return nil, fmt.Errorf("testkit: mailbox %q UID %d flags: %w", seed.Name, uid, err)
			}

			internalDate := messageSeed.InternalDate
			if internalDate.IsZero() {
				internalDate = defaultInternalDate
			}
			mailbox.messages = append(mailbox.messages, &statefulMessage{uid: uid, flags: flags, body: messageSeed.Body, internalDate: internalDate})
			previous = uid
		}
		mailbox.uidNext = previous + 1

		store.mailboxes = append(store.mailboxes, mailbox)
	}

	return store, nil
}

func validateMailboxName(name string) error {
	if name == "" {
		return errors.New("testkit: mailbox name must not be empty")
	}

	for index := 0; index < len(name); index++ {
		character := name[index]
		if character < 0x20 || character > 0x7e || strings.IndexByte("\"\\", character) >= 0 {
			return fmt.Errorf("testkit: mailbox name %q must be printable ASCII without quotes or backslashes", name)
		}
	}

	return nil
}

// validateAtoms accepts flag or attribute atoms and rejects case-insensitive duplicates.
func validateAtoms(values []string, requireBackslash bool) ([]string, error) {
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		atom := strings.TrimPrefix(value, "\\")
		if atom == "" || requireBackslash && !strings.HasPrefix(value, "\\") || !isAtom(atom) {
			return nil, fmt.Errorf("invalid atom %q", value)
		}

		if seen[strings.ToLower(value)] {
			return nil, fmt.Errorf("duplicate atom %q", value)
		}
		seen[strings.ToLower(value)] = true
	}

	return append([]string(nil), values...), nil
}

func isAtom(value string) bool {
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character <= 0x20 || character >= 0x7f || strings.IndexByte("(){%*\"\\]", character) >= 0 {
			return false
		}
	}

	return value != ""
}

func (store *mailboxStore) find(name string) *statefulMailbox {
	for _, mailbox := range store.mailboxes {
		if mailboxNameMatches(mailbox.name, name) {
			return mailbox
		}
	}

	return nil
}

func mailboxNameMatches(stored, requested string) bool {
	if strings.EqualFold(stored, "INBOX") {
		return strings.EqualFold(requested, "INBOX")
	}

	return stored == requested
}

func (mailbox *statefulMailbox) selectable() bool {
	return selectableAttributes(mailbox.attributes)
}

func selectableAttributes(attributes []string) bool {
	for _, attribute := range attributes {
		if strings.EqualFold(attribute, "\\Noselect") || strings.EqualFold(attribute, "\\NonExistent") {
			return false
		}
	}

	return true
}

func (mailbox *statefulMailbox) unseen() int {
	count := 0
	for _, message := range mailbox.messages {
		if !message.seen() {
			count++
		}
	}

	return count
}

func (mailbox *statefulMailbox) maxUID() uint32 {
	if len(mailbox.messages) == 0 {
		return 0
	}

	return mailbox.messages[len(mailbox.messages)-1].uid
}

func (mailbox *statefulMailbox) snapshot() MailboxState {
	state := MailboxState{
		Name:        mailbox.name,
		Attributes:  append([]string(nil), mailbox.attributes...),
		UIDValidity: mailbox.uidValidity,
		UIDNext:     mailbox.uidNext,
	}
	// A mailbox emptied by MOVE snapshots as an empty slice, as a copy with
	// its messages deleted would; one seeded without messages stays nil.
	if mailbox.messages != nil {
		state.Messages = make([]MessageState, 0, len(mailbox.messages))
	}
	for _, message := range mailbox.messages {
		state.Messages = append(state.Messages, MessageState{
			UID:   message.uid,
			Flags: append([]string(nil), message.flags...),
			Body:  message.body,
		})
	}

	return state
}

func (message *statefulMessage) seen() bool {
	return message.hasFlag("\\Seen")
}

func (message *statefulMessage) hasFlag(name string) bool {
	return slices.ContainsFunc(message.flags, func(flag string) bool { return strings.EqualFold(flag, name) })
}

func (message *statefulMessage) setFlag(name string, set bool) {
	if message.hasFlag(name) == set {
		return
	}

	if set {
		message.flags = append(message.flags, name)
		return
	}

	message.flags = slices.DeleteFunc(message.flags, func(flag string) bool { return strings.EqualFold(flag, name) })
}

// Snapshot returns a detached copy of every stateful mailbox in LIST order.
// It returns nil for a legacy server.
func (server *Server) Snapshot() []MailboxState {
	if server.stateful == nil {
		return nil
	}

	server.stateful.mu.Lock()
	defer server.stateful.mu.Unlock()

	states := make([]MailboxState, 0, len(server.stateful.mailboxes))
	for _, mailbox := range server.stateful.mailboxes {
		states = append(states, mailbox.snapshot())
	}

	return states
}

// MailboxSnapshot returns a detached copy of one stateful mailbox.
func (server *Server) MailboxSnapshot(name string) (MailboxState, bool) {
	if server.stateful == nil {
		return MailboxState{}, false
	}

	server.stateful.mu.Lock()
	defer server.stateful.mu.Unlock()

	mailbox := server.stateful.find(name)
	if mailbox == nil {
		return MailboxState{}, false
	}

	return mailbox.snapshot(), true
}

// SetMailboxAttributes replaces the LIST attributes of an existing mailbox.
func (server *Server) SetMailboxAttributes(name string, attributes ...string) error {
	validated, err := validateAtoms(attributes, true)
	if err != nil {
		return fmt.Errorf("testkit: mailbox %q attributes: %w", name, err)
	}

	return server.withMailbox(name, func(mailbox *statefulMailbox) error {
		mailbox.attributes = validated
		return nil
	})
}

// ListTwice makes LIST return an existing mailbox twice from now on, as
// MailboxSeed.ListedTwice does from the start.
func (server *Server) ListTwice(name string) error {
	return server.withMailbox(name, func(mailbox *statefulMailbox) error {
		mailbox.listedTwice = true
		return nil
	})
}

// ReplaceUIDValidity gives an existing mailbox a new nonzero generation. UIDs
// and messages are retained so tests can witness stale-generation handling.
func (server *Server) ReplaceUIDValidity(name string, uidValidity uint32) error {
	return server.withMailbox(name, func(mailbox *statefulMailbox) error {
		if uidValidity == 0 || uidValidity == mailbox.uidValidity {
			return fmt.Errorf("testkit: mailbox %q needs a new nonzero UIDVALIDITY", name)
		}

		mailbox.uidValidity = uidValidity
		return nil
	})
}

// RemoveMessage deletes one message from an existing mailbox, as another
// client's move or expunge would, without notifying any connection.
func (server *Server) RemoveMessage(name string, uid uint32) error {
	return server.withMailbox(name, func(mailbox *statefulMailbox) error {
		index := slices.IndexFunc(mailbox.messages, func(message *statefulMessage) bool { return message.uid == uid })
		if index < 0 {
			return fmt.Errorf("testkit: mailbox %q has no UID %d", name, uid)
		}

		mailbox.messages = slices.Delete(mailbox.messages, index, index+1)
		return nil
	})
}

// InsertMessage delivers one message to an existing mailbox, as another
// client's delivery, move or restore would, without notifying any
// connection. A zero seed UID takes the mailbox's UIDNEXT; a larger one
// leaves the UIDs below it unused. UIDNEXT then follows the new message.
func (server *Server) InsertMessage(name string, seed MessageSeed) (uint32, error) {
	var uid uint32
	err := server.withMailbox(name, func(mailbox *statefulMailbox) error {
		uid = seed.UID
		if uid == 0 {
			uid = mailbox.uidNext
		}
		if uid < mailbox.uidNext || uid == math.MaxUint32 {
			return fmt.Errorf("testkit: mailbox %q cannot take UID %d at UIDNEXT %d", name, uid, mailbox.uidNext)
		}
		flags, err := validateAtoms(seed.Flags, false)
		if err != nil {
			return fmt.Errorf("testkit: mailbox %q UID %d flags: %w", name, uid, err)
		}
		internalDate := seed.InternalDate
		if internalDate.IsZero() {
			internalDate = defaultInternalDate
		}

		mailbox.messages = append(mailbox.messages, &statefulMessage{uid: uid, flags: flags, body: seed.Body, internalDate: internalDate})
		mailbox.uidNext = uid + 1
		return nil
	})
	return uid, err
}

// SetMessageBody replaces the stored body of one message of an existing
// mailbox, as a store that changed it would, without notifying any
// connection. Appended still returns the literal as it was received.
func (server *Server) SetMessageBody(name string, uid uint32, body string) error {
	return server.withMailbox(name, func(mailbox *statefulMailbox) error {
		index := slices.IndexFunc(mailbox.messages, func(message *statefulMessage) bool { return message.uid == uid })
		if index < 0 {
			return fmt.Errorf("testkit: mailbox %q has no UID %d", name, uid)
		}

		mailbox.messages[index].body = body
		return nil
	})
}

// Appended returns each APPEND literal the fixture read whole, in receive
// order, exactly as received.
func (server *Server) Appended() []string {
	server.mu.Lock()
	defer server.mu.Unlock()

	return slices.Clone(server.appended)
}

// SetMessageFlag sets or clears one flag on one message of an existing
// mailbox, as another client's STORE would, without notifying any connection.
func (server *Server) SetMessageFlag(name string, uid uint32, flag string, set bool) error {
	return server.withMailbox(name, func(mailbox *statefulMailbox) error {
		index := slices.IndexFunc(mailbox.messages, func(message *statefulMessage) bool { return message.uid == uid })
		if index < 0 {
			return fmt.Errorf("testkit: mailbox %q has no UID %d", name, uid)
		}

		mailbox.messages[index].setFlag(flag, set)
		return nil
	})
}

// RemoveMailbox deletes a mailbox and its messages from fixture state.
// Connections that selected it receive NO for later mailbox operations.
func (server *Server) RemoveMailbox(name string) error {
	if server.stateful == nil {
		return errNotStateful
	}

	server.stateful.mu.Lock()
	defer server.stateful.mu.Unlock()

	for index, mailbox := range server.stateful.mailboxes {
		if mailboxNameMatches(mailbox.name, name) {
			server.stateful.mailboxes = append(server.stateful.mailboxes[:index], server.stateful.mailboxes[index+1:]...)
			return nil
		}
	}

	return fmt.Errorf("%w %q", errUnknownMailbox, name)
}

func (server *Server) withMailbox(name string, change func(*statefulMailbox) error) error {
	if server.stateful == nil {
		return errNotStateful
	}

	server.stateful.mu.Lock()
	defer server.stateful.mu.Unlock()

	mailbox := server.stateful.find(name)
	if mailbox == nil {
		return fmt.Errorf("%w %q", errUnknownMailbox, name)
	}

	return change(mailbox)
}

// serveStateful handles one command in stateful mode. It reports whether the
// command was handled and whether the connection should remain open. Commands
// it leaves unhandled use the shared TLS, authentication, NOOP and LOGOUT paths.
func (server *Server) serveStateful(session *statefulSession, reader *bufio.Reader, writer *bufio.Writer, tag, name, raw string, tlsEstablished, authenticated bool) (bool, bool) {
	if name == "APPEND" && authenticated && server.options.Stateful.MaxAppendBytes > 0 {
		return true, server.statefulAppend(reader, writer, tag, raw)
	}
	if handled, keep := server.refuseLiteral(writer, tag, raw); handled {
		return true, keep
	}

	switch name {
	case "STARTTLS", "LOGIN", "AUTHENTICATE", "NOOP", "LOGOUT":
		return false, true
	case "CAPABILITY":
		if !tlsEstablished {
			return false, true
		}

		capabilities := "* CAPABILITY IMAP4rev1 AUTH=PLAIN"
		if server.options.Stateful.IMAP4rev2 {
			capabilities += " IMAP4rev2"
		}
		if server.stateful.move {
			capabilities += " MOVE"
		}
		if server.stateful.uidPlus {
			capabilities += " UIDPLUS"
		}

		return true, server.writeLines(writer, capabilities, tagged(tag, "OK CAPABILITY completed"))
	}

	if !authenticated {
		return true, server.writeLine(writer, tagged(tag, "NO authenticate first")) == nil
	}

	arguments, err := tokenizeArguments(raw)
	if err != nil {
		return true, server.writeLine(writer, tagged(tag, "BAD "+err.Error())) == nil
	}

	var lines []string
	switch name {
	case "LIST":
		lines = server.statefulList(tag, arguments)
	case "SELECT", "EXAMINE":
		lines = server.statefulSelect(session, tag, name, arguments)
	case "STATUS":
		lines = server.statefulStatus(tag, arguments)
	case "UID":
		lines = server.statefulUID(session, tag, arguments)
		if after := server.options.Stateful.AfterUIDCopy; after != nil && len(arguments) > 0 && strings.EqualFold(arguments[0].value, "COPY") {
			after()
		}
	case "CREATE", "RENAME", "DELETE":
		lines = server.statefulManage(tag, name, arguments)
	case "COPY", "MOVE", "STORE", "EXPUNGE", "APPEND", "SUBSCRIBE", "UNSUBSCRIBE", "CLOSE":
		lines = []string{refused(tag, name)}
	default:
		lines = []string{tagged(tag, "BAD unsupported command")}
	}

	return true, server.writeLines(writer, lines...)
}

// statefulManage answers CREATE, RENAME and DELETE, refusing each unless
// ManageMailboxes is set.
func (server *Server) statefulManage(tag, name string, arguments []imapToken) []string {
	if !server.stateful.manage {
		return []string{refused(tag, name)}
	}
	want := 1
	if name == "RENAME" {
		want = 2
	}
	if len(arguments) != want || slices.ContainsFunc(arguments, func(argument imapToken) bool { return argument.isList || validateMailboxName(argument.value) != nil }) {
		return []string{tagged(tag, "BAD "+name+" requires valid mailbox names")}
	}

	store := server.stateful
	store.mu.Lock()
	defer store.mu.Unlock()

	placeholder := func(mailbox *statefulMailbox) bool {
		return mailbox != nil && !mailbox.selectable() && strings.Contains(mailbox.name, statefulDelimiter)
	}
	// createParents adds each missing parent of target, outermost first.
	createParents := func(target string) {
		for index := range len(target) {
			if target[index:index+1] != statefulDelimiter {
				continue
			}
			if parent := store.find(target[:index]); placeholder(parent) {
				parent.attributes = nil
			}
			if store.find(target[:index]) != nil {
				continue
			}
			uidValidity := uint32(1)
			for _, existing := range store.mailboxes {
				uidValidity = max(uidValidity, existing.uidValidity+1)
			}
			store.mailboxes = append(store.mailboxes, &statefulMailbox{name: target[:index], uidValidity: uidValidity, uidNext: 1})
		}
	}
	mailbox := store.find(arguments[0].value)
	if name != "CREATE" && mailbox == nil {
		return []string{tagged(tag, "NO [NONEXISTENT] no such mailbox")}
	}
	if target := store.find(arguments[want-1].value); name != "DELETE" && placeholder(target) {
		store.mailboxes = slices.DeleteFunc(store.mailboxes, func(existing *statefulMailbox) bool { return existing == target })
		if name == "CREATE" {
			mailbox = nil
		}
	}
	if name == "CREATE" && mailbox != nil || name == "RENAME" && store.find(arguments[1].value) != nil {
		return []string{tagged(tag, "NO [ALREADYEXISTS] mailbox exists")}
	}
	// dropEmptied removes each placeholder above name left with nothing below.
	dropEmptied := func(name string) {
		for parent := name; strings.Contains(parent, statefulDelimiter); {
			parent = parent[:strings.LastIndex(parent, statefulDelimiter)]
			if found := store.find(parent); placeholder(found) && !slices.ContainsFunc(store.mailboxes, func(existing *statefulMailbox) bool {
				return strings.HasPrefix(existing.name, parent+statefulDelimiter)
			}) {
				store.mailboxes = slices.DeleteFunc(store.mailboxes, func(existing *statefulMailbox) bool { return existing == found })
			}
		}
	}
	switch name {
	case "CREATE":
		createParents(arguments[0].value + statefulDelimiter)
	case "RENAME":
		old := mailbox.name
		// A placeholder where a folder below old lands gives way to it.
		var landed []*statefulMailbox
		for _, existing := range store.mailboxes {
			if below, ok := strings.CutPrefix(existing.name, old+statefulDelimiter); ok {
				if target := store.find(arguments[1].value + statefulDelimiter + below); placeholder(target) {
					landed = append(landed, target)
				}
			}
		}
		store.mailboxes = slices.DeleteFunc(store.mailboxes, func(existing *statefulMailbox) bool { return slices.Contains(landed, existing) })
		createParents(arguments[1].value)
		for _, existing := range store.mailboxes {
			if existing.name == old {
				existing.name = arguments[1].value
			} else if below, ok := strings.CutPrefix(existing.name, old+statefulDelimiter); ok {
				existing.name = arguments[1].value + statefulDelimiter + below
			}
		}
		dropEmptied(old)
	default:
		store.mailboxes = slices.DeleteFunc(store.mailboxes, func(existing *statefulMailbox) bool { return existing == mailbox })
		dropEmptied(mailbox.name)
	}
	return []string{tagged(tag, "OK "+name+" completed")}
}

// statefulAppend answers one APPEND under MaxAppendBytes and reports
// whether the connection should remain open. A non-synchronizing literal
// cannot be refused in step, so it drops the connection.
func (server *Server) statefulAppend(reader *bufio.Reader, writer *bufio.Writer, tag, raw string) bool {
	match := trailingLiteral.FindStringSubmatchIndex(raw)
	if match == nil {
		return server.writeLine(writer, tagged(tag, "BAD APPEND requires a literal")) == nil
	}
	if match[3] > match[2] {
		return false
	}
	size, err := strconv.Atoi(raw[match[0]+1 : match[2]])
	if err != nil || size > server.options.Stateful.MaxAppendBytes {
		return server.writeLine(writer, tagged(tag, "NO [TOOBIG] literal exceeds the fixture limit")) == nil
	}
	arguments, err := tokenizeArguments(strings.TrimRight(raw[:match[0]], " "))
	if err != nil || len(arguments) < 1 || len(arguments) > 2 || arguments[0].isList || len(arguments) == 2 && !arguments[1].isList {
		return server.writeLine(writer, tagged(tag, "NO APPEND takes a mailbox, an optional flag list and a literal")) == nil
	}
	var flags []string
	if len(arguments) == 2 {
		for _, flag := range arguments[1].list {
			if flag.isList || flag.quoted {
				return server.writeLine(writer, tagged(tag, "NO malformed flag list")) == nil
			}
			flags = append(flags, flag.value)
		}
	}
	if _, err := validateAtoms(flags, false); err != nil {
		return server.writeLine(writer, tagged(tag, "NO "+err.Error())) == nil
	}

	server.stateful.mu.Lock()
	mailbox := server.stateful.find(arguments[0].value)
	selectable := mailbox != nil && mailbox.selectable()
	full := mailbox != nil && mailbox.uidNext == math.MaxUint32
	server.stateful.mu.Unlock()
	if !selectable {
		return server.writeLine(writer, tagged(tag, "NO [TRYCREATE] mailbox does not exist or is not selectable")) == nil
	}
	if full {
		return server.writeLine(writer, tagged(tag, "NO [LIMIT] mailbox UIDs are exhausted")) == nil
	}

	if server.writeLine(writer, "+ Ready for literal data") != nil {
		return false
	}
	literal := make([]byte, size)
	if _, err := io.ReadFull(reader, literal); err != nil {
		return false
	}
	// The command ends at the line end that follows the literal.
	if end, err := reader.ReadString('\n'); err != nil || end != "\r\n" {
		return false
	}

	body := string(literal)
	server.mu.Lock()
	server.appended = append(server.appended, body)
	server.mu.Unlock()

	server.stateful.mu.Lock()
	defer server.stateful.mu.Unlock()
	if mailbox = server.stateful.find(arguments[0].value); mailbox == nil || mailbox.uidNext == math.MaxUint32 {
		return server.writeLine(writer, tagged(tag, "NO mailbox no longer takes the message")) == nil
	}
	uid := mailbox.uidNext
	mailbox.uidNext++
	mailbox.messages = append(mailbox.messages, &statefulMessage{uid: uid, flags: flags, body: body, internalDate: defaultInternalDate})

	completion := "OK APPEND completed"
	if server.stateful.uidPlus {
		completion = fmt.Sprintf("OK [APPENDUID %d %d] APPEND completed", mailbox.uidValidity, uid)
	}
	return server.writeLine(writer, tagged(tag, completion)) == nil
}

// refuseLiteral reports whether raw ends in a literal and whether the
// connection should remain open after refusing it.
func (server *Server) refuseLiteral(writer *bufio.Writer, tag, raw string) (bool, bool) {
	match := trailingLiteral.FindStringSubmatch(raw)
	if match == nil {
		return false, true
	}

	// Refuse before any continuation so a synchronizing literal is never
	// transmitted. A non-synchronizing literal cannot be resynchronized.
	if match[1] == "+" {
		return true, false
	}

	return true, server.writeLine(writer, tagged(tag, "NO [CANNOT] literals are refused by the stateful fixture")) == nil
}

func refused(tag, command string) string {
	return tagged(tag, "NO [CANNOT] "+command+" is refused by the stateful fixture")
}

func (server *Server) statefulList(tag string, arguments []imapToken) []string {
	if before := server.options.Stateful.BeforeList; before != nil {
		before()
	}

	server.stateful.mu.Lock()
	defer server.stateful.mu.Unlock()

	return listLines(tag, arguments, server.stateful.mailboxes)
}

// listLines answers LIST from mailboxes the caller holds locked.
func listLines(tag string, arguments []imapToken, mailboxes []*statefulMailbox) []string {
	if len(arguments) != 2 || arguments[0].isList || arguments[1].isList {
		return []string{tagged(tag, "BAD LIST requires a reference and a pattern")}
	}

	if arguments[0].value != "" {
		return []string{tagged(tag, "BAD only an empty LIST reference is supported")}
	}

	pattern := arguments[1].value
	if pattern == "" {
		return []string{"* LIST (\\Noselect) \"/\" \"\"", tagged(tag, "OK LIST completed")}
	}

	lines := make([]string, 0, len(mailboxes)+1)
	for _, mailbox := range mailboxes {
		if listPatternMatches(pattern, mailbox.name) || mailboxNameMatches(mailbox.name, pattern) {
			line := fmt.Sprintf("* LIST (%s) %q %s", strings.Join(mailbox.attributes, " "), statefulDelimiter, quoteMailbox(mailbox.name))
			lines = append(lines, line)
			if mailbox.listedTwice {
				lines = append(lines, line)
			}
		}
	}

	return append(lines, tagged(tag, "OK LIST completed"))
}

// listPatternMatches implements LIST wildcards: * matches anything and %
// matches anything except the hierarchy delimiter.
func listPatternMatches(pattern, name string) bool {
	if pattern == "" {
		return name == ""
	}

	switch pattern[0] {
	case '*', '%':
		for index := 0; index <= len(name); index++ {
			if listPatternMatches(pattern[1:], name[index:]) {
				return true
			}
			if index < len(name) && pattern[0] == '%' && name[index] == statefulDelimiter[0] {
				return false
			}
		}
		return false
	default:
		return name != "" && name[0] == pattern[0] && listPatternMatches(pattern[1:], name[1:])
	}
}

func quoteMailbox(name string) string {
	return `"` + name + `"`
}

func (server *Server) statefulSelect(session *statefulSession, tag, name string, arguments []imapToken) []string {
	session.selected, session.readOnly = "", false

	if len(arguments) != 1 || arguments[0].isList {
		return []string{tagged(tag, "BAD "+name+" requires exactly one mailbox")}
	}

	if before := server.options.Stateful.BeforeExamine; before != nil && name == "EXAMINE" {
		before()
	}

	server.stateful.mu.Lock()
	defer server.stateful.mu.Unlock()

	mailbox := server.stateful.find(arguments[0].value)
	if mailbox == nil || !mailbox.selectable() {
		return []string{tagged(tag, "NO mailbox does not exist or is not selectable")}
	}

	session.selected = mailbox.name
	session.readOnly = name == "EXAMINE"

	permanent, completion := permanentFlags, "OK [READ-WRITE] SELECT completed"
	if session.readOnly {
		permanent, completion = "* OK [PERMANENTFLAGS ()] read-only", "OK [READ-ONLY] EXAMINE completed"
	}
	recent := 0
	for _, message := range mailbox.messages {
		if message.hasFlag(`\Recent`) {
			recent++
			// Like Gluon, a read-write SELECT clears \Recent for the mailbox.
			if !session.readOnly {
				message.setFlag(`\Recent`, false)
			}
		}
	}

	return []string{
		systemFlagsResponse,
		fmt.Sprintf("* %d EXISTS", len(mailbox.messages)),
		fmt.Sprintf("* %d RECENT", recent),
		permanent,
		fmt.Sprintf("* OK [UIDVALIDITY %d] mailbox generation", mailbox.uidValidity),
		fmt.Sprintf("* OK [UIDNEXT %d] next UID", mailbox.uidNext),
		tagged(tag, completion),
	}
}

func (server *Server) statefulStatus(tag string, arguments []imapToken) []string {
	server.stateful.mu.Lock()
	defer server.stateful.mu.Unlock()

	return statusLines(tag, arguments, server.stateful.find)
}

// statusLines answers STATUS; find runs while the caller holds its state lock.
func statusLines(tag string, arguments []imapToken, find func(string) *statefulMailbox) []string {
	if len(arguments) != 2 || arguments[0].isList || !arguments[1].isList || len(arguments[1].list) == 0 {
		return []string{tagged(tag, "BAD STATUS requires a mailbox and an item list")}
	}

	mailbox := find(arguments[0].value)
	if mailbox == nil || !mailbox.selectable() {
		return []string{tagged(tag, "NO mailbox does not exist or is not selectable")}
	}

	items := make([]string, 0, len(arguments[1].list))
	for _, item := range arguments[1].list {
		switch upper := strings.ToUpper(item.value); {
		case item.isList || item.quoted:
			return []string{tagged(tag, "BAD malformed STATUS item")}
		case upper == "MESSAGES":
			items = append(items, fmt.Sprintf("MESSAGES %d", len(mailbox.messages)))
		case upper == "UIDNEXT":
			items = append(items, fmt.Sprintf("UIDNEXT %d", mailbox.uidNext))
		case upper == "UIDVALIDITY":
			items = append(items, fmt.Sprintf("UIDVALIDITY %d", mailbox.uidValidity))
		case upper == "UNSEEN":
			items = append(items, fmt.Sprintf("UNSEEN %d", mailbox.unseen()))
		default:
			return []string{tagged(tag, "BAD unsupported STATUS item")}
		}
	}

	return []string{
		fmt.Sprintf("* STATUS %s (%s)", quoteMailbox(mailbox.name), strings.Join(items, " ")),
		tagged(tag, "OK STATUS completed"),
	}
}

func (server *Server) statefulUID(session *statefulSession, tag string, arguments []imapToken) []string {
	if len(arguments) == 0 || arguments[0].isList || arguments[0].quoted {
		return []string{tagged(tag, "BAD incomplete UID command")}
	}

	subcommand := strings.ToUpper(arguments[0].value)
	var leading []string
	switch subcommand {
	case "SEARCH":
		if before := server.options.Stateful.BeforeUIDSearch; before != nil {
			before()
		}
	case "COPY":
		if before := server.options.Stateful.BeforeUIDCopy; before != nil {
			before()
		}
	case "FETCH":
		if before := server.options.Stateful.BeforeUIDFetch; before != nil {
			before()
		}
	case "STORE":
		if before := server.options.Stateful.BeforeUIDStore; before != nil {
			before()
		}
	case "MOVE":
		if !server.stateful.move {
			return []string{tagged(tag, "BAD MOVE is not enabled")}
		}
	case "EXPUNGE":
		if !server.stateful.uidPlus {
			return []string{refused(tag, "UID "+subcommand)}
		}
		if before := server.options.Stateful.BeforeUIDExpunge; before != nil {
			leading = before()
		}
	default:
		return []string{tagged(tag, "BAD unsupported UID command")}
	}

	if session.selected == "" {
		return []string{tagged(tag, "BAD no mailbox selected")}
	}

	server.stateful.mu.Lock()
	defer server.stateful.mu.Unlock()

	mailbox := server.stateful.find(session.selected)
	if mailbox == nil {
		return []string{tagged(tag, "NO selected mailbox no longer exists")}
	}

	switch subcommand {
	case "FETCH":
		return statefulFetch(mailbox, tag, arguments[1:])
	case "SEARCH":
		if server.options.Stateful.RefuseEmptyUIDSearch && len(mailbox.messages) == 0 && slices.ContainsFunc(arguments[1:], func(token imapToken) bool { return strings.EqualFold(token.value, "UID") && !token.quoted }) {
			return []string{tagged(tag, "NO no such message")}
		}
		return statefulSearch(mailbox, tag, arguments[1:])
	case "STORE":
		return statefulStore(session, mailbox, tag, arguments[1:], server.stateful.uidPlus)
	case "EXPUNGE":
		return append(leading, statefulExpunge(session, mailbox, tag, arguments[1:])...)
	case "COPY":
		return server.statefulCopy(session, mailbox, tag, arguments[1:])
	default:
		return server.statefulMove(session, mailbox, tag, arguments[1:])
	}
}

type uidRange struct{ start, end uint32 }

// parseUIDSet parses a UID sequence set; * resolves to the largest UID present.
func parseUIDSet(token imapToken, largest uint32) ([]uidRange, error) {
	if token.isList || token.quoted || token.value == "" {
		return nil, errors.New("malformed UID set")
	}

	var ranges []uidRange
	for _, span := range strings.Split(token.value, ",") {
		startText, endText, isRange := strings.Cut(span, ":")
		if !isRange {
			endText = startText
		}

		start, startErr := parseUIDSetNumber(startText, largest)
		end, endErr := parseUIDSetNumber(endText, largest)
		if startErr != nil || endErr != nil {
			return nil, errors.New("malformed UID set")
		}
		if start > end {
			start, end = end, start
		}

		ranges = append(ranges, uidRange{start: start, end: end})
	}

	return ranges, nil
}

func parseUIDSetNumber(text string, largest uint32) (uint32, error) {
	if text == "*" {
		return largest, nil
	}

	value, err := strconv.ParseUint(text, 10, 32)
	if err != nil || value == 0 {
		return 0, errors.New("malformed UID")
	}

	return uint32(value), nil
}

func uidInRanges(uid uint32, ranges []uidRange) bool {
	for _, span := range ranges {
		if uid >= span.start && uid <= span.end {
			return true
		}
	}

	return false
}

// statefulSearch supports ALL, SEEN, UNSEEN, FLAGGED, UNFLAGGED, LARGER,
// SMALLER, SINCE, BEFORE, FROM, SUBJECT, TO, CC, HEADER, BODY, NOT, OR and
// UID sets combined by AND. LARGER and SMALLER compare RFC822.SIZE. SINCE and
// BEFORE compare the date of INTERNALDATE. FROM, SUBJECT, TO, CC and HEADER
// match a case-insensitive substring of any raw value of that field, and BODY
// of the text after the header. NOT matches when the key that follows it does
// not, OR matches either of the two keys that follow it, and a parenthesized
// list matches when every key inside it does; all may nest.
func statefulSearch(mailbox *statefulMailbox, tag string, arguments []imapToken) []string {
	if len(arguments) == 0 {
		return []string{tagged(tag, "BAD missing search criteria")}
	}

	matches, failure := parseSearchKeys(mailbox, arguments)
	if failure != "" {
		return []string{tagged(tag, "BAD "+failure)}
	}

	response := "* SEARCH"
	for _, message := range mailbox.messages {
		if matches(message) {
			response += fmt.Sprintf(" %d", message.uid)
		}
	}

	return []string{response, tagged(tag, "OK SEARCH completed")}
}

type searchCriterion func(*statefulMessage) bool

// parseSearchKeys parses a sequence of search keys into one criterion that
// matches when every key matches, or returns the text of a BAD response.
func parseSearchKeys(mailbox *statefulMailbox, arguments []imapToken) (searchCriterion, string) {
	var criteria []searchCriterion
	for index := 0; index < len(arguments); {
		matches, next, failure := parseSearchKey(mailbox, arguments, index)
		if failure != "" {
			return nil, failure
		}
		criteria = append(criteria, matches)
		index = next
	}

	return func(message *statefulMessage) bool {
		for _, matches := range criteria {
			if !matches(message) {
				return false
			}
		}
		return true
	}, ""
}

// parseSearchKey parses the search key at arguments[index] and returns its
// criterion and the index after it, or the text of a BAD response.
func parseSearchKey(mailbox *statefulMailbox, arguments []imapToken, index int) (searchCriterion, int, string) {
	argument := arguments[index]
	if argument.isList && len(argument.list) > 0 {
		matches, failure := parseSearchKeys(mailbox, argument.list)
		return matches, index + 1, failure
	}
	if argument.isList || argument.quoted {
		return nil, 0, "unsupported search grammar"
	}

	switch strings.ToUpper(argument.value) {
	case "LARGER", "SMALLER":
		if index+1 >= len(arguments) || arguments[index+1].isList || arguments[index+1].quoted {
			return nil, 0, "size search key requires a number"
		}
		size, err := strconv.ParseUint(arguments[index+1].value, 10, 32)
		if err != nil {
			return nil, 0, "malformed size"
		}
		larger := strings.EqualFold(argument.value, "LARGER")
		return func(message *statefulMessage) bool {
			if larger {
				return uint64(len(message.body)) > size
			}
			return uint64(len(message.body)) < size
		}, index + 2, ""
	case "SINCE", "BEFORE":
		if index+1 >= len(arguments) || arguments[index+1].isList {
			return nil, 0, "date search key requires a date"
		}
		date, err := time.Parse("2-Jan-2006", arguments[index+1].value)
		if err != nil {
			return nil, 0, "malformed date"
		}
		since := strings.EqualFold(argument.value, "SINCE")
		return func(message *statefulMessage) bool {
			year, month, day := message.internalDate.Date()
			before := time.Date(year, month, day, 0, 0, 0, 0, time.UTC).Before(date)
			return before != since
		}, index + 2, ""
	case "BODY":
		if index+1 >= len(arguments) || arguments[index+1].isList {
			return nil, 0, "search key requires a string"
		}
		needle := strings.ToLower(arguments[index+1].value)
		return func(message *statefulMessage) bool {
			_, text, _ := strings.Cut(message.body, "\r\n\r\n")
			return strings.Contains(strings.ToLower(text), needle)
		}, index + 2, ""
	case "FROM", "SUBJECT", "TO", "CC":
		if index+1 >= len(arguments) || arguments[index+1].isList {
			return nil, 0, "search key requires a string"
		}
		return headerCriterion(argument.value, arguments[index+1].value), index + 2, ""
	case "HEADER":
		if index+2 >= len(arguments) || arguments[index+1].isList || arguments[index+2].isList {
			return nil, 0, "HEADER search key requires a field and a string"
		}
		return headerCriterion(arguments[index+1].value, arguments[index+2].value), index + 3, ""
	case "NOT":
		if index+1 >= len(arguments) {
			return nil, 0, "NOT search key requires a key"
		}
		inner, next, failure := parseSearchKey(mailbox, arguments, index+1)
		if failure != "" {
			return nil, 0, failure
		}
		return func(message *statefulMessage) bool { return !inner(message) }, next, ""
	case "OR":
		if index+1 >= len(arguments) {
			return nil, 0, "OR search key requires two keys"
		}
		left, next, failure := parseSearchKey(mailbox, arguments, index+1)
		if failure != "" {
			return nil, 0, failure
		}
		if next >= len(arguments) {
			return nil, 0, "OR search key requires two keys"
		}
		right, next, failure := parseSearchKey(mailbox, arguments, next)
		if failure != "" {
			return nil, 0, failure
		}
		return func(message *statefulMessage) bool { return left(message) || right(message) }, next, ""
	case "ALL":
		return func(*statefulMessage) bool { return true }, index + 1, ""
	case "SEEN":
		return func(message *statefulMessage) bool { return message.seen() }, index + 1, ""
	case "UNSEEN":
		return func(message *statefulMessage) bool { return !message.seen() }, index + 1, ""
	case "FLAGGED":
		return func(message *statefulMessage) bool { return message.hasFlag(`\Flagged`) }, index + 1, ""
	case "UNFLAGGED":
		return func(message *statefulMessage) bool { return !message.hasFlag(`\Flagged`) }, index + 1, ""
	case "UID":
		if index+1 >= len(arguments) {
			return nil, 0, "UID search key requires a set"
		}
		ranges, err := parseUIDSet(arguments[index+1], mailbox.maxUID())
		if err != nil {
			return nil, 0, err.Error()
		}
		return func(message *statefulMessage) bool { return uidInRanges(message.uid, ranges) }, index + 2, ""
	default:
		return nil, 0, "unsupported search key"
	}
}

// headerCriterion matches a case-insensitive substring of any raw value of
// the named header field.
func headerCriterion(field, value string) searchCriterion {
	key := textproto.CanonicalMIMEHeaderKey(field)
	needle := strings.ToLower(value)
	return func(message *statefulMessage) bool {
		header, _, _ := strings.Cut(message.body, "\r\n\r\n")
		parsed, err := mail.ReadMessage(strings.NewReader(header + "\r\n\r\n"))
		if err != nil {
			return false
		}
		return slices.ContainsFunc(parsed.Header[key], func(value string) bool {
			return strings.Contains(strings.ToLower(value), needle)
		})
	}
}

var bodyPeekItem = regexp.MustCompile(`^BODY\.PEEK\[(|HEADER|TEXT|[1-9][0-9]*(?:\.[1-9][0-9]*)*(?:\.MIME)?)\](?:<([0-9]+)\.([0-9]+)>)?$`)

// statefulFetch supports UID, FLAGS, RFC822.SIZE, INTERNALDATE and
// BODY.PEEK of the whole message, HEADER, TEXT or a numbered MIME section,
// with an optional partial.
// BODYSTRUCTURE is rendered from the message's own MIME headers. Non-peek
// body items are refused because they would implicitly set \Seen.
func statefulFetch(mailbox *statefulMailbox, tag string, arguments []imapToken) []string {
	if len(arguments) != 2 {
		return []string{tagged(tag, "BAD UID FETCH requires a UID set and items")}
	}

	ranges, err := parseUIDSet(arguments[0], mailbox.maxUID())
	if err != nil {
		return []string{tagged(tag, "BAD "+err.Error())}
	}

	items := []imapToken{arguments[1]}
	if arguments[1].isList {
		items = arguments[1].list
	}

	for _, item := range items {
		upper := strings.ToUpper(item.value)
		if item.isList || item.quoted || upper != "UID" && upper != "FLAGS" && upper != "RFC822.SIZE" && upper != "INTERNALDATE" && upper != "BODYSTRUCTURE" && !bodyPeekItem.MatchString(upper) {
			return []string{tagged(tag, "BAD unsupported FETCH item")}
		}

		if match := bodyPeekItem.FindStringSubmatch(upper); match != nil && match[2] != "" {
			if _, _, ok := parsePartial(match); !ok {
				return []string{tagged(tag, "BAD partial range must be a 32-bit offset and nonzero size")}
			}
		}
	}

	var lines []string
	for index, message := range mailbox.messages {
		if !uidInRanges(message.uid, ranges) {
			continue
		}

		parts := []string{fmt.Sprintf("UID %d", message.uid)}
		for _, item := range items {
			switch upper := strings.ToUpper(item.value); upper {
			case "UID":
			case "BODYSTRUCTURE":
				parts = append(parts, "BODYSTRUCTURE "+messageBodyStructure(message.body))
			case "FLAGS":
				parts = append(parts, fmt.Sprintf("FLAGS (%s)", strings.Join(message.flags, " ")))
			case "RFC822.SIZE":
				parts = append(parts, fmt.Sprintf("RFC822.SIZE %d", len(message.body)))
			case "INTERNALDATE":
				parts = append(parts, `INTERNALDATE "`+message.internalDate.Format("02-Jan-2006 15:04:05 -0700")+`"`)
			default:
				parts = append(parts, bodyPeekResponse(message.body, bodyPeekItem.FindStringSubmatch(upper)))
			}
		}

		lines = append(lines, fmt.Sprintf("* %d FETCH (%s)", index+1, strings.Join(parts, " ")))
	}

	return append(lines, tagged(tag, "OK FETCH completed"))
}

func bodyPeekResponse(body string, match []string) string {
	header, text, found := strings.Cut(body, "\r\n\r\n")
	literal := body
	switch match[1] {
	case "HEADER":
		literal = header + "\r\n\r\n"
	case "TEXT":
		literal = ""
		if found {
			literal = text
		}
	case "":
	default:
		if section, found := strings.CutSuffix(match[1], ".MIME"); found {
			literal = sectionMIME(body, section)
		} else {
			literal = sectionContent(body, match[1])
		}
	}

	label := "BODY[" + match[1] + "]"
	if match[2] != "" {
		// The response echoes the requested origin even beyond the end of the
		// text, where the literal is empty. Bounds use uint64 to avoid overflow.
		offset, size, _ := parsePartial(match)
		start := min(offset, uint64(len(literal)))
		end := start + min(size, uint64(len(literal))-start)
		literal = literal[start:end]
		label += fmt.Sprintf("<%d>", offset)
	}

	return fmt.Sprintf("%s {%d}\r\n%s", label, len(literal), literal)
}

// parsePartial validates a <offset.size> partial as IMAP number and nz-number.
func parsePartial(match []string) (uint64, uint64, bool) {
	offset, offsetErr := strconv.ParseUint(match[2], 10, 32)
	size, sizeErr := strconv.ParseUint(match[3], 10, 32)

	return offset, size, offsetErr == nil && sizeErr == nil && size > 0
}

// statefulStore permits only adding or removing \Seen or \Flagged, one flag
// per command, on a read-write selection.
func statefulStore(session *statefulSession, mailbox *statefulMailbox, tag string, arguments []imapToken, deleted bool) []string {
	if session.readOnly {
		return []string{tagged(tag, "NO [READ-ONLY] mailbox was opened with EXAMINE")}
	}

	if len(arguments) != 3 || arguments[1].isList || arguments[1].quoted {
		return []string{tagged(tag, "BAD UID STORE requires a UID set, an operation and flags")}
	}

	ranges, err := parseUIDSet(arguments[0], mailbox.maxUID())
	if err != nil {
		return []string{tagged(tag, "BAD "+err.Error())}
	}

	operation := strings.ToUpper(arguments[1].value)
	silent := strings.HasSuffix(operation, ".SILENT")
	var set bool
	switch strings.TrimSuffix(operation, ".SILENT") {
	case "+FLAGS":
		set = true
	case "-FLAGS":
		set = false
	case "FLAGS":
		return []string{refused(tag, "FLAGS replacement")}
	default:
		return []string{tagged(tag, "BAD unsupported STORE operation")}
	}

	flags := []imapToken{arguments[2]}
	if arguments[2].isList {
		flags = arguments[2].list
	}
	storable := ""
	if len(flags) == 1 && !flags[0].isList && !flags[0].quoted {
		if index := slices.IndexFunc(storableFlags, func(flag string) bool { return strings.EqualFold(flags[0].value, flag) }); index >= 0 {
			storable = storableFlags[index]
		}
		// Only adding \Deleted is storable, and only with UIDPLUS.
		if deleted && set && strings.EqualFold(flags[0].value, `\Deleted`) {
			storable = `\Deleted`
		}
	}
	if storable == "" {
		return []string{refused(tag, "changing flags other than one of \\Seen or \\Flagged")}
	}

	var lines []string
	for index, message := range mailbox.messages {
		if !uidInRanges(message.uid, ranges) {
			continue
		}

		message.setFlag(storable, set)

		if !silent {
			lines = append(lines, fmt.Sprintf("* %d FETCH (UID %d FLAGS (%s))", index+1, message.uid, strings.Join(message.flags, " ")))
		}
	}

	return append(lines, tagged(tag, "OK STORE completed"))
}

// statefulExpunge removes the selected mailbox's messages that are both in
// the UID set and marked \Deleted, answering one EXPUNGE per removal.
// Messages outside the set, including other \Deleted ones, and every other
// mailbox are left unchanged.
func statefulExpunge(session *statefulSession, mailbox *statefulMailbox, tag string, arguments []imapToken) []string {
	if session.readOnly {
		return []string{tagged(tag, "NO [READ-ONLY] mailbox was opened with EXAMINE")}
	}

	if len(arguments) != 1 || arguments[0].isList {
		return []string{tagged(tag, "BAD UID EXPUNGE requires a UID set")}
	}

	ranges, err := parseUIDSet(arguments[0], mailbox.maxUID())
	if err != nil {
		return []string{tagged(tag, "BAD "+err.Error())}
	}

	var lines []string
	kept := mailbox.messages[:0]
	for _, message := range mailbox.messages {
		if uidInRanges(message.uid, ranges) && message.hasFlag(`\Deleted`) {
			lines = append(lines, fmt.Sprintf("* %d EXPUNGE", len(kept)+1))
			continue
		}
		kept = append(kept, message)
	}
	mailbox.messages = kept

	return append(lines, tagged(tag, "OK EXPUNGE completed"))
}

// statefulMove moves existing source UIDs, allocating destination UIDs from
// UIDNEXT in ascending source order. Missing source UIDs are ignored. A move
// that would exhaust destination UIDs is refused before either mailbox changes.
func (server *Server) statefulMove(session *statefulSession, source *statefulMailbox, tag string, arguments []imapToken) []string {
	if session.readOnly {
		return []string{tagged(tag, "NO [READ-ONLY] mailbox was opened with EXAMINE")}
	}

	if len(arguments) != 2 || arguments[1].isList {
		return []string{tagged(tag, "BAD UID MOVE requires a UID set and a mailbox")}
	}

	ranges, err := parseUIDSet(arguments[0], source.maxUID())
	if err != nil {
		return []string{tagged(tag, "BAD "+err.Error())}
	}

	destination := server.stateful.find(arguments[1].value)
	switch {
	case destination == nil:
		return []string{tagged(tag, "NO [TRYCREATE] destination mailbox does not exist")}
	case !destination.selectable():
		return []string{tagged(tag, "NO [CANNOT] destination mailbox is not selectable")}
	case destination == source:
		return []string{tagged(tag, "NO [CANNOT] destination is the selected mailbox")}
	}

	moving := 0
	for _, message := range source.messages {
		if uidInRanges(message.uid, ranges) {
			moving++
		}
	}
	// UIDNEXT must stay a valid nonzero 32-bit UID after allocation.
	if uint64(destination.uidNext)+uint64(moving) > math.MaxUint32 {
		return []string{tagged(tag, "NO [LIMIT] destination mailbox has too few UIDs left")}
	}

	var sourceUIDs, destinationUIDs, expunged []string
	kept := make([]*statefulMessage, 0, len(source.messages))
	for index, message := range source.messages {
		if !uidInRanges(message.uid, ranges) {
			kept = append(kept, message)
			continue
		}

		sourceUIDs = append(sourceUIDs, strconv.FormatUint(uint64(message.uid), 10))
		destinationUIDs = append(destinationUIDs, strconv.FormatUint(uint64(destination.uidNext), 10))
		// Descending sequence numbers stay valid as each EXPUNGE is applied.
		expunged = append([]string{fmt.Sprintf("* %d EXPUNGE", index+1)}, expunged...)

		destination.messages = append(destination.messages, &statefulMessage{uid: destination.uidNext, flags: message.flags, body: message.body, internalDate: message.internalDate})
		destination.uidNext++
	}
	source.messages = kept

	if len(sourceUIDs) == 0 {
		return []string{tagged(tag, "OK MOVE completed")}
	}

	lines := []string{fmt.Sprintf("* OK [COPYUID %d %s %s] moved", destination.uidValidity, strings.Join(sourceUIDs, ","), strings.Join(destinationUIDs, ","))}
	lines = append(lines, expunged...)

	return append(lines, tagged(tag, "OK MOVE completed"))
}

// statefulCopy copies existing source UIDs with their flags, allocating
// destination UIDs from UIDNEXT in ascending source order. As on Bridge once
// the copy's label event syncs, each copied message's flags are first reset
// to the ones Bridge rebuilds from Proton. The source is otherwise left
// unchanged, and missing source UIDs are ignored.
func (server *Server) statefulCopy(session *statefulSession, source *statefulMailbox, tag string, arguments []imapToken) []string {
	// Like Gluon, COPY needs a read-write selection of the source.
	if session.readOnly {
		return []string{tagged(tag, "NO [READ-ONLY] mailbox was opened with EXAMINE")}
	}

	if len(arguments) != 2 || arguments[1].isList {
		return []string{tagged(tag, "BAD UID COPY requires a UID set and a mailbox")}
	}

	ranges, err := parseUIDSet(arguments[0], source.maxUID())
	if err != nil {
		return []string{tagged(tag, "BAD "+err.Error())}
	}

	destination := server.stateful.find(arguments[1].value)
	switch {
	case destination == nil:
		return []string{tagged(tag, "NO [TRYCREATE] destination mailbox does not exist")}
	case !destination.selectable():
		return []string{tagged(tag, "NO [CANNOT] destination mailbox is not selectable")}
	}

	var copying []*statefulMessage
	for _, message := range source.messages {
		if uidInRanges(message.uid, ranges) {
			copying = append(copying, message)
		}
	}
	// UIDNEXT must stay a valid nonzero 32-bit UID after allocation.
	if uint64(destination.uidNext)+uint64(len(copying)) > math.MaxUint32 {
		return []string{tagged(tag, "NO [LIMIT] destination mailbox has too few UIDs left")}
	}
	if len(copying) == 0 {
		return []string{tagged(tag, "OK COPY completed")}
	}

	var sourceUIDs, destinationUIDs []string
	for _, message := range copying {
		message.flags = protonFlags(message.flags)
		sourceUIDs = append(sourceUIDs, strconv.FormatUint(uint64(message.uid), 10))
		destinationUIDs = append(destinationUIDs, strconv.FormatUint(uint64(destination.uidNext), 10))
		destination.messages = append(destination.messages, &statefulMessage{uid: destination.uidNext, flags: slices.Clone(message.flags), body: message.body, internalDate: message.internalDate})
		destination.uidNext++
	}

	return []string{tagged(tag, fmt.Sprintf("OK [COPYUID %d %s %s] COPY completed", destination.uidValidity, strings.Join(sourceUIDs, ","), strings.Join(destinationUIDs, ",")))}
}

// protonFlags is flags as Bridge rebuilds them from Proton metadata: Gluon
// updates Proton only for \Seen, \Flagged and the forwarded pair, which
// Bridge always maps back together, Bridge rebuilds \Answered from reply
// metadata, and \Deleted and \Recent are kept per mailbox. Every \Answered
// is treated as matching reply metadata, so it is kept, and every keyword and
// \Draft as held only by Gluon, so it is dropped.
func protonFlags(flags []string) []string {
	kept := make([]string, 0, len(flags))
	var forwarded, dollarForwarded bool
	for _, flag := range flags {
		switch strings.ToLower(flag) {
		case `\seen`, `\flagged`, `\answered`, `\deleted`, `\recent`:
		case "forwarded":
			forwarded = true
		case "$forwarded":
			dollarForwarded = true
		default:
			continue
		}
		kept = append(kept, flag)
	}
	if forwarded && !dollarForwarded {
		kept = append(kept, "$Forwarded")
	}
	if dollarForwarded && !forwarded {
		kept = append(kept, "Forwarded")
	}
	return kept
}

// imapToken is an atom, quoted string or parenthesized list. Atoms keep
// bracketed sections such as BODY.PEEK[HEADER] intact.
type imapToken struct {
	value  string
	quoted bool
	isList bool
	list   []imapToken
}

// tokenizeArguments parses the arguments after the tag and command name.
func tokenizeArguments(raw string) ([]imapToken, error) {
	fields := strings.SplitN(raw, " ", 3)
	if len(fields) < 3 {
		return nil, nil
	}

	tokens, rest, err := tokenizeList(fields[2], false)
	if err != nil {
		return nil, err
	}
	if rest != "" {
		return nil, errors.New("unbalanced parentheses")
	}

	return tokens, nil
}

func tokenizeList(input string, nested bool) ([]imapToken, string, error) {
	var tokens []imapToken
	for {
		input = strings.TrimLeft(input, " ")
		switch {
		case input == "":
			if nested {
				return nil, "", errors.New("unbalanced parentheses")
			}
			return tokens, "", nil
		case input[0] == ')':
			if !nested {
				return nil, input, nil
			}
			return tokens, input[1:], nil
		case input[0] == '(':
			list, rest, err := tokenizeList(input[1:], true)
			if err != nil {
				return nil, "", err
			}
			tokens = append(tokens, imapToken{isList: true, list: list})
			input = rest
		case input[0] == '"':
			value, rest, err := readQuoted(input[1:])
			if err != nil {
				return nil, "", err
			}
			tokens = append(tokens, imapToken{value: value, quoted: true})
			input = rest
		default:
			end, depth := 0, 0
			for end < len(input) && (depth > 0 || input[end] != ' ' && input[end] != '(' && input[end] != ')') {
				switch input[end] {
				case '[':
					depth++
				case ']':
					depth--
				}
				end++
			}
			if depth != 0 {
				return nil, "", errors.New("unbalanced brackets")
			}
			tokens = append(tokens, imapToken{value: input[:end]})
			input = input[end:]
		}
	}
}

func readQuoted(input string) (string, string, error) {
	var value strings.Builder
	for index := 0; index < len(input); index++ {
		switch input[index] {
		case '"':
			return value.String(), input[index+1:], nil
		case '\\':
			index++
			if index == len(input) || input[index] != '"' && input[index] != '\\' {
				return "", "", errors.New("malformed quoted string")
			}
		}
		value.WriteByte(input[index])
	}

	return "", "", errors.New("unterminated quoted string")
}
