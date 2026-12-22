package bridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	imap "github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"golang.org/x/net/html/charset"
)

const (
	syntheticStartTLSGreeting         = "* OK Croton local TLS handoff\r\n"
	maxSearchWindows                  = 8
	searchWindowWidth          uint32 = 100
	maxSearchResponseBytes            = 4 << 10
	maxControlResponseBytes           = 64 << 10
	fetchResponseOverheadBytes        = 4 << 10
	maxStructureResponseBytes         = 128 << 10
	maxStructureBatch                 = 16
)

var errIMAPInputLimit = errors.New("IMAP response exceeds input budget")

// errLostAfterOK wraps the failure of the confirming NOOP after a write whose
// whole tagged OK was read: the write was acknowledged, and the connection
// ended or stalled after it.
var errLostAfterOK = errors.New("IMAP connection lost after a whole OK")

// errNotSent wraps the failure of a write whose line never reached the
// connection whole, so Bridge cannot have run it.
var errNotSent = errors.New("IMAP write not sent")

// bridgeSession intentionally exposes only Croton-owned operations. The
// concrete go-imap client never escapes this file. SelectSource, StoreSeen,
// StoreFlagged, MoveUID, CopyUIDs, StoreDeleted, ExpungeUID and AppendDraft are
// the only mutating surfaces: a read-write selection of the source mailbox, a
// single-UID incremental STORE of only \Seen or only \Flagged and a
// single-UID native MOVE, reached only from the opt-in triage path, EditDraft
// and DiscardDraft, one UID COPY of up to MaxTriageUIDs UIDs, reached only
// from ApplyLabel, a
// single-UID STORE of only \Deleted followed by a UID EXPUNGE of that UID,
// reached only from RemoveLabel, one \Draft APPEND, reached only from
// AppendDraft and EditDraft, and one CREATE, RENAME or DELETE, reached only
// from CreateMailbox, RenameMailbox and DeleteMailbox.
type bridgeSession interface {
	Authenticate(context.Context, Credentials) error
	List(context.Context, int) ([]Folder, error)
	ListMailboxes(context.Context, int) ([]listedMailbox, error)
	Status(context.Context, string) (MailboxStatus, error)
	Examine(context.Context, string) (mailboxSnapshot, error)
	SelectSource(context.Context, string) (mailboxSnapshot, error)
	UIDSearchWindow(context.Context, SearchQuery, uidWindow, int) ([]uint32, error)
	UIDSearchSize(context.Context, int64, int) ([]uint32, bool, error)
	UIDFetchMetadata(context.Context, string, []uint32, int) ([]MessageMetadata, error)
	UIDFetchFlags(context.Context, []uint32) (map[uint32]FlagState, error)
	UIDFetchHeaders(context.Context, uint32, int) (MessageHeaders, error)
	UIDFetchBody(context.Context, uint32, []int, int) ([]byte, error)
	fetchMIMEHeader(context.Context, uint32, []int, int, *sectionBudget) ([]byte, error)
	fetchHeaderPrefix(context.Context, uint32, int) ([]byte, error)
	fetchBeyond(context.Context, uint32, int, *sectionBudget) (bool, error)
	fetchExactBody(context.Context, uint32, []int, int, *sectionBudget) ([]byte, error)
	fetchUIDStructure(context.Context, uint32) (bodyStructure, error)
	fetchUIDStructures(context.Context, []uint32) (map[uint32]bodyStructure, error)
	StoreSeen(context.Context, uint32, bool) error
	StoreFlagged(context.Context, uint32, bool) error
	SupportsMove() bool
	MoveUID(context.Context, uint32, string) (bool, error)
	CopyUIDs(context.Context, []uint32, string, uint32) ([]uint32, error)
	SupportsUIDPlus() bool
	StoreDeleted(context.Context, uint32) error
	ExpungeUID(context.Context, uint32) error
	Settle(context.Context) error
	AppendDraft(context.Context, string, string, <-chan struct{}) (bool, error)
	CreateMailbox(context.Context, string) error
	RenameMailbox(context.Context, string, string) error
	DeleteMailbox(context.Context, string) error
	Logout(context.Context) error
	Abort() error
}

// listedMailbox is one ordinary LIST entry with its protocol attributes.
type listedMailbox struct {
	Name       string
	Delimiter  rune
	Attributes []string
}

type mailboxSnapshot struct {
	UIDNext     uint32
	UIDValidity uint32
	Messages    uint32
}

type uidWindow struct {
	Start uint32
	End   uint32
}

// width is the number of UIDs a well-formed window spans, which also bounds
// how many unique UIDs one SEARCH response for it may decode to.
func (window uidWindow) width() int {
	if window.Start == 0 || window.End < window.Start {
		return 0
	}
	return int(uint64(window.End) - uint64(window.Start) + 1)
}

type imapSession struct {
	client *imapclient.Client
	conn   *deadlineConn
	budget *readBudgetConn
	guard  *dispatchGuardConn
}

func newIMAPSession(ctx context.Context, connection *Connection) (*imapSession, error) {
	transport, startTLS, err := connection.takeConn()
	if err != nil {
		return nil, err
	}

	return newIMAPSessionOver(ctx, transport, startTLS)
}

// Every client write must pass through the dispatch guard.
func newIMAPSessionOver(ctx context.Context, transport net.Conn, startTLS bool) (*imapSession, error) {
	wrapped := &deadlineConn{Conn: transport}
	guard := &dispatchGuardConn{Conn: wrapped}
	budget := newReadBudgetConn(guard, maxControlResponseBytes)

	// After STARTTLS, only the synthetic greeting bypasses the read budget.
	var clientTransport net.Conn = budget
	if startTLS {
		clientTransport = &syntheticGreetingConn{Conn: budget, greeting: []byte(syntheticStartTLSGreeting)}
	}

	session := &imapSession{conn: wrapped, budget: budget, guard: guard}
	client := imapclient.New(clientTransport, &imapclient.Options{
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{Fetch: session.discardFetch},
	})
	session.client = client
	if err := session.withBoundedInput(ctx, maxControlResponseBytes, func() error {
		if err := client.WaitGreeting(); err != nil {
			return err
		}
		return waitForCapabilities(client)
	}); err != nil {
		_ = client.Close()
		return nil, err
	}

	return session, nil
}

func (session *imapSession) Authenticate(ctx context.Context, credentials Credentials) error {
	return session.withBoundedInput(ctx, maxControlResponseBytes, func() error {
		username := string(credentials.Username)
		password := string(credentials.Password)
		defer credentials.Zero()

		if err := session.client.Login(username, password).Wait(); err != nil {
			var imapError *imap.Error
			if errors.As(err, &imapError) && imapError.Type == imap.StatusResponseTypeNo {
				return authenticationFailure{err: err}
			}
			return err
		}
		// go-imap signals LOGIN completion immediately before it invalidates the
		// pre-login capabilities and launches its automatic refresh. NOOP is a
		// decoder-ordering barrier: once it completes, that invalidation has run.
		if err := session.client.Noop().Wait(); err != nil {
			var imapError *imap.Error
			if errors.As(err, &imapError) {
				return err
			}
			return io.EOF
		}
		return waitForCapabilities(session.client)
	})
}

func waitForCapabilities(client *imapclient.Client) error {
	if client.Caps() == nil {
		return io.EOF
	}
	return nil
}

func (session *imapSession) List(ctx context.Context, limit int) ([]Folder, error) {
	mailboxes, err := session.ListMailboxes(ctx, limit)
	if err != nil {
		return nil, err
	}

	folders := make([]Folder, 0, len(mailboxes))
	for _, mailbox := range mailboxes {
		folders = append(folders, Folder{Name: mailbox.Name, Delimiter: string(mailbox.Delimiter)})
	}

	return folders, nil
}

// ListMailboxes sends one ordinary LIST "" "*" without selection or RETURN
// options and keeps each entry's attributes. go-imap returns the listing
// before it reads its tagged line's end, so the LIST is armed in the guard,
// which makes its tag known, and the listing counts only once that line was
// read to its line feed, with no other command in between.
func (session *imapSession) ListMailboxes(ctx context.Context, limit int) ([]listedMailbox, error) {
	var mailboxes []listedMailbox
	session.guard.arm(`LIST "" "*"`, false)
	err := session.withBoundedInput(ctx, maxControlResponseBytes, func() error {
		command := session.client.List("", "*", nil)
		for data := command.Next(); data != nil; data = command.Next() {
			if len(mailboxes) == limit {
				_ = session.conn.Close()
				return errorCode(CodeBoundsExceeded)
			}

			attributes := make([]string, 0, len(data.Attrs))
			for _, attribute := range data.Attrs {
				attributes = append(attributes, string(attribute))
			}
			mailboxes = append(mailboxes, listedMailbox{Name: data.Mailbox, Delimiter: data.Delim, Attributes: attributes})
		}

		if err := command.Close(); err != nil {
			return err
		}
		return session.budget.awaitReplied(ctx, session.guard.sentTag())
	})
	if session.guard.disarm() {
		return nil, errorCode(CodeIMAPProtocol)
	}
	if err != nil {
		return nil, err
	}

	return mailboxes, nil
}

// Status sends one STATUS. go-imap returns its counters before it reads the
// tagged line's end, so, as for ListMailboxes, the STATUS is armed in the
// guard and the counters count only once that line was read to its line
// feed.
func (session *imapSession) Status(ctx context.Context, mailbox string) (MailboxStatus, error) {
	wireMailbox := canonicalMailbox(mailbox)
	var result MailboxStatus
	session.guard.arm("STATUS", true)
	err := session.withBoundedInput(ctx, maxControlResponseBytes, func() error {
		data, err := session.client.Status(wireMailbox, &imap.StatusOptions{NumMessages: true, UIDNext: true, UIDValidity: true, NumUnseen: true}).Wait()
		if err != nil {
			return err
		}
		if !mailboxIdentityMatches(wireMailbox, data.Mailbox) || data.NumMessages == nil || data.NumUnseen == nil || data.UIDNext == 0 || data.UIDValidity == 0 {
			return errorCode(CodeIMAPProtocol)
		}
		maxInt := uint64(^uint(0) >> 1)
		if uint64(*data.NumMessages) > maxInt || uint64(*data.NumUnseen) > maxInt {
			return errorCode(CodeIMAPProtocol)
		}
		if err := session.budget.awaitReplied(ctx, session.guard.sentTag()); err != nil {
			return err
		}
		result.Messages = int(*data.NumMessages)
		result.Unseen = int(*data.NumUnseen)
		result.UIDNext = uint32(data.UIDNext)
		result.UIDValidity = data.UIDValidity
		return nil
	})
	if session.guard.disarm() {
		return MailboxStatus{}, errorCode(CodeIMAPProtocol)
	}
	if err != nil {
		return MailboxStatus{}, err
	}
	return result, nil
}

func canonicalMailbox(mailbox string) string {
	if strings.EqualFold(mailbox, "INBOX") {
		return "INBOX"
	}
	return mailbox
}

func mailboxIdentityMatches(requested, actual string) bool {
	if strings.EqualFold(requested, "INBOX") {
		return strings.EqualFold(actual, "INBOX")
	}
	return requested == actual
}

func (session *imapSession) Examine(ctx context.Context, mailbox string) (mailboxSnapshot, error) {
	return session.selectMailbox(ctx, mailbox, &imap.SelectOptions{ReadOnly: true})
}

// SelectSource opens mailbox read-write so a later write can apply. It
// returns the fresh generation the caller must compare before any write.
// Bridge clears the mailbox's \Recent flags on this SELECT, so it is submitted
// through the write dispatch: a remote call whose bearer is no longer
// authorized sends nothing and fails as CodeAccessDenied.
func (session *imapSession) SelectSource(ctx context.Context, mailbox string) (mailboxSnapshot, error) {
	return session.selectMailbox(ctx, mailbox, &imap.SelectOptions{ReadOnly: false})
}

func (session *imapSession) selectMailbox(ctx context.Context, mailbox string, options *imap.SelectOptions) (mailboxSnapshot, error) {
	var snapshot mailboxSnapshot
	err := session.withBoundedInput(ctx, maxControlResponseBytes, func() error {
		var cmd *imapclient.SelectCommand
		send := func() { cmd = session.client.Select(mailbox, options) }
		if options.ReadOnly {
			send()
		} else if !DispatchWrite(ctx, send) {
			return errorCode(CodeAccessDenied)
		}
		data, err := cmd.Wait()
		if err != nil {
			return err
		}
		snapshot.UIDNext = uint32(data.UIDNext)
		snapshot.UIDValidity = data.UIDValidity
		snapshot.Messages = data.NumMessages
		if snapshot.UIDNext == 0 || snapshot.UIDValidity == 0 {
			return errorCode(CodeIMAPProtocol)
		}
		return nil
	})
	return snapshot, err
}

// StoreSeen sends exactly one UID STORE of +FLAGS.SILENT or -FLAGS.SILENT
// with the single flag \Seen.
func (session *imapSession) StoreSeen(ctx context.Context, uid uint32, seen bool) error {
	return session.storeFlag(ctx, uid, imap.FlagSeen, seen)
}

// StoreFlagged sends exactly one UID STORE of +FLAGS.SILENT or -FLAGS.SILENT
// with the single flag \Flagged.
func (session *imapSession) StoreFlagged(ctx context.Context, uid uint32, flagged bool) error {
	return session.storeFlag(ctx, uid, imap.FlagFlagged, flagged)
}

// storeFlag is reached only from StoreSeen and StoreFlagged, so no other flag
// or STORE form is reachable.
func (session *imapSession) storeFlag(ctx context.Context, uid uint32, flag imap.Flag, add bool) error {
	if uid == 0 {
		return errorCode(CodeIMAPProtocol)
	}

	operation := imap.StoreFlagsDel
	if add {
		operation = imap.StoreFlagsAdd
	}
	store := &imap.StoreFlags{Op: operation, Silent: true, Flags: []imap.Flag{flag}}

	return session.withBoundedInput(ctx, maxControlResponseBytes, func() error {
		var cmd *imapclient.FetchCommand
		send := func() {
			cmd = session.client.Store(imap.UIDSetNum(imap.UID(uid)), store, nil)
		}
		if !DispatchWrite(ctx, send) {
			return errorCode(CodeAccessDenied)
		}

		return cmd.Close()
	})
}

// SupportsMove reports whether the authenticated server advertises native
// MOVE, directly or through IMAP4rev2.
func (session *imapSession) SupportsMove() bool {
	return session.client.Caps().Has(imap.CapMove)
}

// MoveUID sends exactly one native UID MOVE of a single UID. go-imap
// substitutes COPY, STORE \Deleted and EXPUNGE whenever its cached
// capabilities lack MOVE, and a server response can replace that cache at any
// moment, so a capability check alone cannot keep the dispatch native. The
// check refuses early; the dispatch guard is what enforces it. It also
// reports whether the reply's COPYUID names uid as moved.
func (session *imapSession) MoveUID(ctx context.Context, uid uint32, destination string) (bool, error) {
	if uid == 0 || destination == "" {
		return false, errorCode(CodeIMAPProtocol)
	}
	if !session.SupportsMove() {
		return false, errorCode(CodeUnsupported)
	}

	return session.dispatchMove(ctx, uid, destination)
}

// dispatchMove arms the guard so the only bytes that can leave the session are
// one complete "<tag> UID MOVE <uid> ..." line. A fallback write is refused
// before reaching the transport and closes the connection, so the outcome is
// a definite refusal with nothing sent.
func (session *imapSession) dispatchMove(ctx context.Context, uid uint32, destination string) (bool, error) {
	moved := false
	err := session.dispatchArmed(ctx, "UID MOVE "+strconv.FormatUint(uint64(uid), 10), true, func() func() error {
		cmd := session.client.Move(imap.UIDSetNum(imap.UID(uid)), destination)
		return func() error {
			data, err := cmd.Wait()
			if data != nil {
				sources, ok := data.SourceUIDs.(imap.UIDSet)
				moved = ok && sources.Contains(imap.UID(uid))
			}
			return err
		}
	})
	if err != nil {
		return false, err
	}

	return moved, nil
}

// CopyUIDs sends exactly one UID COPY of the UID set of uids through the
// same guard, armed for "<tag> UID COPY <set> ..." alone. Nothing else,
// including a STORE or EXPUNGE, can leave the session while it is in flight.
// A server may answer OK to a UID COPY of a UID that is gone and copy
// nothing, and resolves destination again, so it returns only the UIDs of
// uids that the OK's COPYUID names in the destination generation uidValidity,
// with one destination UID each. An OK whose COPYUID names none of them,
// another generation, a UID not requested or a different number of
// destination UIDs fails as CodeIMAPProtocol. go-imap completes a command
// before it reads the tagged line's end, so a NOOP after the OK is a
// decoder-ordering barrier: it completes only once that line was whole, and
// fails if the connection ended inside it.
func (session *imapSession) CopyUIDs(ctx context.Context, uids []uint32, destination string, uidValidity uint32) ([]uint32, error) {
	if len(uids) == 0 || destination == "" || uidValidity == 0 {
		return nil, errorCode(CodeIMAPProtocol)
	}
	var set imap.UIDSet
	for _, uid := range uids {
		if uid == 0 {
			return nil, errorCode(CodeIMAPProtocol)
		}
		set.AddNum(imap.UID(uid))
	}

	var copied []uint32
	err := session.dispatchArmed(ctx, "UID COPY "+set.String(), true, func() func() error {
		cmd := session.client.Copy(set, destination)
		return func() error {
			data, err := cmd.Wait()
			if err != nil {
				return err
			}
			if copied = copiedUIDs(data, uids, uidValidity); len(copied) == 0 {
				return errorCode(CodeIMAPProtocol)
			}
			return nil
		}
	})
	if err != nil {
		return nil, err
	}

	err = session.withBoundedInput(ctx, maxControlResponseBytes, func() error {
		if err := session.client.Noop().Wait(); err != nil {
			var imapError *imap.Error
			if errors.As(err, &imapError) {
				return err
			}
			return io.EOF
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return copied, nil
}

// copiedUIDs returns the UIDs of uids that a COPYUID in generation
// uidValidity names, in uids order, or none when it names another
// generation, a UID not requested, or not exactly one nonzero destination
// UID for each source UID.
func copiedUIDs(data *imap.CopyData, uids []uint32, uidValidity uint32) []uint32 {
	sources, sourcesOK := uidSetSize(data.SourceUIDs, len(uids))
	created, createdOK := uidSetSize(data.DestUIDs, len(uids))
	if data.UIDValidity != uidValidity || !sourcesOK || !createdOK || sources != created {
		return nil
	}
	var copied []uint32
	for _, uid := range uids {
		if data.SourceUIDs.Contains(imap.UID(uid)) {
			copied = append(copied, uid)
		}
	}
	if len(copied) != sources {
		return nil
	}
	return copied
}

// uidSetSize counts the UIDs set spans without expanding it, and reports
// false for an empty set, a zero or reversed range, or more than limit UIDs.
func uidSetSize(set imap.UIDSet, limit int) (int, bool) {
	total := uint64(0)
	for _, span := range set {
		if span.Start == 0 || span.Stop < span.Start {
			return 0, false
		}
		total += uint64(span.Stop) - uint64(span.Start) + 1
		if total > uint64(limit) {
			return 0, false
		}
	}
	return int(total), total > 0
}

// writeConfirmed sends one armed line, followed by mailbox names when mailbox
// is set, through the write dispatch and returns
// its tagged result, an OK as nil or a NO or BAD as CodeIMAPCommand, only
// once Settle shows that tagged line was whole: go-imap reports a command's
// status before it reads the line's end, and the NOOP's own status never
// stands in for the write's. The status go-imap returned is kept apart from
// the deadline, so a whole NO read before the deadline expired stays a
// refusal. A NOOP the server never answered whole still confirms the line
// when the last whole tagged line Bridge sent carried the write's tag,
// whatever part of the NOOP's reply followed it; a whole OK is then reported
// as errLostAfterOK wrapping that failure, and a whole NO or BAD as itself.
// A line that never reached the connection whole, because the dispatch or the
// guard refused it or the connection had already ended, fails as errNotSent
// wrapping the reason. Otherwise the failure is returned.
func (session *imapSession) writeConfirmed(ctx context.Context, line string, mailbox bool, issue func() func() error) error {
	var status error
	answered := false
	err := session.dispatchArmed(ctx, line, mailbox, func() func() error {
		wait := issue()
		return func() error {
			status = wait()
			var imapError *imap.Error
			answered = status == nil || errors.As(status, &imapError)
			return status
		}
	})
	tag := session.guard.sentTag()
	switch {
	case tag == "":
		if err == nil {
			err = errorCode(CodeIMAPProtocol)
		}
		return fmt.Errorf("%w: %w", errNotSent, err)
	case !answered:
		return err
	}

	var written error
	if status != nil {
		written = errorCode(CodeIMAPCommand)
	}
	err = session.Settle(ctx)
	switch {
	case err == nil:
		return written
	case !session.budget.replied(tag):
		return err
	case written == nil:
		return fmt.Errorf("%w: %w", errLostAfterOK, err)
	default:
		return written
	}
}

// Settle shows every reply read before it was whole. go-imap completes a
// command before it reads its tagged line's end, so one NOOP follows, armed
// in the guard so its tag is known, and any server answer to it, OK, NO or
// BAD, read to its own line feed shows each earlier line was read to its
// own. Otherwise Settle fails.
func (session *imapSession) Settle(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return mapIMAPError(ctx, err)
	}
	session.guard.arm("NOOP", false)
	err := session.withBoundedInput(ctx, maxControlResponseBytes, func() error {
		answered := session.client.Noop().Wait()
		var imapError *imap.Error
		if answered != nil && !errors.As(answered, &imapError) {
			return answered
		}
		return session.budget.awaitReplied(ctx, session.guard.sentTag())
	})
	if session.guard.disarm() {
		return errorCode(CodeIMAPProtocol)
	}
	return err
}

// SupportsUIDPlus reports whether the authenticated server advertises UIDPLUS
// itself. go-imap's CapSet.Has also implies it from IMAP4rev2, which is not
// that advertisement.
func (session *imapSession) SupportsUIDPlus() bool {
	_, advertised := session.client.Caps()[imap.CapUIDPlus]
	return advertised
}

// StoreDeleted sends exactly one "UID STORE <uid> +FLAGS.SILENT (\Deleted)"
// through the guard, so nothing else, including an EXPUNGE, can leave the
// session while it is in flight. Its tagged reply counts only once whole.
func (session *imapSession) StoreDeleted(ctx context.Context, uid uint32) error {
	if uid == 0 {
		return fmt.Errorf("%w: %w", errNotSent, errorCode(CodeIMAPProtocol))
	}

	store := &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}
	line := "UID STORE " + strconv.FormatUint(uint64(uid), 10) + ` +FLAGS.SILENT (\Deleted)`
	return session.writeConfirmed(ctx, line, false, func() func() error {
		return session.client.Store(imap.UIDSetNum(imap.UID(uid)), store, nil).Close
	})
}

// ExpungeUID sends exactly one "UID EXPUNGE <uid>" through the guard, never a
// plain EXPUNGE, so no other \Deleted message in the selected mailbox is
// removed. go-imap has no fallback for it, and RemoveLabel requires the
// server's own UIDPLUS before any write. Its tagged reply counts only once
// whole. An untagged EXPUNGE names a sequence number, possibly another
// session's removal, so an OK shows nothing about uid.
func (session *imapSession) ExpungeUID(ctx context.Context, uid uint32) error {
	if uid == 0 {
		return fmt.Errorf("%w: %w", errNotSent, errorCode(CodeIMAPProtocol))
	}

	line := "UID EXPUNGE " + strconv.FormatUint(uint64(uid), 10)
	return session.writeConfirmed(ctx, line, false, func() func() error {
		return session.client.UIDExpunge(imap.UIDSetNum(imap.UID(uid))).Close
	})
}

// CreateMailbox sends exactly one "CREATE <name>" through the guard. Its
// tagged reply counts only once whole.
func (session *imapSession) CreateMailbox(ctx context.Context, name string) error {
	return session.writeConfirmed(ctx, "CREATE", true, func() func() error {
		return session.client.Create(name, nil).Wait
	})
}

// RenameMailbox sends exactly one "RENAME <name> <newName>" through the guard.
// Its tagged reply counts only once whole.
func (session *imapSession) RenameMailbox(ctx context.Context, name, newName string) error {
	return session.writeConfirmed(ctx, "RENAME", true, func() func() error {
		return session.client.Rename(name, newName, nil).Wait
	})
}

// DeleteMailbox sends exactly one "DELETE <name>" through the guard. Its
// tagged reply counts only once whole.
func (session *imapSession) DeleteMailbox(ctx context.Context, name string) error {
	return session.writeConfirmed(ctx, "DELETE", true, func() func() error {
		return session.client.Delete(name).Wait
	})
}

// dispatchArmed arms the guard for one command line, issues it through the
// write dispatch and waits for its completion. A tripped guard means nothing
// was sent.
func (session *imapSession) dispatchArmed(ctx context.Context, command string, mailbox bool, issue func() func() error) error {
	session.guard.arm(command, mailbox)

	err := session.withBoundedInput(ctx, maxControlResponseBytes, func() error {
		var wait func() error
		if !DispatchWrite(ctx, func() { wait = issue() }) {
			return errorCode(CodeAccessDenied)
		}

		return wait()
	})

	if session.guard.disarm() {
		return errorCode(CodeUnsupported)
	}

	return err
}

// AppendDraft sends exactly one APPEND of message to mailbox with the single
// flag \Draft and no date. The literal stays one byte short until the final
// write, which a remote call submits through its guard, so nothing earlier
// can store a message. The final write begins only while closed is still
// open, checked inside that guard; otherwise it is refused with
// CodeAuthentication. Any failure closes the connection first, so a short
// literal can never be completed by a later line end. It reports whether the
// final write began; only a failure before it is a definite refusal.
func (session *imapSession) AppendDraft(ctx context.Context, mailbox, message string, closed <-chan struct{}) (bool, error) {
	if mailbox == "" || message == "" {
		return false, errorCode(CodeIMAPProtocol)
	}

	final := false
	err := session.withBoundedInput(ctx, maxControlResponseBytes, func() error {
		cmd := session.client.Append(mailbox, int64(len(message)), &imap.AppendOptions{Flags: []imap.Flag{imap.FlagDraft}})
		// Close releases the encoder with a line end, so the connection must
		// already be closed whenever the literal may be short.
		abort := func() {
			_ = session.conn.Close()
			_ = cmd.Close()
		}
		last := len(message) - 1
		if err := writeChunked(cmd, message[:last]); err != nil {
			abort()
			// A tagged NO or BAD before the continuation is a definite refusal.
			if _, tagged := cmd.Wait(); tagged != nil {
				var imapError *imap.Error
				if errors.As(tagged, &imapError) {
					return tagged
				}
			}
			return err
		}

		var finalErr error
		if !DispatchWrite(ctx, func() {
			if !sessionOpen(closed) {
				return
			}
			final = true
			if _, finalErr = io.WriteString(cmd, message[last:]); finalErr == nil {
				finalErr = cmd.Close()
			}
		}) {
			abort()
			return errorCode(CodeAccessDenied)
		}
		if !final {
			abort()
			return errorCode(CodeAuthentication)
		}
		if finalErr != nil {
			abort()
		}

		_, err := cmd.Wait()
		return err
	})

	return final, err
}

// UIDSearchSize decodes the first limit UIDs Bridge lists of messages in the
// selected mailbox whose RFC822.SIZE is exactly size, with LARGER and SMALLER
// keys, and reports more when others match. Gluon answers those keys from stored sizes
// without reading any literal.
func (session *imapSession) UIDSearchSize(ctx context.Context, size int64, limit int) ([]uint32, bool, error) {
	if size == math.MaxInt64 {
		return nil, false, errorCode(CodeBoundsExceeded)
	}

	var data *imap.SearchData
	err := session.withBoundedInput(ctx, maxSearchResponseBytes, func() error {
		var searchErr error
		data, searchErr = session.client.UIDSearch(&imap.SearchCriteria{Larger: size - 1, Smaller: size + 1}, nil).Wait()
		return searchErr
	})
	if err != nil {
		return nil, false, err
	}
	uidSet, ok := data.All.(imap.UIDSet)
	if !ok && data.All != nil {
		return nil, false, errorCode(CodeIMAPProtocol)
	}

	uids := make([]uint32, 0, limit)
	for _, item := range uidSet {
		if item.Start == 0 || item.Stop < item.Start {
			return nil, false, errorCode(CodeIMAPProtocol)
		}
		for uid := item.Start; ; uid++ {
			if slices.Contains(uids, uint32(uid)) {
				return nil, false, errorCode(CodeIMAPProtocol)
			}
			if len(uids) == limit {
				return uids, true, nil
			}
			uids = append(uids, uint32(uid))
			if uid == item.Stop {
				break
			}
		}
	}
	return uids, false, nil
}

// UIDSearchWindow decodes at most limit unique UIDs, which must not exceed the
// window width. Callers pass the width so a dense window is decoded whole and
// result selection happens after the response has been fully consumed.
func (session *imapSession) UIDSearchWindow(ctx context.Context, query SearchQuery, window uidWindow, limit int) ([]uint32, error) {
	if limit < 1 || limit > window.width() {
		return nil, errorCode(CodeBoundsExceeded)
	}

	set := imap.UIDSet{}
	set.AddRange(imap.UID(window.Start), imap.UID(window.End))
	criteria := &imap.SearchCriteria{UID: []imap.UIDSet{set}, Since: query.Since, Before: query.Before, Larger: query.LargerThan, Smaller: query.SmallerThan}
	for _, field := range []imap.SearchCriteriaHeaderField{
		{Key: "FROM", Value: query.Sender},
		{Key: "SUBJECT", Value: query.Subject},
		{Key: "TO", Value: query.To},
		{Key: "CC", Value: query.Cc},
		{Key: "Message-ID", Value: query.messageID},
	} {
		if field.Value != "" {
			criteria.Header = append(criteria.Header, field)
		}
	}
	if query.Text != "" {
		criteria.Body = append(criteria.Body, query.Text)
	}
	if len(query.SenderAny) > 0 {
		var leaves []imap.SearchCriteria
		for _, sender := range query.SenderAny {
			leaves = append(leaves, imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "FROM", Value: sender}}})
		}
		criteria.And(anyOf(leaves))
	}
	if query.ExcludeSubject != "" {
		criteria.Not = append(criteria.Not, imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "SUBJECT", Value: query.ExcludeSubject}}})
	}
	if len(query.linkSeeds) > 0 {
		criteria.And(anyThreadLink(query.linkSeeds))
	}
	if query.Unread {
		criteria.NotFlag = append(criteria.NotFlag, imap.FlagSeen)
	}
	if query.Starred != nil {
		if *query.Starred {
			criteria.Flag = append(criteria.Flag, imap.FlagFlagged)
		} else {
			criteria.NotFlag = append(criteria.NotFlag, imap.FlagFlagged)
		}
	}

	var data *imap.SearchData
	err := session.withBoundedInput(ctx, maxSearchResponseBytes, func() error {
		var searchErr error
		data, searchErr = session.client.UIDSearch(criteria, nil).Wait()
		return searchErr
	})
	if err != nil {
		return nil, err
	}

	return boundedSearchUIDs(data, window, limit)
}

// anyThreadLink matches a message whose Message-ID, In-Reply-To or
// References header contains any seed, as one nested OR.
func anyThreadLink(seeds []string) *imap.SearchCriteria {
	var leaves []imap.SearchCriteria
	for _, seed := range seeds {
		for _, field := range []string{"Message-ID", "In-Reply-To", "References"} {
			leaves = append(leaves, imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: field, Value: seed}}})
		}
	}
	return anyOf(leaves)
}

// anyOf matches a message that matches any of leaves, as one nested OR.
func anyOf(leaves []imap.SearchCriteria) *imap.SearchCriteria {
	criteria := leaves[len(leaves)-1]
	for _, leaf := range slices.Backward(leaves[:len(leaves)-1]) {
		criteria = imap.SearchCriteria{Or: [][2]imap.SearchCriteria{{leaf, criteria}}}
	}
	return &criteria
}

func (session *imapSession) UIDFetchMetadata(ctx context.Context, _ string, uids []uint32, headerLimit int) ([]MessageMetadata, error) {
	if len(uids) == 0 {
		return nil, nil
	}
	if headerLimit < 1 {
		return nil, errorCode(CodeBoundsExceeded)
	}

	set := imap.UIDSet{}
	for _, uid := range uids {
		if uid == 0 {
			return nil, errorCode(CodeIMAPProtocol)
		}
		set.AddNum(imap.UID(uid))
	}
	section := &imap.FetchItemBodySection{Specifier: imap.PartSpecifierHeader, Peek: true}
	options := &imap.FetchOptions{UID: true, Flags: true, RFC822Size: true, BodySection: []*imap.FetchItemBodySection{section}}
	var results []MessageMetadata
	err := session.fetch(ctx, set, options, fetchInputBudget(headerLimit, len(uids)), 0, nil, func(command *imapclient.FetchCommand) error {
		results = nil

		for message := command.Next(); message != nil; message = command.Next() {
			var item MessageMetadata
			bodySections := 0
			uidItems := 0
			flagsItems := 0
			sizeItems := 0
			for data := message.Next(); data != nil; data = message.Next() {
				switch value := data.(type) {
				case imapclient.FetchItemDataUID:
					if uidItems != 0 || value.UID == 0 {
						return errorCode(CodeIMAPProtocol)
					}
					uidItems++
					item.uid = uint32(value.UID)
				case imapclient.FetchItemDataFlags:
					if flagsItems != 0 {
						return errorCode(CodeIMAPProtocol)
					}
					flagsItems++
					item.ReadState = metadataReadState(value.Flags)
					item.labelSyncKeepsFlags = labelSyncKeepsFlags(value.Flags)
				case imapclient.FetchItemDataRFC822Size:
					sizeItems++
					item.Size = value.Size
				case imapclient.FetchItemDataBodySection:
					if value.Literal == nil || value.Section == nil || !value.MatchCommand(section) || bodySections != 0 {
						return errorCode(CodeIMAPProtocol)
					}
					bodySections++
					header, err := readBoundedLiteral(value.Literal, headerLimit)
					if err != nil {
						return err
					}
					parsed, err := mail.ReadMessage(bytes.NewReader(header))
					if err != nil {
						return errorCode(CodeIMAPProtocol)
					}
					applyHeaderMetadata(&item, parsed.Header)
				}
			}
			if uidItems == 1 && sizeItems == 0 && bodySections == 0 {
				return closeFetchWithError(command, errFlagsOnly)
			}
			if uidItems != 1 || bodySections != 1 {
				return errorCode(CodeIMAPProtocol)
			}
			results = append(results, item)
		}
		if err := command.Close(); err != nil {
			return err
		}
		return validateFetchedMetadataUIDs(uids, results)
	})
	return results, err
}

func applyHeaderMetadata(item *MessageMetadata, header mail.Header) {
	item.Subject = header.Get("Subject")
	item.From, item.MetadataTruncated = boundedSender(header)
	item.Date, item.DateSource = headerDate(header)
}

// metadataReadState sees only a present FLAGS item; a missing one stays
// ReadStateUnknown.
func metadataReadState(flags []imap.Flag) ReadState {
	for _, flag := range flags {
		if strings.EqualFold(string(flag), string(imap.FlagSeen)) {
			return ReadStateRead
		}
	}

	return ReadStateUnread
}

// labelSyncKeepsFlags reports whether Bridge's flag reset on a label event
// leaves flags unchanged. Bridge rebuilds a message's flags from Proton, which
// Gluon updates only for \Seen, \Flagged and the forwarded pair, always set
// together, and rebuilds \Answered from reply metadata; \Deleted and \Recent
// are kept per mailbox. A keyword or \Draft may be held only by Gluon and
// would be cleared, and a lone forwarded flag would gain its pair. An
// \Answered stored or removed over IMAP is also held only by Gluon, but looks
// the same as one matching reply metadata, so it is allowed and may be reset.
func labelSyncKeepsFlags(flags []imap.Flag) bool {
	var forwarded, dollarForwarded bool
	for _, flag := range flags {
		switch strings.ToLower(string(flag)) {
		case `\seen`, `\flagged`, `\answered`, `\deleted`, `\recent`:
		case "forwarded":
			forwarded = true
		case "$forwarded":
			dollarForwarded = true
		default:
			return false
		}
	}
	return forwarded == dollarForwarded
}

// boundedSender decodes the single From header into at most maxSenderBytes of
// valid UTF-8. Missing, repeated, malformed or control-bearing values are
// omitted rather than reported, so decoder text and errors never escape.
// Charset decoders replace bytes invalid for the declared charset with
// U+FFFD instead of failing, so any replacement character marks a lossy
// decode and the sender is omitted.
func boundedSender(header mail.Header) (string, bool) {
	values := header["From"]
	if len(values) != 1 {
		return "", false
	}

	// The raw value is already bounded by the header literal limit; it is
	// decoded whole so the cap never splits an encoded word.
	raw := values[0]
	if !utf8.ValidString(raw) || !validSenderEncodedWords(raw) {
		return "", false
	}

	decoder := mime.WordDecoder{CharsetReader: charset.NewReaderLabel}
	decoded, err := decoder.DecodeHeader(raw)
	if err != nil || !utf8.ValidString(decoded) || strings.ContainsFunc(decoded, unicode.IsControl) || strings.Contains(decoded, "=?") || strings.ContainsRune(decoded, utf8.RuneError) {
		return "", false
	}

	return truncateUTF8(strings.TrimSpace(decoded), maxSenderBytes)
}

// validSenderEncodedWords requires every "=?" in the sender to open a
// complete RFC 2047 word with a charset, a B or Q encoding and a well-formed
// payload. The standard decoder passes unterminated words, unknown encodings
// and bad Q escapes through verbatim, so those shapes are refused here.
func validSenderEncodedWords(value string) bool {
	for {
		start := strings.Index(value, "=?")
		if start < 0 {
			return true
		}

		// The charset and encoding are located by position so a Q payload that
		// opens with "=" is not mistaken for the closing "?=".
		value = value[start+2:]
		charsetEnd := strings.IndexByte(value, '?')
		if charsetEnd < 1 || len(value) < charsetEnd+3 || value[charsetEnd+2] != '?' {
			return false
		}

		encoding := value[charsetEnd+1 : charsetEnd+2]
		value = value[charsetEnd+3:]
		end := strings.Index(value, "?=")
		if end < 1 {
			return false
		}

		payload := value[:end]
		value = value[end+2:]
		if strings.Contains(payload, "?") || strings.ContainsFunc(payload, unicode.IsSpace) {
			return false
		}

		switch {
		case strings.EqualFold(encoding, "b"):
			if _, err := base64.StdEncoding.DecodeString(payload); err != nil {
				return false
			}
		case strings.EqualFold(encoding, "q"):
			if !validQEscapes(payload) {
				return false
			}
		default:
			return false
		}
	}
}

func validQEscapes(text string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] != '=' {
			continue
		}
		if index+2 >= len(text) {
			return false
		}
		if _, err := hex.DecodeString(text[index+1 : index+3]); err != nil {
			return false
		}
		index += 2
	}

	return true
}

// headerDate parses the single Date header into RFC3339 UTC. It never falls
// back to another clock: an absent, repeated or invalid Date is unknown.
func headerDate(header mail.Header) (string, DateSource) {
	values := header["Date"]
	if len(values) != 1 {
		return "", DateSourceUnknown
	}

	value, ok := numericDateZone(values[0])
	if !ok {
		return "", DateSourceUnknown
	}

	// net/mail expects spaces at some RFC 5322 folding whitespace positions.
	// Normalize tabs for timestamp parsing and retain the declared header.
	parsed, err := mail.ParseDate(strings.ReplaceAll(value, "\t", " "))
	if err != nil || parsed.UTC().Year() < 1 || parsed.UTC().Year() > 9999 {
		return "", DateSourceUnknown
	}

	return parsed.UTC().Format(time.RFC3339), DateSourceHeader
}

// rfc5322NamedZones are the obsolete zone names RFC 5322 section 4.3 defines,
// with their offsets in seconds. UTC is accepted as a common synonym of UT.
var rfc5322NamedZones = map[string]int{
	"UT": 0, "UTC": 0, "GMT": 0,
	"EST": -5 * 3600, "EDT": -4 * 3600,
	"CST": -6 * 3600, "CDT": -5 * 3600,
	"MST": -7 * 3600, "MDT": -6 * 3600,
	"PST": -8 * 3600, "PDT": -7 * 3600,
}

// numericDateZone rewrites a trailing RFC 5322 named zone as its numeric
// offset. Go's date parser otherwise gives an unrecognised abbreviation a zero
// offset, or the host's offset when it matches the local zone. Dates that
// already carry a numeric offset pass through; any other named zone, including
// military letters whose meaning RFC 5322 leaves unknown, is refused. Only the
// zone token is replaced, and anything after the zone must be whitespace or
// comments, because the parser ignores unconsumed trailing text.
func numericDateZone(value string) (string, bool) {
	uncommented := value
	if index := strings.IndexByte(uncommented, '('); index >= 0 {
		uncommented = uncommented[:index]
	}
	if index := strings.IndexAny(uncommented, "+-"); index >= 0 && len(uncommented) >= index+5 {
		return value, onlyCFWS(value[index+5:])
	}

	zoneEnd := len(strings.TrimRight(uncommented, " \t\r\n"))
	zoneStart := strings.LastIndexAny(uncommented[:zoneEnd], " \t\r\n") + 1
	if zoneStart == 0 {
		return "", false
	}

	offset, known := rfc5322NamedZones[strings.ToUpper(uncommented[zoneStart:zoneEnd])]
	if !known || !onlyCFWS(value[zoneEnd:]) {
		return "", false
	}

	sign := "+"
	if offset < 0 {
		sign = "-"
		offset = -offset
	}

	return value[:zoneStart] + fmt.Sprintf("%s%02d%02d", sign, offset/3600, offset%3600/60) + value[zoneEnd:], true
}

// onlyCFWS reports whether s holds nothing but folding whitespace and
// balanced, possibly nested RFC 5322 comments.
func onlyCFWS(s string) bool {
	depth := 0
	for index := 0; index < len(s); index++ {
		switch char := s[index]; {
		case depth > 0 && char == '\\':
			index++
		case char == '(':
			depth++
		case char == ')':
			if depth == 0 {
				return false
			}
			depth--
		case depth > 0, char == ' ', char == '\t', char == '\r', char == '\n':
		default:
			return false
		}
	}

	return depth == 0
}

func validateFetchedMetadataUIDs(requested []uint32, results []MessageMetadata) error {
	if len(results) != len(requested) {
		return errorCode(CodeIMAPProtocol)
	}

	remaining := make(map[uint32]struct{}, len(requested))
	for _, uid := range requested {
		if uid == 0 {
			return errorCode(CodeIMAPProtocol)
		}
		if _, exists := remaining[uid]; exists {
			return errorCode(CodeIMAPProtocol)
		}
		remaining[uid] = struct{}{}
	}
	for _, result := range results {
		if _, exists := remaining[result.uid]; !exists {
			return errorCode(CodeIMAPProtocol)
		}
		delete(remaining, result.uid)
	}

	return nil
}

// UIDFetchFlags sends one UID FETCH of uids for UID and FLAGS only, so no
// header or body is requested, under a fetchResponseOverheadBytes budget per
// UID. go-imap claims for the command only the first row of each requested
// UID; any other row is unilateral data that discardFetch drops. Each claimed
// row must carry exactly one UID and one FLAGS item and nothing else: an
// empty list is an observed state, while an omitted one fails the read rather
// than reading as unflagged. A UID the reply leaves out is absent from the
// map.
func (session *imapSession) UIDFetchFlags(ctx context.Context, uids []uint32) (map[uint32]FlagState, error) {
	set := imap.UIDSet{}
	for _, uid := range uids {
		set.AddNum(imap.UID(uid))
	}

	options := &imap.FetchOptions{UID: true, Flags: true}
	var observed map[uint32]FlagState
	err := session.fetch(ctx, set, options, fetchInputBudget(0, len(uids)), 0, nil, func(command *imapclient.FetchCommand) error {
		observed = make(map[uint32]FlagState, len(uids))
		for message := command.Next(); message != nil; message = command.Next() {
			var uid uint32
			var flags FlagState
			uidItems, flagsItems := 0, 0
			for data := message.Next(); data != nil; data = message.Next() {
				switch value := data.(type) {
				case imapclient.FetchItemDataUID:
					uidItems++
					uid = uint32(value.UID)
				case imapclient.FetchItemDataFlags:
					flagsItems++
					for _, flag := range value.Flags {
						flags.Seen = flags.Seen || strings.EqualFold(string(flag), string(imap.FlagSeen))
						flags.Flagged = flags.Flagged || strings.EqualFold(string(flag), string(imap.FlagFlagged))
					}
				default:
					return errorCode(CodeIMAPProtocol)
				}
			}
			if uidItems != 1 || flagsItems != 1 {
				return errorCode(CodeIMAPProtocol)
			}
			observed[uid] = flags
		}
		return command.Close()
	})
	if err != nil {
		return nil, err
	}

	return observed, nil
}

// UIDFetchBody reads at most limit bytes of one body part section with a
// BODY.PEEK partial fetch. A literal longer than limit is refused.
func (session *imapSession) UIDFetchBody(ctx context.Context, uid uint32, part []int, limit int) ([]byte, error) {
	if len(part) == 0 || limit < 1 {
		return nil, errorCode(CodeBoundsExceeded)
	}

	section := &imap.FetchItemBodySection{Part: part, Peek: true, Partial: &imap.SectionPartial{Offset: 0, Size: int64(limit)}}
	return session.fetchSection(ctx, uid, section, limit, 0, nil)
}

// fetchBeyond reports whether the whole message at uid in the selected
// mailbox is longer than size octets, by one BODY.PEEK[] partial of the one
// octet just past them, which is empty for a message no longer.
func (session *imapSession) fetchBeyond(ctx context.Context, uid uint32, size int, budget *sectionBudget) (bool, error) {
	if size < 0 {
		return false, errorCode(CodeBoundsExceeded)
	}

	section := &imap.FetchItemBodySection{Peek: true, Partial: &imap.SectionPartial{Offset: int64(size), Size: 1}}
	octet, err := session.fetchSection(ctx, uid, section, 1, 0, budget)
	return len(octet) != 0, err
}

// sectionBudget is the section octets one call may still read
// over all its FETCH attempts and reconnects. While a section is fetched, the
// transport charges it the section content of every read before go-imap
// parses it: the quoted or literal value of each BODY[...] or BINARY[...],
// a drained reply's included, but no other string and not the response
// framing around it.
type sectionBudget struct {
	mu        sync.Mutex
	remaining int
	size      int
	exceeded  bool
}

// declare records the maximum octets of the section about to be fetched.
func (budget *sectionBudget) declare(size int) {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	budget.size = size
}

// admits reports whether the budget has room for the required octets of a
// FETCH and has not already refused a read.
func (budget *sectionBudget) admits(size int) bool {
	budget.mu.Lock()
	defer budget.mu.Unlock()

	return !budget.exceeded && size <= budget.remaining
}

// charge takes count octets just read and reports whether the budget held
// them. A refused charge spends the budget.
func (budget *sectionBudget) charge(count int) bool {
	budget.mu.Lock()
	defer budget.mu.Unlock()

	if budget.exceeded || count > budget.remaining {
		budget.remaining, budget.exceeded = 0, true
		return false
	}
	budget.remaining -= count
	return true
}

// fits reports whether a section reply of size octets is no longer than
// declared. A longer one spends the budget, refusing the save.
func (budget *sectionBudget) fits(size int64) bool {
	budget.mu.Lock()
	defer budget.mu.Unlock()

	if budget.exceeded || size > int64(budget.size) {
		budget.remaining, budget.exceeded = 0, true
		return false
	}
	return true
}

// left is how many section octets the budget still holds.
func (budget *sectionBudget) left() int {
	budget.mu.Lock()
	defer budget.mu.Unlock()

	return budget.remaining
}

func (budget *sectionBudget) spent() bool {
	budget.mu.Lock()
	defer budget.mu.Unlock()

	return budget.exceeded
}

// fetchExactBody reads one body section declared at size octets, which
// may be zero. Its BODY.PEEK partial asks for one octet more, so a section
// longer than declared answers with a longer literal, which is refused by its
// announced length before any of it is read. Every section octet read until
// it returns is charged to budget first, and no FETCH is sent unless budget
// can still hold the whole section. A reply displaced by a flags-only update
// that is longer than declared refuses the read.
func (session *imapSession) fetchExactBody(ctx context.Context, uid uint32, part []int, size int, budget *sectionBudget) ([]byte, error) {
	if len(part) == 0 || size < 0 || budget == nil {
		return nil, errorCode(CodeBoundsExceeded)
	}

	section := &imap.FetchItemBodySection{Part: part, Peek: true, Partial: &imap.SectionPartial{Offset: 0, Size: int64(size) + 1}}
	return session.fetchSection(ctx, uid, section, size, size, budget)
}

// discardFetch drains a FETCH response no command claimed, such as a section
// displaced by a flags-only update for the same UID. While a budgeted
// section is read, a section reply longer than its limit spends the budget and
// closes the transport; a literal one is refused before any of it is read.
func (session *imapSession) discardFetch(message *imapclient.FetchMessageData) {
	budget := session.budget.section()
	for item := message.Next(); item != nil; item = message.Next() {
		var literal imap.LiteralReader
		switch value := item.(type) {
		case imapclient.FetchItemDataBodySection:
			literal = value.Literal
		case imapclient.FetchItemDataBinarySection:
			literal = value.Literal
		}
		if literal != nil && budget != nil && !budget.fits(literal.Size()) {
			_ = session.conn.Close()
		}
	}
}

// The root uses HEADER. Numbered MIME sections contain only the entity header,
// including for multipart containers. Fetch a complete, size-checked literal.
func (session *imapSession) fetchMIMEHeader(ctx context.Context, uid uint32, part []int, limit int, budget *sectionBudget) ([]byte, error) {
	if limit < 1 {
		return nil, errorCode(CodeBoundsExceeded)
	}

	specifier := imap.PartSpecifierMIME
	if len(part) == 0 {
		specifier = imap.PartSpecifierHeader
	}

	section := &imap.FetchItemBodySection{Part: part, Specifier: specifier, Peek: true}
	return session.fetchSection(ctx, uid, section, limit, 1, budget)
}

// fetchHeaderPrefix reads at most limit+1 octets of the root header with one
// BODY.PEEK[HEADER] partial, so a longer header arrives cut, one octet past
// limit, rather than failing the read.
func (session *imapSession) fetchHeaderPrefix(ctx context.Context, uid uint32, limit int) ([]byte, error) {
	if limit < 1 {
		return nil, errorCode(CodeBoundsExceeded)
	}

	section := &imap.FetchItemBodySection{Specifier: imap.PartSpecifierHeader, Peek: true, Partial: &imap.SectionPartial{Offset: 0, Size: int64(limit) + 1}}
	return session.fetchSection(ctx, uid, section, limit+1, 1, nil)
}

// fetchSection reads one section literal of at most limit octets. With a
// budget, the transport charges every section octet, each FETCH is sent only
// while the budget admits the required octets, and a spent budget reports
// CodeBoundsExceeded over other errors.
func (session *imapSession) fetchSection(ctx context.Context, uid uint32, section *imap.FetchItemBodySection, limit, required int, budget *sectionBudget) ([]byte, error) {
	if uid == 0 || limit < 0 {
		return nil, errorCode(CodeBoundsExceeded)
	}

	var admit func() error
	if budget != nil {
		budget.declare(limit)
		session.budget.setSection(budget)
		defer session.budget.setSection(nil)
		admit = func() error {
			if !budget.admits(required) {
				return errPreflightBounds
			}
			return nil
		}
	}
	options := &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{section}}
	var body []byte
	err := session.fetch(ctx, imap.UIDSetNum(imap.UID(uid)), options, fetchInputBudget(limit, 1), 0, admit, func(command *imapclient.FetchCommand) error {
		message := command.Next()
		if message == nil {
			return closeFetchWithError(command, errorCode(CodeIMAPProtocol))
		}
		bodySections := 0
		uidItems := 0
		for data := message.Next(); data != nil; data = message.Next() {
			switch value := data.(type) {
			case imapclient.FetchItemDataUID:
				if uidItems != 0 || uint32(value.UID) != uid {
					return errorCode(CodeIMAPProtocol)
				}
				uidItems++
			case imapclient.FetchItemDataBodySection:
				if value.Literal == nil || value.Section == nil || !value.MatchCommand(section) || bodySections != 0 {
					return errorCode(CodeIMAPProtocol)
				}
				bodySections++
				result, err := readBoundedLiteral(value.Literal, limit)
				if err != nil {
					return err
				}
				body = result
			}
		}
		if uidItems == 1 && bodySections == 0 {
			return closeFetchWithError(command, errFlagsOnly)
		}
		if command.Next() != nil || body == nil || bodySections != 1 || uidItems != 1 {
			return errorCode(CodeIMAPProtocol)
		}
		return command.Close()
	})
	if err != nil && budget != nil && budget.spent() {
		return nil, errorCode(CodeBoundsExceeded)
	}
	return body, err
}

// UIDFetchHeaders reads exactly one UID's FLAGS, RFC822.SIZE and
// BODY.PEEK[HEADER] in one FETCH. The response must carry the requested UID
// and header section exactly once, and the header literal must fit the limit
// and end at the header terminator; any other shape is refused, aborting the
// transport when the response framing was left unconsumed.
func (session *imapSession) UIDFetchHeaders(ctx context.Context, uid uint32, headerLimit int) (MessageHeaders, error) {
	if uid == 0 || headerLimit < 1 {
		return MessageHeaders{}, errorCode(CodeBoundsExceeded)
	}

	section := &imap.FetchItemBodySection{Specifier: imap.PartSpecifierHeader, Peek: true}
	options := &imap.FetchOptions{UID: true, Flags: true, RFC822Size: true, BodySection: []*imap.FetchItemBodySection{section}}
	var item MessageMetadata
	var header []byte
	err := session.fetch(ctx, imap.UIDSetNum(imap.UID(uid)), options, fetchInputBudget(headerLimit, 1), 0, nil, func(command *imapclient.FetchCommand) error {
		item = MessageMetadata{}

		message := command.Next()
		if message == nil {
			return closeFetchWithError(command, errorCode(CodeIMAPProtocol))
		}

		uidItems := 0
		flagsItems := 0
		sizeItems := 0
		bodySections := 0
		for data := message.Next(); data != nil; data = message.Next() {
			switch value := data.(type) {
			case imapclient.FetchItemDataUID:
				if uidItems != 0 || uint32(value.UID) != uid {
					return errorCode(CodeIMAPProtocol)
				}
				uidItems++
			case imapclient.FetchItemDataFlags:
				if flagsItems != 0 {
					return errorCode(CodeIMAPProtocol)
				}
				flagsItems++
				item.ReadState = metadataReadState(value.Flags)
			case imapclient.FetchItemDataRFC822Size:
				sizeItems++
				item.Size = value.Size
			case imapclient.FetchItemDataBodySection:
				if value.Literal == nil || value.Section == nil || !value.MatchCommand(section) || bodySections != 0 {
					return errorCode(CodeIMAPProtocol)
				}
				bodySections++
				result, err := readBoundedLiteral(value.Literal, headerLimit)
				if err != nil {
					return err
				}
				header = result
			}
		}
		if uidItems == 1 && sizeItems == 0 && bodySections == 0 {
			return closeFetchWithError(command, errFlagsOnly)
		}
		if command.Next() != nil || uidItems != 1 || bodySections != 1 {
			return errorCode(CodeIMAPProtocol)
		}

		return command.Close()
	})
	if err != nil {
		return MessageHeaders{}, err
	}

	item.uid = uid
	return selectedHeaderRecord(item, header, headerLimit)
}

// selectedHeaderRecord normalizes a complete header literal with the same
// bounded canonical rules as message normalization. A literal whose first
// blank line is missing or is followed by more data is not a whole header
// block and is never treated as one. The count limit applies before parsing,
// so omitted fields cannot make the retained fields unavailable. The four
// threading fields are recovered from fixed slots of the same block instead,
// so a late Subject or reply link survives generic count omission. Cc is
// display text from the count-bounded block only.
func selectedHeaderRecord(item MessageMetadata, header []byte, headerLimit int) (MessageHeaders, error) {
	if headerTerminatorEnd(header) != len(header) {
		return MessageHeaders{}, errorCode(CodeIMAPProtocol)
	}

	limits := normalizedLimits(NormalizeLimits{MaxHeaderBytes: headerLimit})
	bounded, countTruncated := boundedHeaderCount(header, limits.MaxHeaderCount)
	parsed, err := mail.ReadMessage(bytes.NewReader(bounded))
	if err != nil {
		return MessageHeaders{}, errorCode(CodeIMAPProtocol)
	}
	threadBlock := threadFieldBlock(header)
	threadParsed, err := mail.ReadMessage(bytes.NewReader(threadBlock))
	if err != nil {
		return MessageHeaders{}, errorCode(CodeIMAPProtocol)
	}
	applyHeaderMetadata(&item, parsed.Header)
	item.Subject = threadParsed.Header.Get("Subject")

	headers, truncation, err := canonicalHeaders(parsed.Header, bounded, limits)
	if err != nil {
		return MessageHeaders{}, err
	}

	threadHeaders, threadTruncation, err := canonicalHeaders(threadParsed.Header, threadBlock, limits)
	if err != nil {
		return MessageHeaders{}, err
	}

	headers.Subject = threadHeaders.Subject
	headers.MessageID = threadHeaders.MessageID
	headers.InReplyTo = threadHeaders.InReplyTo
	headers.References = threadHeaders.References
	truncation.Headers = truncation.Headers || threadTruncation.Headers
	truncation.References = truncation.References || threadTruncation.References
	truncation.HeaderCount = countTruncated

	var ccTruncated bool
	headers.Cc, ccTruncated = selectedCc(parsed.Header, limits.MaxHeaderBytes)

	return MessageHeaders{Metadata: item, Headers: headers, Truncation: truncation, ccTruncated: ccTruncated}, nil
}

// headerTerminatorEnd returns the offset just past the first blank line, the
// same line net/mail treats as the header/body separator, or -1 without one.
func headerTerminatorEnd(header []byte) int {
	for lineStart := 0; lineStart < len(header); {
		lineLength := bytes.IndexByte(header[lineStart:], '\n')
		if lineLength < 0 {
			return -1
		}

		lineEnd := lineStart + lineLength
		if len(bytes.TrimSuffix(header[lineStart:lineEnd], []byte{'\r'})) == 0 {
			return lineEnd + 1
		}

		lineStart = lineEnd + 1
	}

	return -1
}

// go-imap keeps one FETCH per requested UID, so an unsolicited flag update
// arriving first displaces the requested data. This sentinel survives mapIMAPError
// and reports CodeIMAPProtocol if the retry also gets a flags-only reply.
var errFlagsOnly = &Error{Code: CodeIMAPProtocol}

// Draining the FETCH gives a tagged command error precedence over the response-shape error.
func closeFetchWithError(command *imapclient.FetchCommand, responseErr error) error {
	if err := command.Close(); err != nil {
		return err
	}

	return responseErr
}

// A flags-only reply has already been drained. Retry it once with a fresh
// budget. A set admit must allow each attempt before it is sent; its error is
// returned as is. A positive response caps each response of the command as
// well as limit caps them all. For other errors close the transport before
// draining unread literals.
func (session *imapSession) fetch(ctx context.Context, uids imap.UIDSet, options *imap.FetchOptions, limit, response int, admit func() error, read func(*imapclient.FetchCommand) error) error {
	var err error
	for range 2 {
		if admit != nil {
			if err := admit(); err != nil {
				return err
			}
		}
		err = session.withBoundedResponses(ctx, limit, response, func() error {
			command := session.client.Fetch(uids, options)
			err := read(command)
			if err != nil && err != errFlagsOnly {
				_ = session.conn.Close()
				_ = command.Close()
			}

			return err
		})
		if err != errFlagsOnly {
			break
		}
	}

	return err
}

// bodyStructure is go-imap's decoded BODYSTRUCTURE, named here so the
// projection never imports go-imap itself.
type bodyStructure = imap.BodyStructure

// singlePartStructure is one leaf of a bodyStructure, named for the same
// reason.
type singlePartStructure = imap.BodyStructureSinglePart

// multiPartStructure is one multipart container of a bodyStructure, named
// for the same reason.
type multiPartStructure = imap.BodyStructureMultiPart

// fetchUIDStructure sends one UID FETCH of uid for UID and extended
// BODYSTRUCTURE. The response must carry that UID and one extended structure,
// and may carry FLAGS.
func (session *imapSession) fetchUIDStructure(ctx context.Context, uid uint32) (bodyStructure, error) {
	options := &imap.FetchOptions{UID: true, BodyStructure: &imap.FetchItemBodyStructure{Extended: true}}
	var structure imap.BodyStructure
	err := session.fetch(ctx, imap.UIDSetNum(imap.UID(uid)), options, maxStructureResponseBytes, 0, nil, func(command *imapclient.FetchCommand) error {
		message := command.Next()
		if message == nil {
			return closeFetchWithError(command, errorCode(CodeIMAPProtocol))
		}

		uidItems := 0
		flagsItems := 0
		for data := message.Next(); data != nil; data = message.Next() {
			switch value := data.(type) {
			case imapclient.FetchItemDataUID:
				if uidItems != 0 || uint32(value.UID) != uid {
					return errorCode(CodeIMAPProtocol)
				}
				uidItems++
			case imapclient.FetchItemDataFlags:
				if flagsItems != 0 {
					return errorCode(CodeIMAPProtocol)
				}
				flagsItems++
			case imapclient.FetchItemDataBodyStructure:
				if structure != nil || !value.IsExtended || value.BodyStructure == nil {
					return errorCode(CodeIMAPProtocol)
				}
				structure = value.BodyStructure
			default:
				return errorCode(CodeIMAPProtocol)
			}
		}
		if uidItems == 1 && structure == nil {
			return closeFetchWithError(command, errFlagsOnly)
		}
		if command.Next() != nil || uidItems != 1 || structure == nil {
			return errorCode(CodeIMAPProtocol)
		}

		return command.Close()
	})
	if err != nil {
		return nil, err
	}

	return structure, nil
}

// fetchUIDStructures sends one UID FETCH of up to maxStructureBatch uids
// for UID and extended BODYSTRUCTURE. Each response, literals included, is
// held to maxStructureResponseBytes, as fetchUIDStructure holds its whole
// command, and the command to that per UID. go-imap gives the command only
// the first response for each requested UID, in any order. Each must carry
// one UID and one extended structure and may carry FLAGS, every UID must be
// answered, and no other structure may arrive, or no structure is returned.
// A flags-only answer is retried once.
func (session *imapSession) fetchUIDStructures(ctx context.Context, uids []uint32) (map[uint32]bodyStructure, error) {
	if len(uids) == 0 || len(uids) > maxStructureBatch {
		return nil, errorCode(CodeBoundsExceeded)
	}
	set := imap.UIDSet{}
	for _, uid := range uids {
		if uid == 0 {
			return nil, errorCode(CodeIMAPProtocol)
		}
		set.AddNum(imap.UID(uid))
	}

	options := &imap.FetchOptions{UID: true, BodyStructure: &imap.FetchItemBodyStructure{Extended: true}}
	var structures map[uint32]bodyStructure
	err := session.fetch(ctx, set, options, len(uids)*maxStructureResponseBytes, maxStructureResponseBytes, nil, func(command *imapclient.FetchCommand) error {
		structures = make(map[uint32]bodyStructure, len(uids))
		flagsOnly := false
		for message := command.Next(); message != nil; message = command.Next() {
			var uid uint32
			var structure bodyStructure
			uidItems, flagsItems := 0, 0
			for data := message.Next(); data != nil; data = message.Next() {
				switch value := data.(type) {
				case imapclient.FetchItemDataUID:
					if uidItems != 0 {
						return errorCode(CodeIMAPProtocol)
					}
					uidItems++
					uid = uint32(value.UID)
				case imapclient.FetchItemDataFlags:
					if flagsItems != 0 {
						return errorCode(CodeIMAPProtocol)
					}
					flagsItems++
				case imapclient.FetchItemDataBodyStructure:
					if structure != nil || !value.IsExtended || value.BodyStructure == nil {
						return errorCode(CodeIMAPProtocol)
					}
					structure = value.BodyStructure
				default:
					return errorCode(CodeIMAPProtocol)
				}
			}
			if _, answered := structures[uid]; uidItems != 1 || answered || !slices.Contains(uids, uid) {
				return errorCode(CodeIMAPProtocol)
			}
			if structure == nil {
				flagsOnly = true
				continue
			}
			structures[uid] = structure
		}
		if err := command.Close(); err != nil {
			return err
		}
		if flagsOnly {
			return errFlagsOnly
		}
		// One structure on the wire per UID, all claimed, rules out one
		// go-imap passed over, such as a second response for a UID.
		if len(structures) != len(uids) || session.budget.structures() != len(uids) {
			return errorCode(CodeIMAPProtocol)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return structures, nil
}

func (session *imapSession) Logout(ctx context.Context) error {
	if session == nil || session.client == nil {
		return nil
	}
	defer session.client.Close()

	return session.withContext(ctx, func() error {
		return session.client.Logout().Wait()
	})
}

func (session *imapSession) Abort() error {
	if session == nil || session.client == nil {
		return nil
	}
	if session.conn != nil {
		// A FETCH literal can be intentionally left unread after a bound check.
		// imapclient.Client.Close waits for its response reader, which in turn
		// waits for that literal consumer. Closing the transport is the bounded
		// abort path: it releases the reader without trying to drain attacker-
		// controlled payload bytes.
		return session.conn.Close()
	}

	return session.client.Close()
}

func (session *imapSession) withContext(ctx context.Context, operation func() error) error {
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		session.conn.setLimit(deadline)
	}
	stop := closeOnContext(ctx, session.conn)
	defer func() {
		stop()
		session.conn.setLimit(time.Time{})
	}()

	return mapIMAPError(ctx, operation())
}

func (session *imapSession) withBoundedInput(ctx context.Context, limit int, operation func() error) error {
	return session.withBoundedResponses(ctx, limit, 0, operation)
}

// withBoundedResponses also caps each response at response octets when it
// is positive.
func (session *imapSession) withBoundedResponses(ctx context.Context, limit, response int, operation func() error) error {
	return session.withContext(ctx, func() error {
		session.budget.begin(limit, response)
		err := operation()
		if session.budget.end() {
			return errorCode(CodeBoundsExceeded)
		}

		return err
	})
}

func fetchInputBudget(literalLimit, messageCount int) int {
	return messageCount * (literalLimit + fetchResponseOverheadBytes)
}

func boundedSearchUIDs(data *imap.SearchData, window uidWindow, limit int) ([]uint32, error) {
	uidSet, ok := data.All.(imap.UIDSet)
	if !ok && data.All != nil {
		return nil, errorCode(CodeIMAPProtocol)
	}

	results := make([]uint32, 0, limit)
	seen := make(map[uint32]struct{}, limit)
	for _, item := range uidSet {
		if item.Start == 0 || item.Stop == 0 {
			return nil, errorCode(CodeIMAPProtocol)
		}
		if uint32(item.Start) < window.Start || uint32(item.Stop) > window.End {
			return nil, errorCode(CodeBoundsExceeded)
		}

		count := uint64(item.Stop) - uint64(item.Start) + 1
		if count > uint64(limit-len(results)) {
			return nil, errorCode(CodeBoundsExceeded)
		}
		for uid := item.Start; ; uid++ {
			if _, duplicate := seen[uint32(uid)]; duplicate {
				return nil, errorCode(CodeIMAPProtocol)
			}
			seen[uint32(uid)] = struct{}{}
			results = append(results, uint32(uid))
			if uid == item.Stop {
				break
			}
		}
	}

	return results, nil
}

func readBoundedLiteral(literal imap.LiteralReader, limit int) ([]byte, error) {
	if literal.Size() > int64(limit) {
		return nil, errorCode(CodeBoundsExceeded)
	}
	result := make([]byte, literal.Size())
	if _, err := io.ReadFull(literal, result); err != nil {
		return nil, err
	}
	return result, nil
}

type authenticationFailure struct {
	err error
}

func (failure authenticationFailure) Error() string {
	return failure.err.Error()
}

func (failure authenticationFailure) Unwrap() error {
	return failure.err
}

func mapIMAPError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx != nil {
		if contextError := ctx.Err(); contextError != nil {
			if errors.Is(contextError, context.Canceled) {
				return errorCode(CodeOperationCanceled)
			}
			return errorCode(CodeCommandTimedOut)
		}
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return errorCode(CodeCommandTimedOut)
		}
	}
	var bridgeError *Error
	if errors.As(err, &bridgeError) {
		return bridgeError
	}
	var authenticationError authenticationFailure
	if errors.As(err, &authenticationError) {
		return errorCode(CodeAuthentication)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return errorCode(CodeBridgeUnreachable)
	}
	var netOperationError *net.OpError
	if errors.As(err, &netOperationError) {
		return errorCode(CodeBridgeUnreachable)
	}
	var imapError *imap.Error
	if errors.As(err, &imapError) {
		return errorCode(CodeIMAPCommand)
	}
	return errorCode(CodeIMAPProtocol)
}

// syntheticGreetingConn serves one locally generated greeting before it reads
// the established TLS connection. It is used only after Dial consumed the
// server greeting during STARTTLS; no server bytes are fabricated or replayed.
type syntheticGreetingConn struct {
	net.Conn
	greeting []byte
}

func (connection *syntheticGreetingConn) Read(buffer []byte) (int, error) {
	if len(connection.greeting) > 0 {
		count := copy(buffer, connection.greeting)
		connection.greeting = connection.greeting[count:]
		return count, nil
	}
	return connection.Conn.Read(buffer)
}

// readBudgetConn bounds the octets go-imap reads: limit per command, the idle
// limit between commands, when set also response per response, and while a
// budgeted section is fetched, also that section's budget: no read can
// return section content past it, and each read's section content is
// charged before go-imap sees it.
type readBudgetConn struct {
	net.Conn
	mu        sync.Mutex
	idleLimit int
	remaining int
	response  int
	exceeded  bool
	attached  *sectionBudget
	scanner   sectionScanner
	// read is closed and replaced after each read, and failed keeps the
	// first read error, so awaitReplied wakes for each.
	read   chan struct{}
	failed error
}

func newReadBudgetConn(connection net.Conn, idleLimit int) *readBudgetConn {
	return &readBudgetConn{
		Conn:      connection,
		idleLimit: idleLimit,
		remaining: idleLimit,
		read:      make(chan struct{}),
	}
}

func (connection *readBudgetConn) begin(limit, response int) {
	connection.mu.Lock()
	defer connection.mu.Unlock()

	connection.remaining = limit
	connection.response = response
	connection.exceeded = false
	connection.scanner.structures = 0
}

// structures is how many structure items of FETCH responses were read since
// begin.
func (connection *readBudgetConn) structures() int {
	connection.mu.Lock()
	defer connection.mu.Unlock()
	return connection.scanner.structures
}

func (connection *readBudgetConn) end() bool {
	connection.mu.Lock()
	defer connection.mu.Unlock()

	exceeded := connection.exceeded
	connection.remaining = connection.idleLimit
	connection.response = 0
	connection.exceeded = false
	return exceeded
}

// replied reports whether the last whole tagged line read from Bridge
// carried tag, so that command's tagged reply was read to its line feed.
func (connection *readBudgetConn) replied(tag string) bool {
	connection.mu.Lock()
	defer connection.mu.Unlock()

	return tag != "" && string(connection.scanner.replied) == tag
}

// awaitReplied waits until the tagged line carrying tag was read to its line
// feed, which go-imap reads only after it completes the command, and fails
// once a read fails or ctx ends first.
func (connection *readBudgetConn) awaitReplied(ctx context.Context, tag string) error {
	for {
		connection.mu.Lock()
		replied := tag != "" && string(connection.scanner.replied) == tag
		failed, read := connection.failed, connection.read
		connection.mu.Unlock()
		switch {
		case replied:
			return nil
		case failed != nil:
			return failed
		}

		select {
		case <-read:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// signal wakes awaitReplied after a read, keeping its first error. The
// caller holds mu.
func (connection *readBudgetConn) signal(err error) {
	if connection.failed == nil {
		connection.failed = err
	}
	close(connection.read)
	connection.read = make(chan struct{})
}

// setSection charges every read to budget until it is cleared with nil,
// including a read already in flight when it is set.
func (connection *readBudgetConn) setSection(budget *sectionBudget) {
	connection.mu.Lock()
	defer connection.mu.Unlock()
	connection.attached = budget
}

func (connection *readBudgetConn) section() *sectionBudget {
	connection.mu.Lock()
	defer connection.mu.Unlock()
	return connection.attached
}

// Read sizes each read so it can carry no more section content than the
// attached section budget still holds, and refuses one that could carry
// none while the next octet may be content, so the transport never returns
// an octet past the budget. A quoted section that fills the budget is
// refused there, since its closing quote cannot be told from an octet past
// the budget without reading it. Once the scanner breaks, every read spends
// and refuses the attached budget. Under a response cap no read goes past
// the current response's room, and a literal announced past that room is
// refused before go-imap reads its header.
func (connection *readBudgetConn) Read(buffer []byte) (int, error) {
	connection.mu.Lock()
	limit := connection.remaining
	if connection.response > 0 {
		limit = min(limit, connection.response-connection.scanner.responseOctets())
	}
	if section := connection.attached; section != nil {
		room := 0
		if !section.spent() && !connection.scanner.broken {
			room = connection.scanner.room(section.left())
		}
		if room == 0 {
			section.charge(section.left() + 1)
		}
		limit = min(limit, room)
	}
	if limit <= 0 {
		connection.exceeded = true
		connection.signal(errIMAPInputLimit)
		connection.mu.Unlock()
		return 0, errIMAPInputLimit
	}
	if len(buffer) > limit {
		buffer = buffer[:limit]
	}
	connection.mu.Unlock()

	count, err := connection.Conn.Read(buffer)
	connection.mu.Lock()
	defer connection.mu.Unlock()
	connection.remaining -= count
	content := connection.scanner.content(buffer[:count])
	if connection.response > 0 && connection.scanner.announcedPast(connection.response) {
		connection.exceeded = true
		connection.signal(errIMAPInputLimit)
		return 0, errIMAPInputLimit
	}
	if section := connection.attached; section != nil {
		if connection.scanner.broken {
			content = section.left() + 1
		}
		if !section.charge(content) {
			connection.exceeded = true
			connection.signal(errIMAPInputLimit)
			return 0, errIMAPInputLimit
		}
	}
	connection.signal(err)
	return count, err
}

// sectionScanner follows the response grammar go-imap decodes across every
// octet read from Bridge, so the content of a section value, the quoted or
// literal string after BODY[...] or BINARY[...] with an optional <origin>,
// is told apart from everything else: response framing, status and
// continuation text, and every other string, which only the command input
// limit bounds. Like go-imap, it reads a status response code up to its "]"
// across line ends, a quoted string up to its unescaped closing quote, and a
// literal header as "{" digits "}" with an optional SP and CR before its LF.
// A literal header go-imap would refuse breaks the scanner, so a section
// read on its transport is refused rather than charged a guess. It also
// keeps the tag of the last tagged line read to its line feed, counts the
// octets of the current response, from its first octet through the line feed
// that ends it, literals included, and counts the BODYSTRUCTURE and BODY
// structure items of FETCH responses.
type sectionScanner struct {
	state      scanState
	length     int64
	response   int64
	structures int
	// fetch reports that the current line is a FETCH response, and nesting
	// is its parenthesis depth outside strings.
	fetch    bool
	nesting  int
	word     []byte
	numbered bool
	phase    sectionPhase
	depth    int
	value    bool
	broken   bool
	// tag is the current line's tag, and tagged reports that a tagged
	// status line is open with it.
	tag     []byte
	tagged  bool
	replied []byte
}

type scanState int

const (
	scanLineStart scanState = iota
	scanTag
	scanUntagged
	scanType
	scanTaggedType
	scanStatusSP
	scanCode
	scanText
	scanFraming
	scanQuoted
	scanEscaped
	scanLengthStart
	scanLength
	scanLengthEnd
	scanLengthSP
	scanLengthCR
	scanLiteral
)

// sectionPhase is how far data framing has come towards a section value.
type sectionPhase int

const (
	phaseNone sectionPhase = iota
	phaseSpec
	phaseSpecEnd
	phaseOrigin
	phaseOriginEnd
	phaseValue
)

// maxScanTag bounds the tag the scanner keeps; a longer one matches none.
const maxScanTag = 64

// maxScanWord holds any word that go-imap's strings.ToUpper can turn into a
// response type or msg-att name the scanner matches; longer words match none.
const maxScanWord = 24

// room is how many octets may be read so that at most left of them are
// section content: one more than left unless the next octet may be content.
func (scanner *sectionScanner) room(left int) int {
	switch scanner.state {
	case scanQuoted, scanEscaped, scanLiteral:
		if scanner.value {
			return left
		}
	}
	return left + 1
}

// responseOctets is how many octets of the current response were read, or
// zero before a response's first octet.
func (scanner *sectionScanner) responseOctets() int {
	if scanner.state == scanLineStart {
		return 0
	}
	return int(scanner.response)
}

// announcedPast reports whether responseOctets, plus the octets still to come
// of a literal whose length was read, including one whose header is not yet
// complete, exceed limit.
func (scanner *sectionScanner) announcedPast(limit int) bool {
	room := int64(limit - scanner.responseOctets())
	switch scanner.state {
	case scanLength, scanLengthEnd, scanLengthSP, scanLengthCR, scanLiteral:
		return scanner.length > room
	}
	return room < 0
}

// statusTypes are the response types whose remainder is resp-text.
var statusTypes = []string{"OK", "NO", "BAD", "BYE", "PREAUTH"}

// atomOctet is go-imap's ATOM-CHAR; msg-att names also exclude "[".
func atomOctet(octet byte) bool {
	switch octet {
	case '(', ')', '{', ' ', '%', '*', '"', '\\', ']':
		return false
	}
	return !unicode.IsControl(rune(octet))
}

// upperWord is the word as go-imap compares it, or "" past maxScanWord.
func (scanner *sectionScanner) upperWord() string {
	if len(scanner.word) > maxScanWord {
		return ""
	}
	return strings.ToUpper(string(scanner.word))
}

func (scanner *sectionScanner) addWord(octet byte) {
	if len(scanner.word) <= maxScanWord {
		scanner.word = append(scanner.word, octet)
	}
}

// content advances the scanner over octets and returns how many of them are
// section content.
func (scanner *sectionScanner) content(octets []byte) int {
	count := 0
	for index := 0; index < len(octets); index++ {
		octet := octets[index]
		if scanner.state == scanLineStart {
			scanner.response = 0
		}
		scanner.response++
		// A tagged line holds no string, and only its response code spans
		// line ends.
		if octet == '\n' && scanner.tagged && scanner.state != scanCode {
			scanner.replied, scanner.tagged = append(scanner.replied[:0], scanner.tag...), false
		}
		switch scanner.state {
		case scanLineStart:
			scanner.word, scanner.numbered, scanner.phase, scanner.depth = scanner.word[:0], false, phaseNone, 0
			scanner.fetch, scanner.nesting = false, 0
			scanner.tag, scanner.tagged = append(scanner.tag[:0], octet), false
			switch octet {
			case '+':
				scanner.state = scanText
			case '*':
				scanner.state = scanUntagged
			case '\n':
			default:
				scanner.state = scanTag
			}
			continue
		case scanTag:
			switch {
			case octet == ' ':
				scanner.state, scanner.tagged = scanTaggedType, len(scanner.tag) <= maxScanTag
			case atomOctet(octet):
				if len(scanner.tag) <= maxScanTag {
					scanner.tag = append(scanner.tag, octet)
				}
			case octet == '\n':
				scanner.state = scanLineStart
			default:
				scanner.state = scanText
			}
			continue
		case scanUntagged:
			scanner.state = scanText
			if octet == ' ' {
				scanner.state = scanType
			}
			continue
		case scanTaggedType, scanType:
			if atomOctet(octet) {
				scanner.addWord(octet)
				continue
			}
			word := scanner.upperWord()
			if scanner.state == scanType && !scanner.numbered && octet == ' ' && word != "" && word[0] >= '0' && word[0] <= '9' {
				scanner.word, scanner.numbered = scanner.word[:0], true
				continue
			}
			if scanner.state == scanTaggedType || slices.Contains(statusTypes, word) {
				// go-imap reads a response code only right after one SP.
				switch octet {
				case ' ':
					scanner.state = scanStatusSP
				case '\n':
					scanner.state = scanLineStart
				default:
					scanner.state = scanText
				}
				continue
			}
			scanner.fetch = scanner.state == scanType && scanner.numbered && word == "FETCH"
			scanner.word = scanner.word[:0]
		case scanStatusSP:
			switch octet {
			case '[':
				scanner.state = scanCode
			case '\n':
				scanner.state = scanLineStart
			default:
				scanner.state = scanText
			}
			continue
		case scanCode:
			// go-imap reads or discards a response code up to its first
			// "]", line ends included, and opens no string in it.
			if octet == ']' {
				scanner.state = scanText
			}
			continue
		case scanText:
			if octet == '\n' {
				scanner.state = scanLineStart
			}
			continue
		case scanLiteral:
			take := min(int64(len(octets)-index), scanner.length)
			if scanner.value {
				count += int(take)
			}
			scanner.response += take - 1
			index += int(take) - 1
			if scanner.length -= take; scanner.length == 0 {
				scanner.endString()
			}
			continue
		case scanQuoted:
			switch octet {
			case '\\':
				scanner.state = scanEscaped
			case '"':
				scanner.endString()
			default:
				if scanner.value {
					count++
				}
			}
			continue
		case scanEscaped:
			if scanner.value {
				count++
			}
			scanner.state = scanQuoted
			continue
		case scanLengthStart, scanLength:
			if octet >= '0' && octet <= '9' {
				// A length past int64 breaks the scanner and keeps the
				// largest prefix read.
				if scanner.length > (math.MaxInt64-int64(octet-'0'))/10 {
					scanner.broken = true
				} else {
					scanner.length = scanner.length*10 + int64(octet-'0')
				}
				scanner.state = scanLength
				continue
			}
			if octet == '}' && scanner.state == scanLength {
				scanner.state = scanLengthEnd
				continue
			}
			scanner.broken = true
		case scanLengthEnd, scanLengthSP, scanLengthCR:
			switch {
			case octet == '\n':
				scanner.state = scanLiteral
				if scanner.length == 0 {
					scanner.endString()
				}
				continue
			case octet == '\r' && scanner.state != scanLengthCR:
				scanner.state = scanLengthCR
				continue
			case octet == ' ' && scanner.state == scanLengthEnd:
				scanner.state = scanLengthSP
				continue
			}
			scanner.broken = true
		}
		scanner.state = scanFraming
		scanner.frame(octet)
	}
	return count
}

// frame advances data framing by one octet towards a section value.
func (scanner *sectionScanner) frame(octet byte) {
	switch octet {
	case '"', '{':
		scanner.value = scanner.phase == phaseValue
		if scanner.phase != phaseSpec {
			scanner.phase = phaseNone
		}
		scanner.word = scanner.word[:0]
		scanner.state, scanner.length = scanQuoted, 0
		if octet == '{' {
			scanner.state = scanLengthStart
		}
		return
	case '\n':
		scanner.state = scanLineStart
		return
	}

	switch scanner.phase {
	case phaseNone:
		if octet != '[' && atomOctet(octet) {
			scanner.addWord(octet)
			return
		}
		// Only a msg-att name of a FETCH response opens a section or
		// names a structure; a flag keyword such as "BODY[x" is nested
		// deeper.
		attribute := scanner.fetch && scanner.nesting == 1
		switch word := scanner.upperWord(); {
		case attribute && octet == '[' && (word == "BODY" || word == "BINARY"):
			scanner.phase, scanner.depth = phaseSpec, 0
		case attribute && octet == ' ' && (word == "BODYSTRUCTURE" || word == "BODY"):
			scanner.structures++
		}
		scanner.word = scanner.word[:0]
	case phaseSpec:
		switch {
		case octet == '(':
			scanner.depth++
		case octet == ')' && scanner.depth > 0:
			scanner.depth--
		case octet == ']' && scanner.depth == 0:
			scanner.phase = phaseSpecEnd
		}
	case phaseSpecEnd, phaseOriginEnd:
		switch {
		case octet == ' ':
			scanner.phase = phaseValue
		case octet == '<' && scanner.phase == phaseSpecEnd:
			scanner.phase = phaseOrigin
		default:
			scanner.phase = phaseNone
		}
	case phaseOrigin:
		if octet == '>' {
			scanner.phase = phaseOriginEnd
		} else if octet < '0' || octet > '9' {
			scanner.phase = phaseNone
		}
	case phaseValue:
		// BINARY marks its literal8 with "~"; NIL is no string.
		if octet != '~' {
			scanner.phase = phaseNone
		}
	}

	switch octet {
	case '(':
		scanner.nesting++
	case ')':
		scanner.nesting--
	}
}

// endString returns to data framing after a quoted or literal string.
func (scanner *sectionScanner) endString() {
	scanner.state, scanner.value = scanFraming, false
}

var errDispatchRefused = errors.New("IMAP write outside the armed command")

// dispatchGuardConn enforces a one-command write allowlist. While armed it
// forwards exactly one write, which must be one complete line: the tag and
// the armed command, followed by a mailbox for UID MOVE or UID COPY and by
// mailbox names for CREATE, RENAME and DELETE, or nothing more for the exact
// UID STORE and UID EXPUNGE lines RemoveLabel sends, the NOOP Settle sends,
// the LIST ListMailboxes sends and, followed by its mailbox and items, the
// STATUS Status sends. Any other
// write, including a COPY/STORE/EXPUNGE fallback of a MOVE, a plain EXPUNGE,
// a capability refresh, a second command or a split or literal-bearing line,
// is refused without forwarding a byte and closes the connection. Disarmed,
// it is a pass-through.
type dispatchGuardConn struct {
	net.Conn
	mu      sync.Mutex
	armed   bool
	used    bool
	tripped bool
	command string
	mailbox bool
	// sent is the tag of the line written whole while last armed.
	sent string
}

func (connection *dispatchGuardConn) arm(command string, mailbox bool) {
	connection.mu.Lock()
	defer connection.mu.Unlock()

	connection.armed, connection.used, connection.tripped = true, false, false
	connection.command, connection.mailbox, connection.sent = command, mailbox, ""
}

// sentTag is the tag of the line written whole to the connection while last
// armed, or "" when none was.
func (connection *dispatchGuardConn) sentTag() string {
	connection.mu.Lock()
	defer connection.mu.Unlock()

	return connection.sent
}

// disarm reports whether a write was refused while armed.
func (connection *dispatchGuardConn) disarm() bool {
	connection.mu.Lock()
	defer connection.mu.Unlock()

	connection.armed = false
	return connection.tripped
}

func (connection *dispatchGuardConn) Write(buffer []byte) (int, error) {
	connection.mu.Lock()
	if connection.armed {
		if connection.tripped || connection.used || !armedLine(buffer, connection.command, connection.mailbox) {
			connection.tripped = true
			connection.mu.Unlock()
			_ = connection.Conn.Close()
			return 0, errDispatchRefused
		}
		connection.used = true
	}
	armed := connection.armed
	connection.mu.Unlock()

	count, err := connection.Conn.Write(buffer)
	// Bridge runs a command only once its line end arrives, and a line cut
	// short, or a TLS record not written whole, never delivers it.
	if armed && count == len(buffer) {
		connection.mu.Lock()
		connection.sent, _, _ = strings.Cut(string(buffer), " ")
		connection.mu.Unlock()
	}
	return count, err
}

// armedLine accepts only "<tag> " + command + "\r\n", or with mailbox set
// "<tag> " + command + " <mailboxes>\r\n", one mailbox or RENAME's two, with
// no other line break and no literal, whose body would need a second write.
func armedLine(buffer []byte, command string, mailbox bool) bool {
	line := string(buffer)
	body, complete := strings.CutSuffix(line, "\r\n")
	if !complete || strings.ContainsAny(body, "\r\n") {
		return false
	}

	tag, sent, found := strings.Cut(body, " ")
	if !found || tag == "" {
		return false
	}
	if !mailbox {
		return sent == command
	}

	name, native := strings.CutPrefix(sent, command+" ")
	return native && name != "" && !strings.HasSuffix(name, "}")
}

type deadlineConn struct {
	net.Conn
	mu       sync.Mutex
	deadline time.Time
}

func (connection *deadlineConn) setLimit(deadline time.Time) {
	connection.mu.Lock()
	defer connection.mu.Unlock()
	connection.deadline = deadline
	_ = connection.Conn.SetDeadline(deadline)
}

func (connection *deadlineConn) SetReadDeadline(deadline time.Time) error {
	return connection.setDeadline(deadline, connection.Conn.SetReadDeadline)
}

func (connection *deadlineConn) SetWriteDeadline(deadline time.Time) error {
	return connection.setDeadline(deadline, connection.Conn.SetWriteDeadline)
}

func (connection *deadlineConn) setDeadline(deadline time.Time, set func(time.Time) error) error {
	connection.mu.Lock()
	defer connection.mu.Unlock()
	if !connection.deadline.IsZero() && (deadline.IsZero() || deadline.After(connection.deadline)) {
		deadline = connection.deadline
	}
	return set(deadline)
}
