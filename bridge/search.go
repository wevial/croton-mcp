package bridge

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	maxMessageIDBytes        = 1024
	maxMessageIDEncodedBytes = 1366
	maxSenderBytes           = 512
)

// DateSource names where MessageMetadata.Date came from. The zero value is
// DateSourceUnknown, so metadata built without a parsed header Date never
// claims a source.
type DateSource uint8

const (
	// DateSourceUnknown means no usable header Date was found.
	DateSourceUnknown DateSource = iota
	// DateSourceHeader means Date was parsed from the message's own Date
	// header. It is sender-controlled and is not arrival or delivery time.
	DateSourceHeader
)

// MarshalText renders the source as a closed lowercase token.
func (source DateSource) MarshalText() ([]byte, error) {
	if source == DateSourceHeader {
		return []byte("header"), nil
	}
	return []byte("unknown"), nil
}

// ReadState is the three-state Seen status from a metadata FETCH. The zero
// value is ReadStateUnknown, so metadata without a FLAGS item is never
// reported as unread.
type ReadState uint8

const (
	// ReadStateUnknown means the server returned no FLAGS item.
	ReadStateUnknown ReadState = iota
	// ReadStateUnread means FLAGS was present without \Seen.
	ReadStateUnread
	// ReadStateRead means FLAGS was present with \Seen.
	ReadStateRead
)

// MarshalText renders the state as a closed lowercase token.
func (state ReadState) MarshalText() ([]byte, error) {
	switch state {
	case ReadStateUnread:
		return []byte("unread"), nil
	case ReadStateRead:
		return []byte("read"), nil
	default:
		return []byte("unknown"), nil
	}
}

type messageIDPayload struct {
	Mailbox     string `json:"m"`
	UIDValidity uint32 `json:"v"`
	UID         uint32 `json:"u"`
	// Account is the adapter's account count when the ID was issued.
	Account uint64 `json:"a,omitempty"`
	// Part is the dotted MIME section of an attachment part ID, sealed under
	// attachmentPartDomain. Message IDs never carry it.
	Part string `json:"p,omitempty"`
}

// SearchQuery accepts structured, bounded search criteria. It deliberately
// does not expose raw IMAP query syntax. Text matches the message body; To and
// Cc match those headers. SenderAny keeps messages whose From header contains
// any of its terms, and ExcludeSubject drops those whose Subject contains it.
// A non-nil Starred keeps only messages with \Flagged set when true and only
// those without it when false. LargerThan and
// SmallerThan, when positive, keep only messages whose RFC822.SIZE is
// strictly above or below them. Cursor is an opaque NextCursor from
// an earlier page with the same Mailbox and filters; it carries the exclusive
// upper UID of the next page.
//
// Attachments reads each result's structure with the same UID FETCH and
// response budget GetMessageAttachmentStructure uses, so each result reports
// HasAttachments. A non-nil HasAttachments implies it and keeps only results
// whose HasAttachments is known and equal to it; IMAP SEARCH has no such key,
// so the filter runs after those FETCHes. A structure FETCH that fails
// leaves HasAttachments nil and ends the page just below that result.
// A nonempty AttachmentName also implies Attachments and keeps only results
// with a nonempty projected filename that contains it after strings.ToLower
// on both; it is never matched against message text. Those
// FETCHes share the command timeout with the walk, so once one has run, or
// one window was searched, the page also ends, with a cursor, before the
// timeout would cut it.
type SearchQuery struct {
	Mailbox        string
	Since          time.Time
	Before         time.Time
	Sender         string
	SenderAny      []string
	Subject        string
	ExcludeSubject string
	Text           string
	To             string
	Cc             string
	Unread         bool
	Starred        *bool
	LargerThan     int64
	SmallerThan    int64
	HasAttachments *bool
	AttachmentName string
	Attachments    bool
	Cursor         string
	// Limit, when positive and below Bounds.MaxSearchResults, is the page's
	// result budget, so no window selects more matches than the results the
	// page still lacks.
	Limit int
	// SameLoginAs, when set, is a message ID from this adapter. The search
	// is refused as stale before EXAMINE unless it runs under the login
	// generation that issued it, so get_thread never mixes another login's
	// messages into a thread rooted in one.
	SameLoginAs string
	// EndBeforeOverflow ends a page that holds a result, with a cursor just
	// below it, where the next result would pass Bounds.MaxOutputBytes,
	// rather than failing the page. A first result that alone would pass it
	// is kept with its subject, then its sender, halved until it fits and
	// MetadataTruncated set. Only search_folders sets it.
	EndBeforeOverflow bool
	// SkipEmptyMailbox returns an empty page, sending no UID SEARCH, when
	// EXAMINE reports no messages, since Bridge refuses a UID SEARCH in an
	// empty mailbox. Only search_mail sets it.
	SkipEmptyMailbox bool
	// messageID narrows a session search to a Message-ID header that
	// contains it. Only EditDraft sets it.
	messageID string
	// linkSeeds narrows a session search to messages whose Message-ID,
	// In-Reply-To or References header contains any of them. Only
	// SearchThreadLinks sets it.
	linkSeeds []string
}

// searchCursorDomain separates cursor MACs from message-ID MACs under the
// same key, so neither value is accepted as the other.
const searchCursorDomain = "search-cursor\x00"

// searchResponseReserve is the time a structure search keeps, once it has
// made progress, to return its page before the operation deadline.
const searchResponseReserve = 250 * time.Millisecond

// MessageMetadata is bounded metadata for one message. ID is an adapter-scoped
// opaque identifier that binds the mailbox, UIDVALIDITY and UID. UIDValidity
// and UID are the same positive tuple the adapter validated and bound into ID
// during the successful read attempt; they confer no account or write
// authority.
//
// From, Date, DateSource and ReadState come from the same bounded metadata
// FETCH. From is untrusted decoded header text of at most 512 UTF-8 bytes and
// is empty when the header is missing or invalid; it asserts no account or
// address ownership. Date is RFC3339 UTC parsed only from the header Date and
// is empty unless DateSource is DateSourceHeader. MetadataTruncated reports
// that From was cut to its byte bound, or that InboxArrivals halved Subject or
// From to fit its output bound. HasAttachments is set only by a search
// with Attachments, under the rule GetMessageAttachmentStructure lists by; it
// stays nil when the structure cannot be read.
type MessageMetadata struct {
	ID                string
	Mailbox           string
	UIDValidity       uint32
	UID               uint32
	Subject           string
	Size              int64
	From              string
	Date              string
	DateSource        DateSource
	ReadState         ReadState
	MetadataTruncated bool
	HasAttachments    *bool `json:",omitempty"`

	uid uint32
	// attachmentNamed and attachmentNamesComplete are the structure's
	// AttachmentName match and filename coverage.
	attachmentNamed         bool
	attachmentNamesComplete bool
	// labelSyncKeepsFlags is set when the response's FLAGS are ones Bridge's
	// flag reset on a label sync leaves unchanged.
	labelSyncKeepsFlags bool
}

func (metadata *MessageMetadata) setIdentity(identifier string, payload messageIDPayload) {
	metadata.ID = identifier
	metadata.Mailbox = payload.Mailbox
	metadata.UIDValidity = payload.UIDValidity
	metadata.UID = payload.UID
}

// SearchPage returns bounded message metadata in descending UID order and
// reports whether matches were omitted or a UID range was left unexamined.
// NextCursor is set exactly when Truncated is and resumes below the omitted
// matches or the unexamined range. Resume[i] resumes just below Messages[i],
// for callers that keep only a prefix of Messages.
//
// AttachmentNamesIncomplete reports that an AttachmentName search examined a
// message on this page, matching or not, whose structure could not be read
// or whose projected filenames were truncated, so a name may be unseen. A
// match is still kept. It is independent of Truncated and can be set on the
// last page.
type SearchPage struct {
	Messages                  []MessageMetadata
	Truncated                 bool
	NextCursor                string
	Resume                    []string
	AttachmentNamesIncomplete bool
}

// examineSearched runs EXAMINE of mailbox. Under WithSelection, a refused
// EXAMINE of a mailbox a complete, fresh LIST does not show as selectable
// names a missing mailbox. A LIST cut at its bounds establishes neither, so
// it returns CodeBoundsExceeded.
func (adapter *Adapter) examineSearched(ctx context.Context, session bridgeSession, mailbox string) (mailboxSnapshot, error) {
	snapshot, err := session.Examine(ctx, mailbox)
	if _, selected := ctx.Value(selectionKey{}).(*selection); selected && CodeOf(mapIMAPError(ctx, err)) == CodeIMAPCommand {
		listed, listErr := adapter.mailboxListed(ctx, session, mailbox)
		if listErr != nil {
			return mailboxSnapshot{}, listErr
		}
		if !listed {
			return mailboxSnapshot{}, errorCode(CodeMailboxNotFound)
		}
	}
	return snapshot, err
}

// SearchMailPage searches a finite sequence of descending UID windows and
// returns the highest matching UIDs that fit the result budget, newest UID
// first. UID order is not header-Date or delivery-date order. Truncated reports
// matches omitted from an examined window or an older range left unexamined.
// It never issues an unbounded whole-mailbox SEARCH.
func (adapter *Adapter) SearchMailPage(ctx context.Context, query SearchQuery) (SearchPage, error) {
	filters, cursor, err := adapter.checkSearch(query)
	if err != nil {
		return SearchPage{}, err
	}

	budget := adapter.config.Bounds.MaxSearchResults
	if query.Limit > 0 && query.Limit < budget {
		budget = query.Limit
	}
	structure := query.Attachments || query.HasAttachments != nil || query.AttachmentName != ""
	name := strings.ToLower(query.AttachmentName)

	var root messageIDPayload
	if query.SameLoginAs != "" {
		if root, err = adapter.decodeMessageID(query.SameLoginAs); err != nil {
			return SearchPage{}, err
		}
	}

	var page SearchPage
	err = adapter.execute(ctx, "search_mail_page", func(operationContext context.Context, worker *bridgeWorker) error {
		session := worker.session
		attemptResults := make([]MessageMetadata, 0)
		resume := make([]string, 0)
		namesIncomplete := false
		bytesLeft := adapter.config.Bounds.MaxOutputBytes - 2 // JSON array brackets.

		// A cursor resumes, and a bound search runs, only under the login
		// that issued it.
		if query.Cursor != "" && cursor.Account != worker.account || query.SameLoginAs != "" && root.Account != worker.account {
			return errorCode(CodeStaleMessageID)
		}
		_, selected := operationContext.Value(selectionKey{}).(*selection)
		snapshot, err := adapter.examineSearched(operationContext, session, query.Mailbox)
		if err != nil {
			return err
		}
		if query.Cursor != "" && cursor.UIDValidity != snapshot.UIDValidity {
			return errorCode(CodeStaleMessageID)
		}

		remaining := snapshot.UIDNext
		if query.SkipEmptyMailbox && snapshot.Messages == 0 {
			remaining = 1
		}
		if query.Cursor != "" && cursor.UID < remaining {
			remaining = cursor.UID
		}
		// Once a structure search read one structure or searched one window,
		// the page may end early and still advance, so the walk stops while
		// twice its slowest step of that kind is left before the deadline.
		// Its later Bridge work runs under work, which ends
		// searchResponseReserve earlier, and work's own cutoff alone ends
		// the page at the last result or window it finished.
		deadline, bounded := operationContext.Deadline()
		timeLeft := func(cost time.Duration) bool { return !bounded || time.Until(deadline) > 2*cost }
		var slowestWindow, slowestStructure time.Duration
		ended, decided := false, false
		reserveDeadline := deadline.Add(-searchResponseReserve)
		reserved, stop := context.WithDeadline(operationContext, reserveDeadline)
		defer stop()
		work := operationContext
		decide := func() {
			if structure {
				decided, work = true, reserved
			}
		}
		// cutOff reports whether err is work's own cutoff and then drops
		// the session the interrupted command left unusable. The transport
		// deadline can expire before the context's timer updates Err.
		cutOff := func(err error) bool {
			now := time.Now()
			if !decided || CodeOf(err) != CodeCommandTimedOut || now.Before(reserveDeadline) || !now.Before(deadline) || operationContext.Err() != nil {
				return false
			}
			adapter.invalidate(session)
			return true
		}
		// reopen replaces the session a failed structure batch left unusable
		// and confirms the login and mailbox generation the page began
		// under. Under WithSelection, another login fails the whole
		// selection.
		account := worker.account
		reopen := func() error {
			fresh, err := adapter.connect(work, worker)
			if err != nil {
				return mapIMAPError(work, err)
			}
			session = fresh
			if worker.account != account && selected {
				return errorCode(CodeLoginChanged)
			} else if worker.account != account {
				return errorCode(CodeStaleMessageID)
			}
			again, err := adapter.examineSearched(work, session, query.Mailbox)
			if err != nil {
				return err
			}
			if again.UIDValidity != snapshot.UIDValidity {
				return errorCode(CodeStaleMessageID)
			}
			return nil
		}
		// After the first, structures are read maxStructureBatch UIDs per
		// FETCH until a batch fails, and then one UID per FETCH for the rest
		// of the page. read reports that the page has decided a structure,
		// which an empty window does not.
		batchSize := maxStructureBatch
		read := false
		for windows := 0; !ended && remaining > 1 && windows < maxSearchWindows && len(attemptResults) < budget; windows++ {
			if decided && !timeLeft(slowestWindow) {
				break
			}
			began := time.Now()
			start := uint32(1)
			if remaining > searchWindowWidth {
				start = remaining - searchWindowWidth
			}
			window := uidWindow{Start: start, End: remaining - 1}
			uids, err := session.UIDSearchWindow(work, query, window, window.width())
			if cutOff(err) {
				break
			}
			if err != nil {
				return err
			}

			selected, err := selectHighestUIDs(uids, window, budget-len(attemptResults))
			if err != nil {
				return err
			}
			if len(selected) < len(uids) {
				// Resume below the last kept UID so omitted matches remain eligible.
				start = selected[len(selected)-1]
			}

			metadata, err := session.UIDFetchMetadata(work, query.Mailbox, selected, adapter.config.Bounds.MaxHeaderBytes)
			if cutOff(err) {
				break
			}
			if err != nil {
				return err
			}
			if err := validateFetchedMetadataUIDs(selected, metadata); err != nil {
				return err
			}
			sort.Slice(metadata, func(i, j int) bool { return metadata[i].uid > metadata[j].uid })
			slowestWindow = max(slowestWindow, time.Since(began))

			reconnect := false
			for index := 0; structure && index < len(metadata); {
				// The page's first structure is read alone, so a stall
				// after it keeps it as the page's checkpoint.
				size := batchSize
				if !read {
					size = 1
				}
				batch := make([]uint32, 0, size)
				for _, item := range metadata[index:min(len(metadata), index+size)] {
					batch = append(batch, item.uid)
				}
				var parsed map[uint32]bodyStructure
				cut := decided && !timeLeft(slowestStructure)
				if !cut && reconnect {
					err = reopen()
					if cut = cutOff(err); !cut && err != nil {
						return err
					}
					reconnect = false
				}
				if !cut {
					began := time.Now()
					parsed, err = session.fetchUIDStructures(work, batch)
					slowestStructure = max(slowestStructure, time.Since(began))
					cut = cutOff(err)
				}
				if cut {
					start = window.End + 1
					if index > 0 {
						start = metadata[index-1].uid
					}
					metadata, ended = metadata[:index], true
					break
				}
				if code := CodeOf(err); code == CodeBoundsExceeded || code == CodeIMAPProtocol || code == CodeIMAPCommand {
					// The failed FETCH leaves the session unusable.
					adapter.invalidate(session)
					if len(batch) > 1 {
						// None of the batch is used: its UIDs are read again
						// one at a time on a fresh session.
						batchSize, reconnect = 1, true
						continue
					}
					decide()
					// GetMessageAttachmentStructure fails on this structure
					// too, so this result stays unknown and the page resumes
					// just below it.
					metadata, start, ended = metadata[:index+1], metadata[index].uid, true
					break
				}
				decide()
				if err != nil {
					return err
				}
				read = true
				for _, uid := range batch {
					item := &metadata[index]
					item.HasAttachments, item.attachmentNamed, item.attachmentNamesComplete = searchAttachments(parsed[uid], adapter.config.Bounds, name)
					index++
				}
			}

			for _, item := range metadata {
				incomplete := namesIncomplete
				if query.AttachmentName != "" {
					namesIncomplete = namesIncomplete || !item.attachmentNamesComplete
					if !item.attachmentNamed {
						continue
					}
				}
				if query.HasAttachments != nil && (item.HasAttachments == nil || *item.HasAttachments != *query.HasAttachments) {
					continue
				}
				payload := messageIDPayload{Mailbox: query.Mailbox, UIDValidity: snapshot.UIDValidity, UID: item.uid, Account: worker.account}
				identifier, err := adapter.encodeMessageID(payload)
				if err != nil {
					return err
				}
				item.setIdentity(identifier, payload)

				encodedItem, err := json.Marshal(item)
				if err != nil {
					return errorCode(CodeIMAPProtocol)
				}
				if len(attemptResults) > 0 {
					bytesLeft-- // Comma between items.
				}
				size := len(encodedItem)
				if size > bytesLeft && query.EndBeforeOverflow && len(attemptResults) > 0 {
					// The page resumes just below its last result, so this
					// one stays eligible and only what it shows counts.
					namesIncomplete, start, ended = incomplete, attemptResults[len(attemptResults)-1].uid, true
					break
				}
				// A first result keeps its identity with its subject, then
				// its sender, halved until it fits, so its metadata cannot
				// hold the cursor in place.
				for size > bytesLeft {
					switch {
					case !query.EndBeforeOverflow:
						return errorCode(CodeBoundsExceeded)
					case item.Subject != "":
						item.Subject, _ = truncateUTF8(item.Subject, len(item.Subject)/2)
					case item.From != "":
						item.From, _ = truncateUTF8(item.From, len(item.From)/2)
					default:
						return errorCode(CodeBoundsExceeded)
					}
					item.MetadataTruncated = true
					if size, err = encodedSize(item, false); err != nil {
						return err
					}
				}
				bytesLeft -= size
				attemptResults = append(attemptResults, item)

				next, err := adapter.sealPayload(filters, payload)
				if err != nil {
					return err
				}
				resume = append(resume, next)
			}
			remaining = start
			decide()
		}

		page = SearchPage{Messages: attemptResults, Truncated: remaining > 1, Resume: resume, AttachmentNamesIncomplete: namesIncomplete}
		if page.Truncated {
			next := messageIDPayload{Mailbox: query.Mailbox, UIDValidity: snapshot.UIDValidity, UID: remaining, Account: worker.account}
			page.NextCursor, err = adapter.sealPayload(filters, next)
		}
		return err
	})
	if err != nil {
		return SearchPage{}, err
	}

	return page, nil
}

// CheckSearch refuses, without any IMAP command, a query SearchMailPage
// would refuse before its first: a missing mailbox, an oversized term, an
// empty sender alternative, or a cursor that is forged or was issued for
// another mailbox or other filters. A cursor's login and generation are
// checked only once a session holds the mailbox.
func (adapter *Adapter) CheckSearch(query SearchQuery) error {
	_, _, err := adapter.checkSearch(query)
	return err
}

// checkSearch returns the query's filter hash and its opened cursor, the
// zero payload without one.
func (adapter *Adapter) checkSearch(query SearchQuery) ([]byte, messageIDPayload, error) {
	if query.Mailbox == "" {
		return nil, messageIDPayload{}, errorCode(CodeMailboxNotFound)
	}
	if len(query.Mailbox) > maxMailboxNameBytes || max(len(query.Sender), len(query.Subject), len(query.Text), len(query.To), len(query.Cc)) > maxSearchTermBytes || len(query.AttachmentName) > maxAttachmentNameBytes ||
		len(query.SenderAny) > maxSenderAlternatives || slices.ContainsFunc(query.SenderAny, func(term string) bool { return len(term) > maxAlternativeTermBytes }) || len(query.ExcludeSubject) > maxAlternativeTermBytes ||
		adapter.config.Bounds.MaxOutputBytes < 2 {
		return nil, messageIDPayload{}, errorCode(CodeBoundsExceeded)
	}
	// An empty alternative would match every sender.
	if slices.Contains(query.SenderAny, "") {
		return nil, messageIDPayload{}, errorCode(CodeInvalidRequest)
	}

	filters, err := searchFilterHash(query)
	if err != nil {
		return nil, messageIDPayload{}, err
	}
	var cursor messageIDPayload
	if query.Cursor != "" {
		var ok bool
		cursor, ok = adapter.openPayload(filters, query.Cursor)
		if !ok || cursor.Mailbox != query.Mailbox {
			return nil, messageIDPayload{}, errorCode(CodeInvalidRequest)
		}
	}
	return filters, cursor, nil
}

// selectHighestUIDs validates one decoded window and returns at most budget of
// its highest UIDs in descending order. Duplicate, zero or out-of-window UIDs
// refuse the whole window rather than yielding a partial page.
func selectHighestUIDs(uids []uint32, window uidWindow, budget int) ([]uint32, error) {
	if len(uids) > window.width() {
		return nil, errorCode(CodeBoundsExceeded)
	}

	sorted := append([]uint32(nil), uids...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] > sorted[j] })
	for index, uid := range sorted {
		if uid == 0 {
			return nil, errorCode(CodeIMAPProtocol)
		}
		if uid < window.Start || uid > window.End {
			return nil, errorCode(CodeBoundsExceeded)
		}
		if index > 0 && sorted[index-1] == uid {
			return nil, errorCode(CodeIMAPProtocol)
		}
	}

	return sorted[:min(len(sorted), budget)], nil
}

// searchFilterHash binds a cursor to every filter except Mailbox, which the
// sealed payload carries.
func searchFilterHash(query SearchQuery) ([]byte, error) {
	encoded, err := json.Marshal([]any{query.Since, query.Before, query.Sender, query.Subject, query.Text, query.To, query.Cc, query.Unread, query.Starred, query.LargerThan, query.SmallerThan, query.HasAttachments, query.AttachmentName, query.SenderAny, query.ExcludeSubject})
	if err != nil {
		return nil, errorCode(CodeInvalidRequest)
	}
	sum := sha256.Sum256(encoded)
	return append([]byte(searchCursorDomain), sum[:]...), nil
}

// encodeMessageID seals payload, which carries the issuing worker's account.
func (adapter *Adapter) encodeMessageID(payload messageIDPayload) (string, error) {
	return adapter.sealPayload(nil, payload)
}

// sealPayload MACs domain followed by the encoded payload; only the payload
// and MAC are emitted.
func (adapter *Adapter) sealPayload(domain []byte, payload messageIDPayload) (string, error) {
	if payload.Mailbox == "" || payload.UIDValidity == 0 || payload.UID == 0 {
		return "", errorCode(CodeIMAPProtocol)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", errorCode(CodeIMAPProtocol)
	}
	if len(encoded)+sha256.Size > maxMessageIDBytes {
		return "", errorCode(CodeBoundsExceeded)
	}
	mac := hmac.New(sha256.New, adapter.idKey[:])
	_, _ = mac.Write(domain)
	_, _ = mac.Write(encoded)
	value := base64.RawURLEncoding.EncodeToString(append(encoded, mac.Sum(nil)...))
	if len(value) > maxMessageIDEncodedBytes {
		return "", errorCode(CodeBoundsExceeded)
	}
	return value, nil
}

func (adapter *Adapter) decodeMessageID(value string) (messageIDPayload, error) {
	payload, ok := adapter.openPayload(nil, value)
	if !ok {
		return messageIDPayload{}, errorCode(CodeStaleMessageID)
	}
	return payload, nil
}

// openPayload verifies a sealPayload value under the same domain.
func (adapter *Adapter) openPayload(domain []byte, value string) (messageIDPayload, bool) {
	if len(value) > maxMessageIDEncodedBytes {
		return messageIDPayload{}, false
	}

	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) <= sha256.Size || len(decoded) > maxMessageIDBytes {
		return messageIDPayload{}, false
	}
	payloadBytes := decoded[:len(decoded)-sha256.Size]
	mac := hmac.New(sha256.New, adapter.idKey[:])
	_, _ = mac.Write(domain)
	_, _ = mac.Write(payloadBytes)
	if !hmac.Equal(decoded[len(payloadBytes):], mac.Sum(nil)) {
		return messageIDPayload{}, false
	}
	var payload messageIDPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil || payload.Mailbox == "" || payload.UIDValidity == 0 || payload.UID == 0 {
		return messageIDPayload{}, false
	}
	return payload, true
}

func newAdapterIDKey() ([sha256.Size]byte, error) {
	var key [sha256.Size]byte
	if _, err := rand.Read(key[:]); err != nil {
		return [sha256.Size]byte{}, err
	}
	return key, nil
}
