package bridge

import (
	"bytes"
	"context"
	"io"
	"mime"
	"net/mail"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxSentInspected caps the newest Sent UIDs one check reads headers of.
	maxSentInspected = 20
	// maxSentMatches caps the matching IDs one check returns.
	maxSentMatches = 3
)

// SentStatus says how many inspected Sent messages matched a SentCheck.
type SentStatus string

const (
	// SentNotSeen reports that no inspected message matched.
	SentNotSeen SentStatus = "not_seen"
	// SentMatched reports that exactly one inspected message matched.
	SentMatched SentStatus = "matched"
	// SentAmbiguous reports that several inspected messages matched.
	SentAmbiguous SentStatus = "ambiguous"
)

// SentCheck names the message a caller looks for in Sent. Subject is
// compared whole with the decoded Subject header and To, in order, with the
// To header's mailboxes. A nil Cc is not compared, while an empty one
// requires no Cc mailbox; an empty From is not compared. Bcc is never read.
type SentCheck struct {
	Subject string
	To      []string
	Cc      []string
	From    string
}

// SentMatch is one matching Sent message: its opaque ID and its header Date
// as RFC3339 UTC, empty when unknown.
type SentMatch struct {
	ID   string
	Date string
}

// SentCheckResult holds the newest matches, highest UID first, at most
// maxSentMatches. Status counts every match among the Inspected messages and
// says nothing of any other. Truncated reports an older UID range left
// unexamined, a header that could not be compared with certainty, or matches
// left out.
type SentCheckResult struct {
	Status    SentStatus
	Matches   []SentMatch
	Inspected int
	Truncated bool
}

// CheckSentMessage looks for check among the newest Sent messages under one
// login with read-only commands: a fresh LIST, which must mark exactly one
// selectable mailbox \Sent, whatever its name, or the check fails as
// CodeMailboxNotFound without guessing; one EXAMINE; at most maxSearchWindows
// descending UID SEARCH windows, none when Sent is empty, for the newest
// maxSentInspected UIDs; then one BODY.PEEK[HEADER] partial of at most
// MaxHeaderBytes plus one octet per UID, newest first. Headers are compared
// locally, never by IMAP SEARCH. A closing NOOP must be answered whole. A
// transport failure fails the check and is never replayed on a second login. A header that is cut or malformed cannot
// match and is skipped, marking the result truncated. So is one that repeats
// a compared field, holds one that does not decode cleanly, or differs only
// in outer subject whitespace or address case, as a rewritten copy might,
// unless another compared field certainly differs. Matching is no proof of
// delivery.
func (adapter *Adapter) CheckSentMessage(ctx context.Context, check SentCheck) (SentCheckResult, error) {
	want, ok := canonicalSentCheck(check)
	if !ok {
		return SentCheckResult{}, errorCode(CodeInvalidRequest)
	}

	limit := adapter.config.Bounds.MaxHeaderBytes
	var result SentCheckResult
	err := adapter.executeOnce(ctx, "check_sent_message", func(operationContext context.Context, worker *bridgeWorker) error {
		session := worker.session
		listing, err := session.ListMailboxes(operationContext, adapter.config.Bounds.MaxFolderResults)
		if err != nil {
			return err
		}
		holder := selectableRoleHolder(listing, `\Sent`)
		if holder == nil {
			return errorCode(CodeMailboxNotFound)
		}
		snapshot, err := session.Examine(operationContext, holder.Name)
		if err != nil {
			return err
		}

		remaining := snapshot.UIDNext
		if snapshot.Messages == 0 {
			remaining = 1
		}
		var uids []uint32
		for windows := 0; remaining > 1 && windows < maxSearchWindows && len(uids) < maxSentInspected; windows++ {
			start := uint32(1)
			if remaining > searchWindowWidth {
				start = remaining - searchWindowWidth
			}
			window := uidWindow{Start: start, End: remaining - 1}
			found, err := session.UIDSearchWindow(operationContext, SearchQuery{}, window, window.width())
			if err != nil {
				return err
			}
			selected, err := selectHighestUIDs(found, window, maxSentInspected-len(uids))
			if err != nil {
				return err
			}
			if len(selected) < len(found) {
				start = selected[len(selected)-1]
			}
			uids = append(uids, selected...)
			remaining = start
		}

		result = SentCheckResult{Status: SentNotSeen, Inspected: len(uids), Truncated: remaining > 1}
		matched := 0
		for _, uid := range uids {
			raw, err := session.fetchHeaderPrefix(operationContext, uid, limit)
			if err != nil {
				return err
			}
			match, certain := want.compare(raw, limit)
			result.Truncated = result.Truncated || !certain
			if !match {
				continue
			}
			matched++
			if len(result.Matches) == maxSentMatches {
				result.Truncated = true
				continue
			}
			identifier, err := adapter.encodeMessageID(messageIDPayload{Mailbox: holder.Name, UIDValidity: snapshot.UIDValidity, UID: uid, Account: worker.account})
			if err != nil {
				return err
			}
			result.Matches = append(result.Matches, SentMatch{ID: identifier, Date: sentDate(raw)})
		}
		switch {
		case matched == 1:
			result.Status = SentMatched
		case matched > 1:
			result.Status = SentAmbiguous
		}
		// go-imap completes a command before it reads the tagged line's line
		// feed, so a last reply cut there would pass; a NOOP read to its own
		// line feed shows every earlier reply was whole.
		return session.Settle(operationContext)
	})
	if err != nil {
		return SentCheckResult{}, err
	}

	return result, nil
}

// canonicalSentCheck returns check with every mailbox in canonical form. It
// refuses an empty subject or To, and a To and Cc that together are not
// distinct valid mailboxes within one envelope.
func canonicalSentCheck(check SentCheck) (SentCheck, bool) {
	if check.Subject == "" || len(check.To) == 0 || !ValidForwardRecipients(slices.Concat(check.To, check.Cc)) {
		return SentCheck{}, false
	}
	want := SentCheck{Subject: check.Subject, To: slices.Clone(check.To), Cc: slices.Clone(check.Cc)}
	for _, mailboxes := range [][]string{want.To, want.Cc} {
		for index, address := range mailboxes {
			mailboxes[index], _ = CanonicalForwardMailbox(address)
		}
	}
	if check.From != "" {
		mailbox, ok := CanonicalForwardMailbox(check.From)
		if !ok {
			return SentCheck{}, false
		}
		want.From = mailbox
	}
	return want, true
}

// compare reports whether a fetched header prefix of at most limit octets
// matches check, already canonical, and whether that answer is certain. A cut
// or malformed header is uncertain. Otherwise a compared field that certainly
// differs decides a certain mismatch, and one that is repeated, does not
// decode cleanly or is only similar leaves the header uncertain and
// unmatched.
func (check SentCheck) compare(raw []byte, limit int) (match, certain bool) {
	if len(raw) > limit || headerTerminatorEnd(raw) != len(raw) || !wellFormedFields(raw) {
		return false, false
	}
	if _, cut := boundedHeaderCount(raw, defaultMaxHeaderCount); cut {
		return false, false
	}

	differs, doubt := false, false
	field := func(equal, similar, known bool) {
		differs = differs || known && !equal && !similar
		doubt = doubt || !known || !equal && similar
	}
	mailboxes := func(name string, want []string) {
		got, known := sentMailboxes(rawHeaderFields(raw, name))
		field(slices.Equal(got, want), slices.EqualFunc(got, want, strings.EqualFold), known)
	}
	subject, known := sentSubject(rawHeaderFields(raw, "Subject"))
	field(subject == check.Subject, strings.TrimSpace(subject) == strings.TrimSpace(check.Subject), known)
	mailboxes("To", check.To)
	if check.Cc != nil {
		mailboxes("Cc", check.Cc)
	}
	if check.From != "" {
		mailboxes("From", []string{check.From})
	}

	return !differs && !doubt, differs || !doubt
}

// sentSubject decodes the one Subject value whole, keeping any whitespace an
// encoded word carries. An absent Subject is empty. A repeated one, a control
// other than tab before or after decoding, a "=?" that does not open one
// complete RFC 2047 word of at most 75 characters set apart by spaces or
// tabs, or a word that alone decodes to invalid UTF-8 is unknown, so split
// characters never join. A word decodes only losslessly: UTF-8 passes
// unconverted, US-ASCII may not hold U+FFFD, which Go writes for its other
// bytes, and any other charset decodes under the strict MIME rules message
// bodies use (see decodeForwardCharset), never browser aliases.
func sentSubject(values []string) (string, bool) {
	if len(values) != 1 {
		return "", len(values) == 0
	}

	value := strings.Trim(values[0], " \t")
	if !utf8.ValidString(value) || strings.ContainsFunc(value, sentControl) || !validSenderEncodedWords(value) {
		return "", false
	}
	decoder := mime.WordDecoder{CharsetReader: mimeCharset}
	for _, word := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' }) {
		if !strings.Contains(word, "=?") {
			continue
		}
		if len(word) > maxEncodedWordBytes {
			return "", false
		}
		text, err := decoder.Decode(word)
		charsetName, _, _ := strings.Cut(word[2:], "?")
		if err != nil || !utf8.ValidString(text) || strings.ContainsRune(text, utf8.RuneError) && strings.EqualFold(charsetName, "us-ascii") {
			return "", false
		}
	}
	decoded, err := decoder.DecodeHeader(value)
	if err != nil || !utf8.ValidString(decoded) || strings.ContainsFunc(decoded, sentControl) {
		return "", false
	}
	return decoded, true
}

// maxEncodedWordBytes is RFC 2047's limit on one encoded word.
const maxEncodedWordBytes = 75

// mimeCharset decodes the octets of a word in a charset Go does not decode
// itself under the strict MIME rules of decodeForwardCharset: IANA names
// only, ASCII aliases holding only ASCII, and U+FFFD only where the charset
// encodes it literally.
func mimeCharset(label string, input io.Reader) (io.Reader, error) {
	raw, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	text, err := decodeForwardCharset(raw, label)
	if err != nil || !utf8.Valid(text) {
		return nil, errorCode(CodeUnsupported)
	}
	return bytes.NewReader(text), nil
}

func sentControl(r rune) bool {
	return unicode.IsControl(r) && r != '\t'
}

// sentMailboxes returns the canonical mailboxes of the one address list in
// values, in order. An absent field holds none; a repeated or unparsable one
// is unknown.
func sentMailboxes(values []string) ([]string, bool) {
	if len(values) != 1 {
		return nil, len(values) == 0
	}
	return replyAllMailboxes(values[0])
}

// sentDate is the one Date header of raw as RFC3339 UTC, or empty.
func sentDate(raw []byte) string {
	values := rawHeaderFields(raw, "Date")
	for index := range values {
		values[index] = strings.TrimSpace(values[index])
	}
	date, _ := headerDate(mail.Header{"Date": values})
	return date
}
