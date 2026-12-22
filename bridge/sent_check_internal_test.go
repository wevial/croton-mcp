package bridge

import (
	"cmp"
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/wevial/croton-mcp/internal/testkit"
)

const sentCheckUIDValidity = 5150

// sentHeader is the header send_mail writes for the check below: the subject
// as folded UTF-8 B-words, To in request order and no Cc.
func sentHeader(subject, to string) string {
	return "From: Owner <owner@croton.test>\r\nTo: " + to + "\r\nDate: Tue, 01 Dec 2026 10:00:00 +0100\r\nSubject: " + encodedWords(subject) + "\r\n"
}

// encodedWords folds value into UTF-8 B-words of at most 10 bytes each.
func encodedWords(value string) string {
	var words []string
	for value != "" {
		end := min(10, len(value))
		for end < len(value) && !utf8.RuneStart(value[end]) {
			end--
		}
		words = append(words, "=?UTF-8?B?"+base64.StdEncoding.EncodeToString([]byte(value[:end]))+"?=")
		value = value[end:]
	}
	return strings.Join(words, "\r\n ")
}

func sentSeed(uid uint32, header string) testkit.MessageSeed {
	return testkit.MessageSeed{UID: uid, Body: header + "\r\nsent-check-body-sentinel\r\n"}
}

// sentNamespace holds INBOX, a decoy named Sent without the role, and the
// localized Gesendet holding it with messages.
func sentNamespace(messages ...testkit.MessageSeed) testkit.StatefulOptions {
	return testkit.StatefulOptions{Mailboxes: []testkit.MailboxSeed{
		{Name: "INBOX", Messages: []testkit.MessageSeed{sentSeed(1, weeklyHeader)}},
		{Name: "Sent", Messages: []testkit.MessageSeed{sentSeed(1, weeklyHeader)}},
		{Name: "Gesendet", Attributes: []string{`\Sent`}, UIDValidity: sentCheckUIDValidity, Messages: messages},
	}, RefuseEmptyUIDSearch: true}
}

var (
	weeklyCheck  = SentCheck{Subject: "Weekly report ✓", To: []string{"alice@croton.test", "bob@croton.test"}}
	weeklyHeader = sentHeader(weeklyCheck.Subject, "alice@croton.test, bob@croton.test")
)

func sentUIDs(t *testing.T, adapter *Adapter, result SentCheckResult) []uint32 {
	t.Helper()
	uids := []uint32{}
	for _, match := range result.Matches {
		payload, err := adapter.decodeMessageID(match.ID)
		if err != nil || payload.Mailbox != "Gesendet" || payload.UIDValidity != sentCheckUIDValidity {
			t.Fatalf("match %+v has identity %+v, %v", match, payload, err)
		}
		uids = append(uids, payload.UID)
	}
	return uids
}

// TestCheckSentMessage pins check_sent_message's Bridge contract: one login
// reads the newest 20 UIDs of the one mailbox a fresh LIST marks \Sent with
// read-only commands, compares decoded headers locally, and reports only
// what it could compare.
func TestCheckSentMessage(t *testing.T) {
	ctx := context.Background()

	t.Run("Outcomes", func(t *testing.T) {
		server, adapter := startReadPool(t, BoundsPatch{}, sentNamespace(
			sentSeed(1, weeklyHeader),
			sentSeed(2, weeklyHeader),
			sentSeed(3, sentHeader("Single", "alice@croton.test, bob@croton.test")),
			sentSeed(4, "From: Owner <owner@croton.test>\r\nTo: Alice <alice@CROTON.test>,\r\n \"Bob, B.\" <bob@croton.TEST>\r\nDate: Wed, 02 Dec 2026 10:00:00 +0000\r\nSubject: =?UTF-8?Q?Weekly_report_=E2=9C=93?=\r\n"),
			sentSeed(5, weeklyHeader),
			sentSeed(6, sentHeader("Single copied", "alice@croton.test")+"Cc: bob@croton.test\r\n"),
			sentSeed(7, sentHeader(" padded ", "alice@croton.test, bob@croton.test")),
		))
		// A first call opens the session, so the second shows only its own
		// commands.
		if _, err := adapter.CheckSentMessage(ctx, weeklyCheck); err != nil {
			t.Fatal(err)
		}
		mark := len(server.Commands())

		// Four of seven match, so the three newest are returned and the
		// fourth is left out.
		result, err := adapter.CheckSentMessage(ctx, weeklyCheck)
		if err != nil || result.Status != SentAmbiguous || !slices.Equal(sentUIDs(t, adapter, result), []uint32{5, 4, 2}) || result.Inspected != 7 || !result.Truncated {
			t.Fatalf("ambiguous = %+v, %v", result, err)
		}
		if dates := []string{result.Matches[0].Date, result.Matches[1].Date}; !slices.Equal(dates, []string{"2026-12-01T09:00:00Z", "2026-12-02T10:00:00Z"}) {
			t.Fatalf("dates = %v", dates)
		}
		verbs := verbsSince(server, mark)
		if len(verbs) != 5 || verbs["LIST"] != 1 || verbs["EXAMINE"] != 1 || verbs["UID SEARCH"] != 1 || verbs["UID FETCH"] != 7 || verbs["NOOP"] != 1 {
			t.Fatalf("commands = %v, want one LIST, EXAMINE and UID SEARCH, seven UID FETCH and a closing NOOP", verbs)
		}
		for _, command := range server.Commands()[mark:] {
			if raw := strings.ToUpper(command.Raw); strings.Contains(raw, "FETCH") && !strings.Contains(raw, "BODY.PEEK[HEADER]<0.") || strings.Contains(raw, "INBOX") || strings.Contains(raw, `"SENT"`) {
				t.Fatalf("unexpected command %q", command.Raw)
			}
		}

		// A subject differing only in outer whitespace, or mailboxes only in
		// case, may be a rewritten copy: neither a match nor an absence.
		for name, test := range map[string]struct {
			check     SentCheck
			status    SentStatus
			uids      []uint32
			truncated bool
		}{
			"One":        {SentCheck{Subject: "Single", To: []string{"alice@croton.test", "bob@croton.test"}}, SentMatched, []uint32{3}, false},
			"None":       {SentCheck{Subject: "Weekly report", To: weeklyCheck.To}, SentNotSeen, []uint32{}, false},
			"Spaces":     {SentCheck{Subject: " padded ", To: weeklyCheck.To}, SentMatched, []uint32{7}, false},
			"Trimmed":    {SentCheck{Subject: "padded", To: weeklyCheck.To}, SentNotSeen, []uint32{}, true},
			"Order":      {SentCheck{Subject: "Single", To: []string{"bob@croton.test", "alice@croton.test"}}, SentNotSeen, []uint32{}, false},
			"Similar":    {SentCheck{Subject: "Single", To: []string{"alice+x@croton.test", "bob@croton.test"}}, SentNotSeen, []uint32{}, false},
			"LocalCase":  {SentCheck{Subject: "Single", To: []string{"Alice@croton.test", "bob@croton.test"}}, SentNotSeen, []uint32{}, true},
			"Role":       {SentCheck{Subject: "Single copied", To: []string{"alice@croton.test", "bob@croton.test"}}, SentNotSeen, []uint32{}, false},
			"Cc":         {SentCheck{Subject: "Single copied", To: []string{"alice@croton.test"}, Cc: []string{"bob@croton.test"}}, SentMatched, []uint32{6}, false},
			"CcIgnored":  {SentCheck{Subject: "Single copied", To: []string{"alice@croton.test"}}, SentMatched, []uint32{6}, false},
			"CcNone":     {SentCheck{Subject: "Single copied", To: []string{"alice@croton.test"}, Cc: []string{}}, SentNotSeen, []uint32{}, false},
			"CcEmpty":    {SentCheck{Subject: "Single", To: weeklyCheck.To, Cc: []string{}}, SentMatched, []uint32{3}, false},
			"From":       {SentCheck{Subject: "Single", To: weeklyCheck.To, From: "owner@CROTON.TEST"}, SentMatched, []uint32{3}, false},
			"OtherFrom":  {SentCheck{Subject: "Single", To: weeklyCheck.To, From: "other@croton.test"}, SentNotSeen, []uint32{}, false},
			"SubjectRaw": {SentCheck{Subject: "=?UTF-8?B?U2luZ2xl?=", To: weeklyCheck.To}, SentNotSeen, []uint32{}, false},
		} {
			t.Run(name, func(t *testing.T) {
				result, err := adapter.CheckSentMessage(ctx, test.check)
				if err != nil || result.Status != test.status || !slices.Equal(sentUIDs(t, adapter, result), test.uids) || result.Inspected != 7 || result.Truncated != test.truncated {
					t.Fatalf("result = %+v, %v; want %s %v of 7, truncated %v", result, err, test.status, test.uids, test.truncated)
				}
			})
		}
	})

	// A header that is cut or malformed cannot match and marks the result
	// truncated, as does one holding a compared field that is repeated or
	// does not decode cleanly, unless another field certainly differs.
	t.Run("Uncertain", func(t *testing.T) {
		to := "To: alice@croton.test, bob@croton.test\r\n"
		subject := "Subject: " + encodedWords(weeklyCheck.Subject) + "\r\n"
		for name, test := range map[string]struct {
			header    string
			truncated bool
		}{
			"Subjects":     {to + subject + subject, true},
			"Recipients":   {to + to + subject, true},
			"BadTo":        {"To: alice@croton.test,, <bob@croton.test\r\n" + subject, true},
			"BadWord":      {to + "Subject: =?UTF-8?X?V2Vla2x5?= report\r\n", true},
			"Unterminated": {to + "Subject: =?UTF-8?B?V2Vla2x5 report\r\n", true},
			"Glued":        {to + "Subject: Weekly=?UTF-8?Q?_report_=E2=9C=93?=\r\n", true},
			"SplitRune":    {to + "Subject: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("Weekly report \xe2")) + "?= =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("\x9c\x93")) + "?=\r\n", true},
			"BareCR":       {to + "Subject: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("Weekly ")) + "?=\r=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("report ✓")) + "?=\r\n", true},
			"NoBreakSpace": {to + "Subject: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("Weekly")) + "?=\u00a0report ✓\r\n", true},
			"AsciiAlias":   {to + "Subject: =?ANSI_X3.4-1968?Q?Weekly_report_=E9?=\r\n", true},
			"BrowserAlias": {to + "Subject: =?ascii?Q?Weekly_report_=E9?=\r\n", true},
			"LongWord":     {to + "Subject: =?UTF-8?Q?" + strings.Repeat("w", 64) + "?=\r\n", true},
			"GBLossy":      {to + "Subject: =?GB18030?B?" + base64.StdEncoding.EncodeToString([]byte("Weekly report \x81 ")) + "?=\r\n", true},
			"AsciiLossy":   {to + "Subject: =?US-ASCII?Q?Weekly_report_=E2=9C=93?=\r\n", true},
			"Lossy":        {to + "Subject: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("Weekly report \xff")) + "?=\r\n", true},
			"Control":      {to + "Subject: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("Weekly report ✓\x00")) + "?=\r\n", true},
			"Fields":       {to + "not a field\r\n" + subject, true},
			"Cut":          {to + subject + "X-Padding: " + strings.Repeat("p", 2000) + "\r\n", true},
			"Differs":      {"To: alice@croton.test,, <bob@croton.test\r\nSubject: Other\r\n", false},
		} {
			t.Run(name, func(t *testing.T) {
				_, adapter := startReadPool(t, BoundsPatch{MaxHeaderBytes: Int(1024)}, sentNamespace(sentSeed(1, test.header)))
				check := weeklyCheck
				// Each of these would decode to its own subject if the word
				// were accepted.
				check.Subject = cmp.Or(map[string]string{
					"NoBreakSpace": "Weekly\u00a0report ✓",
					"AsciiAlias":   "Weekly report é",
					"BrowserAlias": "Weekly report é",
					"LongWord":     strings.Repeat("w", 64),
				}[name], check.Subject)
				result, err := adapter.CheckSentMessage(ctx, check)
				if err != nil || result.Status != SentNotSeen || len(result.Matches) != 0 || result.Inspected != 1 || result.Truncated != test.truncated {
					t.Fatalf("result = %+v, %v; want not_seen of 1, truncated %v", result, err, test.truncated)
				}
			})
		}
	})

	// Only the newest 20 UIDs, within at most eight 100-UID windows, are
	// inspected; older mail is reported as unexamined, never as absent.
	t.Run("Older", func(t *testing.T) {
		var messages []testkit.MessageSeed
		for uid := range uint32(25) {
			messages = append(messages, sentSeed(uid+1, sentHeader(fmt.Sprintf("Older %d", uid+1), "alice@croton.test")))
		}
		_, adapter := startReadPool(t, BoundsPatch{}, sentNamespace(messages...))
		for subject, want := range map[string]SentStatus{"Older 1": SentNotSeen, "Older 6": SentMatched} {
			result, err := adapter.CheckSentMessage(ctx, SentCheck{Subject: subject, To: []string{"alice@croton.test"}})
			if err != nil || result.Status != want || result.Inspected != 20 || !result.Truncated {
				t.Fatalf("%s = %+v, %v; want %s of 20, truncated", subject, result, err, want)
			}
		}

		_, adapter = startReadPool(t, BoundsPatch{}, sentNamespace(sentSeed(1, weeklyHeader), sentSeed(2000, weeklyHeader)))
		result, err := adapter.CheckSentMessage(ctx, weeklyCheck)
		if err != nil || result.Status != SentMatched || !slices.Equal(sentUIDs(t, adapter, result), []uint32{2000}) || result.Inspected != 1 || !result.Truncated {
			t.Fatalf("sparse = %+v, %v; want UID 2000 of 1, truncated", result, err)
		}
	})

	t.Run("Empty", func(t *testing.T) {
		server, adapter := startReadPool(t, BoundsPatch{}, sentNamespace())
		mark := len(server.Commands())
		result, err := adapter.CheckSentMessage(ctx, weeklyCheck)
		if err != nil || result.Status != SentNotSeen || len(result.Matches) != 0 || result.Inspected != 0 || result.Truncated {
			t.Fatalf("empty = %+v, %v", result, err)
		}
		if verbs := verbsSince(server, mark); verbs["UID SEARCH"] != 0 || verbs["UID FETCH"] != 0 || verbs["EXAMINE"] != 1 {
			t.Fatalf("empty Sent commands = %v", verbs)
		}
	})

	// Without exactly one selectable \Sent holder the check fails before
	// any EXAMINE, never falling back to a name.
	t.Run("Role", func(t *testing.T) {
		weekly := sentSeed(1, weeklyHeader)
		for name, mailboxes := range map[string][]testkit.MailboxSeed{
			"Missing":    {{Name: "INBOX"}, {Name: "Sent", Messages: []testkit.MessageSeed{weekly}}},
			"Noselect":   {{Name: "INBOX"}, {Name: "Sent", Attributes: []string{`\Sent`, `\Noselect`}, Messages: []testkit.MessageSeed{weekly}}},
			"Ambiguous":  {{Name: "INBOX"}, {Name: "Sent", Attributes: []string{`\Sent`}, Messages: []testkit.MessageSeed{weekly}}, {Name: "Gesendet", Attributes: []string{`\Sent`}, Messages: []testkit.MessageSeed{weekly}}},
			"ListedTwic": {{Name: "INBOX"}, {Name: "Gesendet", Attributes: []string{`\Sent`}, ListedTwice: true, Messages: []testkit.MessageSeed{weekly}}},
		} {
			t.Run(name, func(t *testing.T) {
				server, adapter := startReadPool(t, BoundsPatch{}, testkit.StatefulOptions{Mailboxes: mailboxes})
				mark := len(server.Commands())
				if _, err := adapter.CheckSentMessage(ctx, weeklyCheck); CodeOf(err) != CodeMailboxNotFound {
					t.Fatalf("err = %v, want %s", err, CodeMailboxNotFound)
				}
				if verbs := verbsSince(server, mark); verbs["EXAMINE"] != 0 || verbs["LIST"] == 0 {
					t.Fatalf("commands = %v, want a LIST and no EXAMINE", verbs)
				}
			})
		}
	})

	// A literal U+FFFD that a UTF-8 word carries intact is text like any
	// other.
	t.Run("Charsets", func(t *testing.T) {
		to := "To: alice@croton.test, bob@croton.test\r\n"
		for name, test := range map[string]struct{ subject, header string }{
			"UTF8Replacement": {"Weekly \uFFFD report", sentHeader("Weekly \uFFFD report", "alice@croton.test, bob@croton.test")},
			// GB18030 encodes U+FFFD as 84 31 A4 37.
			"GB18030Replacement": {"Weekly \uFFFD report", to + "Subject: =?GB18030?B?" + base64.StdEncoding.EncodeToString([]byte("Weekly \x84\x31\xa4\x37 report")) + "?=\r\n"},
			// ESC $ @ designates JIS X 0208-1978, which encoders no longer
			// write.
			"ISO2022JP1978": {"Weekly 日本", to + "Subject: =?ISO-2022-JP?B?" + base64.StdEncoding.EncodeToString([]byte("Weekly \x1b$@F|K\\\x1b(B")) + "?=\r\n"},
			"LongestWord":   {strings.Repeat("w", 63), to + "Subject: =?UTF-8?Q?" + strings.Repeat("w", 63) + "?=\r\n"},
		} {
			t.Run(name, func(t *testing.T) {
				check := SentCheck{Subject: test.subject, To: weeklyCheck.To}
				_, adapter := startReadPool(t, BoundsPatch{}, sentNamespace(sentSeed(1, test.header)))
				result, err := adapter.CheckSentMessage(ctx, check)
				if err != nil || result.Status != SentMatched || !slices.Equal(sentUIDs(t, adapter, result), []uint32{1}) || result.Truncated {
					t.Fatalf("result = %+v, %v; want UID 1 matched, not truncated", result, err)
				}
			})
		}
	})

	// A last reply cut before its tagged line feed fails the check: here the
	// one message leaves after EXAMINE, so an empty UID SEARCH is the last
	// lookup command.
	t.Run("CutLastReply", func(t *testing.T) {
		var server *testkit.Server
		var remove sync.Once
		seeds := sentNamespace(sentSeed(1, sentHeader("Other", "alice@croton.test")))
		seeds.RefuseEmptyUIDSearch = false
		seeds.BeforeUIDSearch = func() {
			remove.Do(func() {
				if err := server.RemoveMessage("Gesendet", 1); err != nil {
					t.Error(err)
				}
			})
		}
		server, adapter := startReadPool(t, BoundsPatch{}, seeds)
		if _, err := server.InjectFault(testkit.MutationFault{Command: "UID SEARCH", Truncate: true}); err != nil {
			t.Fatal(err)
		}
		if result, err := adapter.CheckSentMessage(ctx, weeklyCheck); err == nil {
			t.Fatalf("result = %+v, want an error", result)
		}
	})

	// A single transport failure is the check's error, never not_seen, and
	// no second login replays it.
	for name, fault := range map[string]testkit.MutationFault{
		"DroppedExamine":  {Command: "EXAMINE"},
		"TruncatedSearch": {Command: "UID SEARCH", Truncate: true},
	} {
		t.Run(name, func(t *testing.T) {
			server, adapter := startReadPool(t, BoundsPatch{}, sentNamespace(sentSeed(1, sentHeader("Other", "alice@croton.test"))))
			if _, err := adapter.CheckSentMessage(ctx, weeklyCheck); err != nil {
				t.Fatal(err)
			}
			if _, err := server.InjectFault(fault); err != nil {
				t.Fatal(err)
			}
			mark := len(server.Commands())
			if result, err := adapter.CheckSentMessage(ctx, weeklyCheck); err == nil {
				t.Fatalf("result = %+v, want an error", result)
			}
			if verbs := verbsSince(server, mark); verbs["LOGIN"] != 0 || verbs["LIST"] != 1 || verbs["EXAMINE"] != 1 {
				t.Fatalf("commands = %v, want one attempt on the open session", verbs)
			}
		})
	}
}
