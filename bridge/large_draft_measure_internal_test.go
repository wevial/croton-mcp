package bridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime/quotedprintable"
	"net/mail"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/internal/testkit"
)

// The measured draft holds one 15 MiB file, far over the public save limits,
// which it reaches by driving the session below them.
const (
	largeDraftFileBytes = 15 << 20
	largeDraftMailbox   = "Drafts"
	largeDraftTimeout   = 150 * time.Second
	// largeDraftBoundary is never written by quoted-printable or base64.
	largeDraftBoundary = "=_SYNTHETICLARGEDRAFT"
)

var (
	errDraftNotAccepted = errors.New("APPEND not accepted")
	errDraftFileDiffers = errors.New("reopened file bytes differ")
)

// largeDraft is one deterministic synthetic draft: the MIME Croton appends
// and the values a reopen must find in it.
type largeDraft struct {
	message  string
	from     string
	to       []string
	text     string
	filename string
	file     []byte
}

// newLargeDraft builds a multipart draft laid out as serializeForward lays
// out one file, from an approved address other than the login to four
// recipients, with quoted-printable text and one 15 MiB file of seeded
// pseudorandom octets. Its headers and boundary are fixed.
func newLargeDraft() largeDraft {
	draft := largeDraft{
		from:     "approved-sender@croton.test",
		to:       []string{"first@croton.test", "second@croton.test", "third@croton.test", "fourth@croton.test"},
		text:     "Synthetic large draft measurement: one file = 15 MiB.\r\nNo real mail \u2014 synthetic only.\r\n",
		filename: "synthetic-measurement.bin",
		file:     make([]byte, largeDraftFileBytes),
	}
	_, _ = rand.NewChaCha8([32]byte{'c', 'r', 'o', 't', 'o', 'n'}).Read(draft.file)

	var wire strings.Builder
	fmt.Fprintf(&wire, "From: %s\r\nTo: %s\r\n", draft.from, strings.Join(draft.to, ",\r\n "))
	wire.WriteString("Date: Sat, 19 Dec 2026 12:00:00 +0000\r\nMessage-ID: <large-draft@croton.invalid>\r\n" +
		"Subject: Synthetic large draft\r\nMIME-Version: 1.0\r\n")
	fmt.Fprintf(&wire, "Content-Type: multipart/mixed; boundary=\"%s\"\r\n\r\n--%s\r\n", largeDraftBoundary, largeDraftBoundary)
	wire.WriteString("Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&wire)
	_, _ = qp.Write([]byte(draft.text))
	_ = qp.Close()
	fmt.Fprintf(&wire, "\r\n--%s\r\nContent-Type: application/octet-stream\r\n"+
		"Content-Disposition: attachment; filename=\"%s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n", largeDraftBoundary, draft.filename)
	encoded := base64.StdEncoding.EncodeToString(draft.file)
	for start := 0; start < len(encoded); start += 76 {
		if start > 0 {
			wire.WriteString("\r\n")
		}
		wire.WriteString(encoded[start:min(start+76, len(encoded))])
	}
	fmt.Fprintf(&wire, "\r\n--%s--\r\n", largeDraftBoundary)
	draft.message = wire.String()
	return draft
}

// largeDraftSample is one sanitized measurement: byte counts, timings and
// bytes allocated, never content. Allocations are process-wide, so they
// include the in-process synthetic peer and TLS on both ends.
type largeDraftSample struct {
	mimeOctets  int
	fileBytes   int
	appendTime  time.Duration
	reopenTime  time.Duration
	appendAlloc uint64
	reopenAlloc uint64
}

// reopenedDraft is what one fresh EXAMINE and PEEK fetches by UID returned.
type reopenedDraft struct {
	header    []byte
	structure bodyStructure
	text      []byte
	file      []byte
}

// openLargeDraftPeer starts a synthetic peer whose Drafts takes one APPEND
// of up to limit octets and logs a Croton IMAP session into it with
// synthetic credentials, over loopback TLS pinned to its key. beforeReopen,
// when set, runs before the peer answers the reopening EXAMINE.
func openLargeDraftPeer(tb testing.TB, limit int, beforeReopen func(*testkit.Server)) (*testkit.Server, *imapSession) {
	tb.Helper()
	var server *testkit.Server
	options := testkit.StatefulOptions{UIDPlus: true, MaxAppendBytes: limit, Mailboxes: []testkit.MailboxSeed{
		{Name: "INBOX"},
		{Name: largeDraftMailbox, Attributes: []string{`\Drafts`}},
	}}
	if beforeReopen != nil {
		options.BeforeExamine = func() { beforeReopen(server) }
	}
	server, err := testkit.Start(testkit.Options{Mode: testkit.ImplicitTLS, Stateful: &options})
	if err != nil {
		tb.Fatalf("start synthetic peer: %v", err)
	}
	tb.Cleanup(func() { _ = server.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	connection, err := Dial(ctx, readPoolConfig(tb, server, BoundsPatch{}))
	if err != nil {
		tb.Fatalf("Dial: %v", err)
	}
	session, err := newIMAPSession(ctx, connection)
	if err != nil {
		tb.Fatalf("newIMAPSession: %v", err)
	}
	tb.Cleanup(func() { _ = session.Abort() })
	if err := session.Authenticate(ctx, Credentials{Username: []byte("owner@croton.test"), Password: []byte("synthetic-password")}); err != nil {
		tb.Fatalf("Authenticate: %v", err)
	}
	return server, session
}

// appendCommands counts the APPEND commands the peer received.
func appendCommands(server *testkit.Server) int {
	appends := 0
	for _, command := range server.Commands() {
		if command.Name == "APPEND" {
			appends++
		}
	}
	return appends
}

// measureLargeDraft takes one checked sample. It sends draft as one APPEND
// and times it to its tagged completion, then times its reopening on a
// fresh EXAMINE of Drafts: one BODYSTRUCTURE, the root header, the text and
// the file, each a PEEK by the UID that STATUS gave the APPEND. With b, only
// those two phases are timed. Any failure ends the sample unretried and
// reports no measurement.
func measureLargeDraft(ctx context.Context, b *testing.B, server *testkit.Server, session *imapSession, draft largeDraft) (largeDraftSample, error) {
	before, err := session.Status(ctx, largeDraftMailbox)
	if err != nil {
		return largeDraftSample{}, fmt.Errorf("STATUS before APPEND: %w", err)
	}

	if b != nil {
		b.ResetTimer()
	}
	var start, appended, end runtime.MemStats
	runtime.ReadMemStats(&start)
	began := time.Now()
	final, err := session.AppendDraft(ctx, largeDraftMailbox, draft.message, make(chan struct{}))
	appendTime := time.Since(began)
	if err != nil {
		return largeDraftSample{}, fmt.Errorf("%w (final write began: %t): %w", errDraftNotAccepted, final, err)
	}
	runtime.ReadMemStats(&appended)

	began = time.Now()
	reopened, err := reopenDraft(ctx, session, before)
	reopenTime := time.Since(began)
	if err != nil {
		return largeDraftSample{}, err
	}
	runtime.ReadMemStats(&end)
	if b != nil {
		b.StopTimer()
	}

	if err := draft.check(server, reopened); err != nil {
		return largeDraftSample{}, err
	}
	return largeDraftSample{
		mimeOctets:  len(server.Appended()[0]),
		fileBytes:   len(draft.file),
		appendTime:  appendTime,
		reopenTime:  reopenTime,
		appendAlloc: appended.TotalAlloc - start.TotalAlloc,
		reopenAlloc: end.TotalAlloc - appended.TotalAlloc,
	}, nil
}

func reopenDraft(ctx context.Context, session *imapSession, before MailboxStatus) (reopenedDraft, error) {
	snapshot, err := session.Examine(ctx, largeDraftMailbox)
	if err != nil {
		return reopenedDraft{}, fmt.Errorf("EXAMINE: %w", err)
	}
	if snapshot.UIDValidity != before.UIDValidity || snapshot.UIDNext != before.UIDNext+1 || int(snapshot.Messages) != before.Messages+1 {
		return reopenedDraft{}, errors.New("EXAMINE does not show exactly the appended draft")
	}
	uid := before.UIDNext

	var reopened reopenedDraft
	if reopened.structure, err = session.fetchUIDStructure(ctx, uid); err != nil {
		return reopenedDraft{}, fmt.Errorf("BODYSTRUCTURE: %w", err)
	}
	root, ok := reopened.structure.(*multiPartStructure)
	if !ok || len(root.Children) != 2 {
		return reopenedDraft{}, errors.New("reopened draft is not text and one file")
	}
	textPart, textOK := root.Children[0].(*singlePartStructure)
	filePart, fileOK := root.Children[1].(*singlePartStructure)
	if !textOK || !fileOK {
		return reopenedDraft{}, errors.New("reopened draft is not text and one file")
	}
	if reopened.header, err = session.fetchMIMEHeader(ctx, uid, nil, maxControlResponseBytes); err != nil {
		return reopenedDraft{}, fmt.Errorf("header: %w", err)
	}
	// One octet more than declared shows a section longer than its structure.
	if reopened.text, err = session.UIDFetchBody(ctx, uid, []int{1}, int(textPart.Size)+1); err != nil {
		return reopenedDraft{}, fmt.Errorf("text: %w", err)
	}
	if reopened.file, err = session.UIDFetchBody(ctx, uid, []int{2}, int(filePart.Size)+1); err != nil {
		return reopenedDraft{}, fmt.Errorf("file: %w", err)
	}
	if len(reopened.text) != int(textPart.Size) || len(reopened.file) != int(filePart.Size) {
		return reopenedDraft{}, errors.New("reopened section length differs from its structure")
	}
	return reopened, nil
}

// check requires that the peer read exactly one APPEND and retained exactly
// its literal, and that the reopened sections, which the peer derived from
// that literal, carry the draft's From, its recipients in order, its text,
// its filename and its file's decoded bytes.
func (draft largeDraft) check(server *testkit.Server, reopened reopenedDraft) error {
	appends := appendCommands(server)
	literals := server.Appended()
	if appends != 1 || len(literals) != 1 {
		return fmt.Errorf("peer saw %d APPEND commands and %d literals, want one", appends, len(literals))
	}
	if len(literals[0]) != len(draft.message) || literals[0] != draft.message {
		return fmt.Errorf("retained literal of %d octets differs from the %d sent", len(literals[0]), len(draft.message))
	}

	header, err := mail.ReadMessage(bytes.NewReader(reopened.header))
	if err != nil {
		return fmt.Errorf("reopened header: %w", err)
	}
	from, err := mail.ParseAddress(header.Header.Get("From"))
	if err != nil || from.Address != draft.from {
		return errors.New("reopened From differs")
	}
	to, err := mail.ParseAddressList(header.Header.Get("To"))
	if err != nil || !slices.EqualFunc(to, draft.to, func(address *mail.Address, want string) bool { return address.Address == want }) {
		return errors.New("reopened recipients differ or are out of order")
	}

	text, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(reopened.text)))
	if err != nil || string(text) != draft.text {
		return errors.New("reopened text differs")
	}
	file := reopened.structure.(*multiPartStructure).Children[1].(*singlePartStructure)
	if disposition := file.Disposition(); disposition == nil || !strings.EqualFold(disposition.Value, "attachment") || file.Filename() != draft.filename {
		return errors.New("reopened filename differs")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(strings.ReplaceAll(string(reopened.file), "\r\n", ""))
	if err != nil || !bytes.Equal(decoded, draft.file) {
		return errDraftFileDiffers
	}
	return nil
}

// A refused APPEND, a reopen that returns less than was stored or a file
// byte changed in store fails its one sample, with no second APPEND.
func TestLargeDraftMeasurement(t *testing.T) {
	draft := newLargeDraft()

	// storedDraft replaces the stored draft with change applied to it.
	storedDraft := func(change func(string) string) func(*testkit.Server) {
		return func(server *testkit.Server) {
			state, ok := server.MailboxSnapshot(largeDraftMailbox)
			if !ok || len(state.Messages) != 1 {
				return
			}
			_ = server.SetMessageBody(largeDraftMailbox, state.Messages[0].UID, change(state.Messages[0].Body))
		}
	}

	t.Run("Invalid", func(t *testing.T) {
		for _, test := range []struct {
			name         string
			beforeReopen func(*testkit.Server)
			refuse       bool
			want         error
			// literals is how many APPEND literals the peer read.
			literals int
		}{
			{name: "TaggedRefusal", refuse: true, want: errDraftNotAccepted},
			{name: "TruncatedReopen", want: errDraftFileDiffers, literals: 1, beforeReopen: storedDraft(func(body string) string { return body[:len(body)/2] })},
			{name: "ChangedFileByte", want: errDraftFileDiffers, literals: 1, beforeReopen: storedDraft(func(body string) string {
				// Swap one base64 digit midway through the file for another.
				index := strings.LastIndex(body, "\r\n\r\n") + 4
				index += (len(body) - index) / 2
				for body[index] == '\r' || body[index] == '\n' {
					index++
				}
				digit := byte('A')
				if body[index] == 'A' {
					digit = 'B'
				}
				return body[:index] + string(digit) + body[index+1:]
			})},
		} {
			t.Run(test.name, func(t *testing.T) {
				server, session := openLargeDraftPeer(t, len(draft.message), test.beforeReopen)
				if test.refuse {
					if _, err := server.InjectFault(testkit.MutationFault{Command: "APPEND", Refuse: true}); err != nil {
						t.Fatalf("InjectFault: %v", err)
					}
				}
				ctx, cancel := context.WithTimeout(context.Background(), largeDraftTimeout)
				defer cancel()

				sample, err := measureLargeDraft(ctx, nil, server, session, draft)
				if !errors.Is(err, test.want) || sample != (largeDraftSample{}) {
					t.Fatalf("measureLargeDraft = %+v, %v, want a failed sample: %v", sample, err, test.want)
				}
				// The refusal is the tagged NO, before the literal was sent.
				if test.refuse && CodeOf(err) != CodeIMAPCommand {
					t.Fatalf("refused APPEND = %v, want %s", err, CodeIMAPCommand)
				}
				if appends, literals := appendCommands(server), len(server.Appended()); appends != 1 || literals != test.literals {
					t.Fatalf("peer saw %d APPEND commands and %d literals, want one and %d", appends, literals, test.literals)
				}
			})
		}
	})
}

// BenchmarkLargeDraftRoundTrip measures one 15 MiB-file draft APPEND and
// reopen against a synthetic peer, not Proton Bridge. It takes exactly one
// sample: run it with -benchtime=1x. Building the draft, starting the peer
// and logging in are not timed, and nor are the checks.
func BenchmarkLargeDraftRoundTrip(b *testing.B) {
	draft := newLargeDraft()

	sample := func(b *testing.B) largeDraftSample {
		if b.N != 1 {
			b.Skip("takes one sample only: run with -benchtime=1x")
		}
		server, session := openLargeDraftPeer(b, len(draft.message), nil)
		ctx, cancel := context.WithTimeout(context.Background(), largeDraftTimeout)
		defer cancel()

		measured, err := measureLargeDraft(ctx, b, server, session, draft)
		if err != nil {
			b.Fatalf("large draft round trip: %v", err)
		}
		return measured
	}

	// One complete APPEND, reopened, is accepted and intact.
	b.Run("Intact", func(b *testing.B) { sample(b) })

	// A valid sample reports byte counts, timings and allocations, with no
	// threshold.
	b.Run("Metrics", func(b *testing.B) {
		measured := sample(b)
		b.ReportMetric(float64(measured.mimeOctets), "mime-octets")
		b.ReportMetric(float64(measured.fileBytes), "file-bytes")
		b.ReportMetric(float64(measured.appendTime.Nanoseconds()), "append-ns")
		b.ReportMetric(float64(measured.reopenTime.Nanoseconds()), "reopen-ns")
		b.ReportMetric(float64(measured.appendAlloc), "append-B")
		b.ReportMetric(float64(measured.reopenAlloc), "reopen-B")
		b.Logf("synthetic loopback TLS peer, not Proton Bridge: %d MIME octets with a %d-byte file; APPEND %v, reopen %v; "+
			"%d and %d bytes allocated, the in-process peer included; not a latency threshold",
			measured.mimeOctets, measured.fileBytes, measured.appendTime, measured.reopenTime, measured.appendAlloc, measured.reopenAlloc)
	})
}
