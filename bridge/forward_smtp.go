package bridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"
)

const forwardNotSubmitted = "not_submitted"

// Sender returns the login authenticated on a leased Bridge session and that
// session's lifetime. A session Bridge already closed is reopened first.
// SubmitForward, AppendDraft and EditDraft run on that same session and
// refuse a message composed for them once either has changed.
func (adapter *Adapter) Sender(ctx context.Context) (string, <-chan struct{}, error) {
	var login string
	var closed <-chan struct{}
	err := adapter.execute(ctx, "sender", func(_ context.Context, worker *bridgeWorker) error {
		if !sessionOpen(worker.connectionClosed) {
			return errorCode(CodeBridgeUnreachable)
		}
		login, closed = worker.login, worker.connectionClosed
		return nil
	})
	return login, closed, err
}

// DraftSender returns the From that create_draft, edit_draft and send_draft
// use while login is authenticated: login itself when from is empty or names
// login, otherwise the address of login's writes.draftSenders entry that
// from names, matching local parts exactly and domains in any case. Only the
// owner's configuration approves an address; mail never does.
func (adapter *Adapter) DraftSender(login, from string) (string, bool) {
	owner, ok := CanonicalForwardMailbox(login)
	if !ok {
		return "", false
	}
	if from == "" {
		return login, true
	}
	address, ok := CanonicalForwardMailbox(from)
	switch {
	case !ok:
		return "", false
	case address == owner:
		return login, true
	case slices.Contains(adapter.config.DraftSenders, DraftSender{Login: owner, Address: address}):
		return address, true
	}
	return "", false
}

// ExposesDraftSenders reports the owner's writes.exposeDraftSenders opt-in.
func (adapter *Adapter) ExposesDraftSenders() bool {
	return adapter.config.ExposeDraftSenders
}

// DraftSenders returns the login authenticated on a leased Bridge session
// and, in configuration order, every address writes.draftSenders approves
// for it, local parts as the owner spelled them. It issues no command after
// LOGIN. A remote call reads the login only through its write guard, so a
// grant lost while the call waited for the session discloses nothing. The
// list is a snapshot: DraftSender still decides each save and submission.
func (adapter *Adapter) DraftSenders(ctx context.Context) (string, []string, error) {
	var login string
	err := adapter.execute(ctx, "draft_senders", func(_ context.Context, worker *bridgeWorker) error {
		if !sessionOpen(worker.connectionClosed) {
			return errorCode(CodeBridgeUnreachable)
		}
		if !DispatchWrite(ctx, func() { login = worker.login }) {
			return errorCode(CodeAccessDenied)
		}
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	owner, ok := CanonicalForwardMailbox(login)
	if !ok {
		return "", nil, errorCode(CodeUnsupported)
	}
	alternates := []string{}
	for _, sender := range adapter.config.DraftSenders {
		if sender.Login == owner {
			alternates = append(alternates, sender.Address)
		}
	}
	return login, alternates, nil
}

// sendsAs reports whether a message composed while login is authenticated
// may carry sender as its From and envelope sender.
func (adapter *Adapter) sendsAs(login, sender string) bool {
	approved, ok := adapter.DraftSender(login, sender)
	return ok && approved == sender
}

// ValidateSubmission checks SMTP settings against the validated IMAP host.
func (adapter *Adapter) ValidateSubmission(cfg ForwardConfig) error {
	return cfg.ValidateSMTP(adapter.config.IMAP.Host)
}

func sessionOpen(closed <-chan struct{}) bool {
	select {
	case <-closed:
		return false
	default:
		return true
	}
}

// SubmitForward spends the reservation while holding the source Bridge
// session, then submits the frozen envelope and MIME in one SMTP transaction.
// Both forwards and composed messages use it. reserve receives the Bridge
// operation context, so its lock wait ends by the command deadline. The SMTP
// transaction, from connect to the final reply, has DraftTimeout and never
// outlasts an earlier deadline of ctx.
// recipients is the ordered envelope; every one must be accepted before DATA.
// login authenticates and must still hold the session; sender is the
// envelope sender, login itself or an address DraftSender approves for it.
// message may be at most MaxDraftMIMEBytes, a saved draft's ceiling; every
// other caller holds its message to its own smaller limit first.
func (adapter *Adapter) SubmitForward(ctx context.Context, cfg ForwardConfig, login, sender string, recipients []string, message string, closed <-chan struct{}, reserve func(context.Context) error) (string, error) {
	if closed == nil || reserve == nil || !ValidForwardMailbox(login) || !adapter.sendsAs(login, sender) || !ValidForwardRecipients(recipients) ||
		len(message) > MaxDraftMIMEBytes || !strings.HasSuffix(message, "\r\n") {
		return "", errorCode(CodeInvalidRequest)
	}

	imap := adapter.config.IMAP
	endpoint, err := ParseLoopbackEndpoint(imap.Host, cfg.SMTPPort)
	if err != nil {
		return "", err
	}
	if !cfg.validTLSMode() {
		return "", errorCode(CodeInvalidConfig)
	}
	trust := imap.TLS
	if cfg.SMTPSPKISHA256 != "" {
		trust = TLSConfig{SPKISHA256: cfg.SMTPSPKISHA256, MinVersion: trust.MinVersion}
	}
	policy, err := NewTLSConfig(trust)
	if err != nil {
		return "", err
	}

	call := ctx
	ctx, cancel := adapter.operationContext(ctx)
	defer cancel()
	worker, release, err := adapter.lease(ctx, "submit_forward", true, closed)
	if err != nil {
		return "", err
	}
	defer release()

	if adapter.closed || worker == nil || worker.session == nil || worker.login != login {
		return "", errorCode(CodeAuthentication)
	}

	creds, err := LoadCredentials(ctx, imap.CredentialCommand, time.Duration(imap.CommandTimeoutMs)*time.Millisecond)
	if err != nil {
		return "", err
	}
	defer creds.Zero()
	if string(creds.Username) != login || slices.Contains(creds.Password, 0) {
		return "", errorCode(CodeAuthentication)
	}

	select {
	case <-closed:
		return "", errorCode(CodeAuthentication)
	case <-ctx.Done():
		return "", errorCode(CodeOperationCanceled)
	default:
	}
	// A remote bearer is rechecked through its guard, but the reservation and
	// its lock wait run outside it, so quota contention never holds the owner's
	// authority. A revocation after this check is caught at the final dot.
	if !DispatchWrite(ctx, func() {}) {
		return "", errorCode(CodeAccessDenied)
	}
	if err := reserve(ctx); err != nil {
		return "", err
	}
	// The source session can close while the reservation waits for its lock,
	// and later during SMTP until the final dot.
	if !sessionOpen(closed) {
		return "", errorCode(CodeAuthentication)
	}

	// Bridge can take as long to confirm a large message as a large draft
	// save, so the transaction takes the draft allowance from here.
	ctx, cancel = context.WithTimeout(call, adapter.DraftTimeout())
	defer cancel()
	dial := net.Dialer{Timeout: time.Duration(imap.ConnectTimeoutMs) * time.Millisecond}
	raw, err := dial.DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		return forwardNotSubmitted, nil
	}
	defer raw.Close()
	stop := closeOnContext(ctx, raw)
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return forwardNotSubmitted, nil
	}

	smtp := smtpSession{conn: raw, reader: bufio.NewReaderSize(raw, maxStartTLSLineBytes+1)}
	if !smtp.authenticate(ctx, policy, cfg.SMTPTLSMode, creds) {
		return forwardNotSubmitted, nil
	}
	// A remote call starts the envelope only while its bearer is authorized and
	// submits the final dot through its guard. Neither check waits for a reply,
	// but a Bridge that stops reading holds the guard until the dot write
	// completes or fails. Without the dot, Bridge discards the message when the
	// connection closes.
	if !DispatchWrite(ctx, func() {}) {
		return "", errorCode(CodeAccessDenied)
	}
	if !sessionOpen(closed) {
		return "", errorCode(CodeAuthentication)
	}
	// Each recipient after the first adds one reply line to the budget, so a
	// To-only envelope keeps the bound it always had.
	smtp.budget.count -= len(recipients) - 1
	if smtp.command("MAIL FROM:<"+sender+">", 250) == nil {
		return forwardNotSubmitted, nil
	}
	// A refused recipient ends the transaction before DATA: closing the
	// connection discards the whole envelope, so no subset is ever sent.
	for _, to := range recipients {
		if smtp.command("RCPT TO:<"+to+">", 250, 251, 252) == nil {
			return forwardNotSubmitted, nil
		}
	}
	if !sessionOpen(closed) {
		return "", errorCode(CodeAuthentication)
	}
	if smtp.command("DATA", 354) == nil {
		return forwardNotSubmitted, nil
	}

	buffered := bufio.NewWriter(smtp.conn)
	data := textproto.NewWriter(buffered).DotWriter()
	if writeChunked(data, message) != nil || buffered.Flush() != nil {
		return OutcomeUnknown, nil
	}
	// The guard can wait for the owner's authority, so check the source
	// session again inside it, immediately before the dot.
	var dotErr error
	live := true
	if !DispatchWrite(ctx, func() {
		if live = sessionOpen(closed); live {
			dotErr = data.Close()
		}
	}) {
		return "", errorCode(CodeAccessDenied)
	}
	if !live {
		return "", errorCode(CodeAuthentication)
	}
	if dotErr != nil || smtp.reply(250) == nil {
		return OutcomeUnknown, nil
	}

	return "accepted", nil
}

// maxWireChunk bounds each write of a frozen message, so delivering it never
// converts the whole message to bytes at once.
const maxWireChunk = 32 << 10

// writeChunked writes message to w through one scratch buffer of at most
// maxWireChunk bytes. The first error or short write stops delivery.
func writeChunked(w io.Writer, message string) error {
	chunk := make([]byte, min(len(message), maxWireChunk))
	for message != "" {
		n := copy(chunk, message)
		written, err := w.Write(chunk[:n])
		if err == nil && written != n {
			err = io.ErrShortWrite
		}
		if err != nil {
			return err
		}
		message = message[n:]
	}
	return nil
}

// Replies share one line, count and byte budget from greeting to acceptance.
type smtpSession struct {
	conn   net.Conn
	reader *bufio.Reader
	budget startTLSResponseBudget
}

func (smtp *smtpSession) reply(allowed ...int) []string {
	var lines []string
	var code int
	for {
		line, n, err := readStartTLSLine(smtp.reader, maxStartTLSLineBytes)
		if err != nil || smtp.budget.add(n) != nil || len(line) < 3 {
			return nil
		}
		status, err := strconv.Atoi(line[:3])
		if err != nil || !slices.Contains(allowed, status) || (len(lines) > 0 && status != code) {
			return nil
		}
		code = status
		rest := line[3:]
		if rest == "" || rest[0] == ' ' {
			return append(lines, strings.TrimPrefix(rest, " "))
		}
		if rest[0] != '-' {
			return nil
		}
		lines = append(lines, rest[1:])
	}
}

func (smtp *smtpSession) command(line string, codes ...int) []string {
	if _, err := io.WriteString(smtp.conn, line+"\r\n"); err != nil {
		return nil
	}
	return smtp.reply(codes...)
}

func (smtp *smtpSession) hasExtension(match func(string) bool) bool {
	lines := smtp.command("EHLO localhost", 250)
	// The first EHLO line identifies the server.
	return len(lines) > 1 && slices.ContainsFunc(lines[1:], match)
}

func (smtp *smtpSession) authenticate(ctx context.Context, policy *tls.Config, mode string, creds Credentials) bool {
	if mode != TLSModeImplicit {
		if smtp.reply(220) == nil {
			return false
		}
		if !smtp.hasExtension(func(ext string) bool { return strings.EqualFold(ext, "STARTTLS") }) {
			return false
		}
		if smtp.command("STARTTLS", 220) == nil || smtp.reader.Buffered() != 0 {
			return false
		}
	}

	secure := tls.Client(smtp.conn, policy)
	if err := secure.HandshakeContext(ctx); err != nil {
		return false
	}
	smtp.conn = secure
	smtp.reader.Reset(secure)
	if mode == TLSModeImplicit && smtp.reply(220) == nil {
		return false
	}

	plain := smtp.hasExtension(func(ext string) bool {
		fields := strings.Fields(strings.ToUpper(ext))
		return len(fields) > 1 && fields[0] == "AUTH" && slices.Contains(fields[1:], "PLAIN")
	})
	if !plain {
		return false
	}

	payload := make([]byte, 1, 2+len(creds.Username)+len(creds.Password))
	payload = append(payload, creds.Username...)
	payload = append(payload, 0)
	payload = append(payload, creds.Password...)
	command := base64.StdEncoding.AppendEncode([]byte("AUTH PLAIN "), payload)
	clear(payload)
	command = append(command, '\r', '\n')
	_, err := smtp.conn.Write(command)
	clear(command)

	return err == nil && smtp.reply(235) != nil
}
