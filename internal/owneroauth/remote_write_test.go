//go:build linux || darwin

package owneroauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	bolt "go.etcd.io/bbolt"
)

func TestRemoteWriteGrant(t *testing.T) {
	settings := Defaults()
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, issuer+path, nil))
		return w
	}
	checkMetadata := func(path string, scopes ...string) {
		t.Helper()
		w := get(path)
		var meta struct {
			Scopes []string `json:"scopes_supported"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &meta) != nil || !slices.Equal(meta.Scopes, scopes) {
			t.Fatalf("unexpected scopes at %s: %v", path, meta.Scopes)
		}
	}
	checkMetadata(AuthorizationMetadataPath(""), ScopeRead)
	startWindow(t, a)
	id := registerClient(t, a, registration{Redirects: []string{nativeRedirect}})
	query := authorizationQuery(id, nativeRedirect)
	requireInvalidScope := func(w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"error":"invalid_scope"}` {
			t.Fatalf("expected invalid_scope (HTTP %d)", w.Code)
		}
	}
	for _, disabled := range []string{ScopeSeen, ScopeMove, ScopeArchive, ScopeTrash, ScopeForward, ScopeSend, ScopeReply, ScopeDraft, ScopeStar, ScopeRestore, ScopeSpam, ScopeLabelApply, ScopeLabelRemove, ScopeReplyAll, ScopeDraftSend, ScopeSendAttachments, ScopeReplyAttachments, ScopeForwardAttachments, ScopeDraftEdit, ScopeDraftDiscard} {
		query.Set("scope", disabled)
		requireInvalidScope(get("/authorize?" + query.Encode()))
	}

	// Omitted writes.enabled permits Seen, Move, Draft, Star, Restore, Spam,
	// Label Apply, Label Remove, Draft Edit, Draft Discard and, with SMTP, Forward, Send,
	// Reply, Reply All, Draft Send, Send Attachments, Reply Attachments and
	// Forward Attachments, but Archive and Trash stay off.
	settings.SetWrites(bridge.WritesConfig{})
	settings.RemoteForward = true
	a = reopenTest(t, a, dir, settings)
	checkMetadata(AuthorizationMetadataPath(""), ScopeRead, ScopeSeen, ScopeMove, ScopeDraft, ScopeStar, ScopeRestore, ScopeSpam, ScopeLabelApply, ScopeLabelRemove, ScopeDraftEdit, ScopeDraftDiscard, ScopeForward, ScopeSend, ScopeReply, ScopeReplyAll, ScopeDraftSend, ScopeSendAttachments, ScopeReplyAttachments, ScopeForwardAttachments)
	startWindow(t, a)
	query = authorizationQuery(registerClient(t, a, registration{Redirects: []string{nativeRedirect}}), nativeRedirect)
	for _, off := range []string{"mail.read mail.archive", "mail.read mail.trash"} {
		query.Set("scope", off)
		requireInvalidScope(get("/authorize?" + query.Encode()))
	}

	on := true
	settings.SetWrites(bridge.WritesConfig{Enabled: &on})
	a = reopenTest(t, a, dir, settings)
	checkMetadata(AuthorizationMetadataPath(""), ScopeRead, ScopeSeen, ScopeMove, ScopeDraft, ScopeStar, ScopeRestore, ScopeSpam, ScopeLabelApply, ScopeLabelRemove, ScopeDraftEdit, ScopeDraftDiscard, ScopeArchive, ScopeTrash, ScopeForward, ScopeSend, ScopeReply, ScopeReplyAll, ScopeDraftSend, ScopeSendAttachments, ScopeReplyAttachments, ScopeForwardAttachments)
	owner, err := a.claim(startWindow(t, a).Fragment)
	if err != nil {
		t.Fatal(err)
	}
	id = registerClient(t, a, registration{Redirects: []string{nativeRedirect}, Grants: []string{"authorization_code", "refresh_token"}})
	query = authorizationQuery(id, nativeRedirect)
	for _, invalid := range []string{"mail.delete", "mail.read mail.label", "mail.read\tmail.seen", ""} {
		query.Set("scope", invalid)
		requireInvalidScope(get("/authorize?" + query.Encode()))
	}
	query.Set("scope", "mail.read mail.seen mail.move mail.draft mail.star mail.restore mail.spam mail.label_apply mail.label_remove mail.draft_edit mail.draft_discard mail.archive mail.trash mail.forward mail.send mail.reply mail.reply_all mail.draft_send mail.send_attachments mail.reply_attachments mail.forward_attachments")
	req, err := a.authorize(query)
	if err != nil {
		t.Fatal(err)
	}
	details, err := a.signin(owner, req.browser, req.requestID)
	if err != nil {
		t.Fatal(err)
	}
	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	display := bytes.NewBufferString(details.Code + "\n")
	err = Terminal(t.Context(), dir, "approve", display)
	stop()
	if err != nil || !strings.Contains(display.String(), "Requested scopes: mail.read mail.seen mail.move mail.draft mail.star mail.restore mail.spam mail.label_apply mail.label_remove mail.draft_edit mail.draft_discard mail.archive mail.trash mail.forward mail.send mail.reply mail.reply_all mail.draft_send mail.send_attachments mail.reply_attachments mail.forward_attachments\n") {
		t.Fatal("terminal approval did not show the requested scopes", err)
	}

	code := collectGrant(t, a, owner, req)
	form := codeForm(code, req)
	form.Set("resource", req.Resource+"/")
	requireGrantDenial(t, PostToken(a, form))
	form.Set("resource", req.Resource)
	form.Set("scope", "mail.read mail.label")
	requireInvalidScope(PostToken(a, form))
	form.Del("scope")
	pair := IssuedPair(t, PostToken(a, form))
	checkAccess := func(want string) {
		t.Helper()
		access, ok := a.Access(pair.Access)
		if !ok || access.Client != id || strings.Join(access.Scopes, " ") != want || pair.Scope != want {
			t.Fatalf("issued scopes = %q, stored = %v, want %s", pair.Scope, access.Scopes, want)
		}

		for _, scope := range []string{ScopeRead, ScopeSeen, ScopeMove, ScopeDraft, ScopeStar, ScopeRestore, ScopeSpam, ScopeLabelApply, ScopeLabelRemove, ScopeArchive, ScopeTrash, ScopeForward, ScopeSend, ScopeReply, ScopeReplyAll, ScopeDraftSend, ScopeSendAttachments, ScopeReplyAttachments, ScopeForwardAttachments, ScopeDraftEdit, ScopeDraftDiscard} {
			sent := false
			admitted := a.DispatchWrite(scope, pair.Access, func() { sent = true })
			if sent != (scope != ScopeRead && slices.Contains(strings.Fields(want), scope)) || admitted != sent {
				t.Fatalf("%s dispatch disagrees with the issued scopes", scope)
			}
		}
	}
	checkAccess("mail.read mail.seen mail.move mail.draft mail.star mail.restore mail.spam mail.label_apply mail.label_remove mail.draft_edit mail.draft_discard mail.archive mail.trash mail.forward mail.send mail.reply mail.reply_all mail.draft_send mail.send_attachments mail.reply_attachments mail.forward_attachments")
	form = refreshForm(id, pair.Refresh)
	form.Set("resource", req.Resource+"/")
	requireGrantDenial(t, PostToken(a, form))
	form.Del("resource")
	pair = IssuedPair(t, PostToken(a, form))
	checkAccess("mail.read mail.seen mail.move mail.draft mail.star mail.restore mail.spam mail.label_apply mail.label_remove mail.draft_edit mail.draft_discard mail.archive mail.trash mail.forward mail.send mail.reply mail.reply_all mail.draft_send mail.send_attachments mail.reply_attachments mail.forward_attachments")

	// Restarting with writes.enabled omitted withdraws Archive and Trash from
	// the grant.
	settings.SetWrites(bridge.WritesConfig{})
	a = reopenTest(t, a, dir, settings)
	if access, ok := a.Access(pair.Access); !ok || strings.Join(access.Scopes, " ") != "mail.read mail.seen mail.move mail.draft mail.star mail.restore mail.spam mail.label_apply mail.label_remove mail.draft_edit mail.draft_discard mail.forward mail.send mail.reply mail.reply_all mail.draft_send mail.send_attachments mail.reply_attachments mail.forward_attachments" ||
		a.DispatchWrite(ScopeArchive, pair.Access, func() { t.Fatal("archive dispatched without the explicit switch") }) ||
		a.DispatchWrite(ScopeTrash, pair.Access, func() { t.Fatal("trash dispatched without the explicit switch") }) {
		t.Fatal("omitted writes.enabled kept the Archive or Trash grant")
	}
	settings.SetWrites(bridge.WritesConfig{Enabled: &on})
	a = reopenTest(t, a, dir, settings)

	form = refreshForm(id, pair.Refresh)
	form.Set("scope", ScopeRead)
	old := pair.Access
	pair = IssuedPair(t, PostToken(a, form))
	if _, ok := a.Access(old); ok {
		t.Fatal("old write bearer survived rotation")
	}
	checkAccess(ScopeRead)

	checkReadOnlyRefresh := func() {
		t.Helper()
		form := refreshForm(id, pair.Refresh)
		form.Set("scope", ScopeSeen)
		requireInvalidScope(PostToken(a, form))
		form.Del("scope")
		pair = IssuedPair(t, PostToken(a, form))
		checkAccess(ScopeRead)
	}
	a = reopenTest(t, a, dir, settings)
	checkReadOnlyRefresh()

	// Even with writes enabled, exchanging a default grant cannot add one.
	readCode, readReq := approvedGrant(t, a, "authorization_code", "refresh_token")
	readForm := codeForm(readCode, readReq)
	for _, write := range []string{ScopeSeen, ScopeMove, ScopeArchive, ScopeTrash, ScopeForward, ScopeSend, ScopeReply, ScopeDraft, ScopeStar, ScopeRestore, ScopeSpam, ScopeLabelApply, ScopeLabelRemove, ScopeReplyAll, ScopeDraftSend, ScopeSendAttachments, ScopeReplyAttachments, ScopeForwardAttachments, ScopeDraftEdit, ScopeDraftDiscard} {
		readForm.Set("scope", write)
		requireInvalidScope(PostToken(a, readForm))
	}
	readForm.Set("scope", ScopeRead)
	if issued := IssuedPair(t, PostToken(a, readForm)); issued.Scope != ScopeRead {
		t.Fatal("code exchange did not preserve the default read grant")
	}

	// Legacy access records lack a Scopes field.
	err = a.db.Update(func(tx *bolt.Tx) error {
		return put(tx, "access", "legacy.test", map[string]any{"Client": id, "Resource": req.Resource, "Expires": time.Now().Add(time.Hour)})
	})
	if err != nil {
		t.Fatal(err)
	}
	if bearer, ok := a.Access("legacy.test"); !ok || !bearer.Scopes.ExactOne(ScopeRead) {
		t.Fatal("legacy access did not remain read-only")
	}

	// Without Bridge SMTP settings, mail.forward, mail.send, mail.reply,
	// mail.reply_all, mail.draft_send, mail.send_attachments,
	// mail.reply_attachments and mail.forward_attachments stay unsupported, but
	// mail.draft, mail.star, mail.restore, mail.spam, mail.label_apply,
	// mail.label_remove, mail.draft_edit and mail.draft_discard need no SMTP.
	settings.RemoteForward = false
	a = reopenTest(t, a, dir, settings)
	checkMetadata(AuthorizationMetadataPath(""), ScopeRead, ScopeSeen, ScopeMove, ScopeDraft, ScopeStar, ScopeRestore, ScopeSpam, ScopeLabelApply, ScopeLabelRemove, ScopeDraftEdit, ScopeDraftDiscard, ScopeArchive, ScopeTrash)

	t.Run("UnpairDuringDispatch/"+ScopeSeen, testUnpairDuringDispatch)
	t.Run("ApproveDuringDispatch/"+ScopeSeen, testApproveDuringDispatch)
	t.Run("ApproveDuringStoreWrite", testApproveDuringStoreWrite)
	t.Run("ApproveWithoutStore", testApproveWithoutStore)
	t.Run("AttachmentExport", testAttachmentExportGrant)
	t.Run("SendAttachments", func(t *testing.T) { testAttachmentsGrant(t, ScopeSend, ScopeSendAttachments) })
	t.Run("ReplyAttachments", func(t *testing.T) { testAttachmentsGrant(t, ScopeReply, ScopeReplyAttachments) })
}

// testAttachmentsGrant requires scope, an attachment sender, to be its own
// grant: Bridge SMTP settings enable it, an existing grant of its plain base
// scope never gains it, and only an approved grant of scope dispatches it.
func testAttachmentsGrant(t *testing.T, base, scope string) {
	settings := Defaults()
	settings.SetWrites(bridge.WritesConfig{})
	settings.RemoteForward = true
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	if !slices.Contains(a.settings.Scopes(), scope) {
		t.Fatalf("Bridge SMTP settings did not enable %s", scope)
	}
	plain, _, _ := terminalPair(t, a, dir, ScopeRead+" "+base)
	if access, ok := a.Access(plain.Access); !ok || strings.Join(access.Scopes, " ") != ScopeRead+" "+base ||
		a.DispatchWrite(scope, plain.Access, func() { t.Fatalf("a %s grant dispatched %s", base, scope) }) {
		t.Fatalf("a %s grant gained %s", base, scope)
	}

	attach, _, _ := terminalPair(t, a, dir, scope)
	sent := false
	if access, ok := a.Access(attach.Access); !ok || strings.Join(access.Scopes, " ") != scope ||
		!a.DispatchWrite(scope, attach.Access, func() { sent = true }) || !sent {
		t.Fatalf("the issued %s grant did not dispatch", scope)
	}
	if a.DispatchWrite(base, attach.Access, func() { t.Fatalf("an ungranted %s dispatched", base) }) {
		t.Fatalf("the %s grant admitted %s", scope, base)
	}

	settings.RemoteForward = false
	a = reopenTest(t, a, dir, settings)
	if a.DispatchWrite(scope, attach.Access, func() { t.Fatal("dispatched without SMTP settings") }) {
		t.Fatalf("the %s grant outlived the SMTP settings", scope)
	}
}

// testAttachmentExportGrant pairs a client through owner approval for
// mail.attachment_export, which writes on and an export directory enable, and
// dispatches that write with the issued bearer. Without the directory, the
// grant no longer reaches it.
func testAttachmentExportGrant(t *testing.T) {
	settings := Defaults()
	settings.SetWrites(bridge.WritesConfig{})
	if settings.SetExport(bridge.AttachmentsConfig{ExportDir: "/exports.test"}) != "/exports.test" {
		t.Fatal("writes on with an export directory did not enable it")
	}
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	pair, id, display := terminalPair(t, a, dir, "mail.read mail.attachment_export")
	if !strings.Contains(display, "Requested scopes: mail.read mail.attachment_export\n") {
		t.Fatal("terminal approval did not show the requested scopes")
	}
	sent := false
	if access, ok := a.Access(pair.Access); !ok || access.Client != id || strings.Join(access.Scopes, " ") != "mail.read mail.attachment_export" ||
		!a.DispatchWrite(ScopeExport, pair.Access, func() { sent = true }) || !sent {
		t.Fatal("the issued export grant did not dispatch")
	}
	if a.DispatchWrite(ScopeSeen, pair.Access, func() { t.Fatal("an ungranted write dispatched") }) {
		t.Fatal("the export grant admitted mail.seen")
	}

	settings.SetExport(bridge.AttachmentsConfig{})
	a = reopenTest(t, a, dir, settings)
	if access, ok := a.Access(pair.Access); !ok || strings.Join(access.Scopes, " ") != ScopeRead ||
		a.DispatchWrite(ScopeExport, pair.Access, func() { t.Fatal("export dispatched without an export directory") }) {
		t.Fatal("the export grant outlived the export directory")
	}
}

// terminalPair pairs a new client through terminal owner approval for scope and
// returns its tokens, its client ID and what the terminal approval showed.
func terminalPair(t *testing.T, a *Authority, dir, scope string) (tokenPair, string, string) {
	t.Helper()
	owner, err := a.claim(startWindow(t, a).Fragment)
	if err != nil {
		t.Fatal(err)
	}
	id := registerClient(t, a, registration{Redirects: []string{nativeRedirect}, Grants: []string{"authorization_code", "refresh_token"}})
	query := authorizationQuery(id, nativeRedirect)
	query.Set("scope", scope)
	req, err := a.authorize(query)
	if err != nil {
		t.Fatal(err)
	}
	details, err := a.signin(owner, req.browser, req.requestID)
	if err != nil {
		t.Fatal(err)
	}
	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	display := bytes.NewBufferString(details.Code + "\n")
	err = Terminal(t.Context(), dir, "approve", display)
	stop()
	if err != nil {
		t.Fatal(err)
	}
	return IssuedPair(t, PostToken(a, codeForm(collectGrant(t, a, owner, req), req))), id, display.String()
}

func testUnpairDuringDispatch(t *testing.T) {
	settings := Defaults()
	settings.RemoteWrites = true
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	client := secret()
	const token = "seen.test"
	err := a.db.Update(func(tx *bolt.Tx) error {
		return put(tx, "access", token, access{
			BearerAccess: BearerAccess{Client: client, Scopes: []string{ScopeSeen}},
			Resource:     issuer + "/mcp", Expires: time.Now().Add(time.Hour),
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	unpaired := make(chan error, 1)
	admitted := a.DispatchWrite(ScopeSeen, token, func() {
		// The bearer has passed its final check. Hold submission past the
		// owner and terminal reply deadlines while unpair waits on the socket.
		go func() { unpaired <- Admin(t.Context(), dir, "unpair", client, io.Discard) }()
		select {
		case err := <-unpaired:
			t.Fatal("unpair did not wait for the write submission", err)
		case <-time.After(2500 * time.Millisecond):
		}
	})
	if !admitted {
		t.Fatal("valid write dispatch refused")
	}

	if err := <-unpaired; err != nil {
		t.Fatal("unpair did not succeed after the write submission", err)
	}

	// Listing and calling both start from Access.
	if _, ok := a.Access(token); ok {
		t.Fatal("revoked bearer still authorized")
	}
	if a.DispatchWrite(ScopeSeen, token, func() { t.Fatal("revoked bearer reached submission") }) {
		t.Fatal("dispatch admitted after unpair")
	}
}

func testApproveDuringDispatch(t *testing.T) {
	settings := Defaults()
	settings.RemoteWrites = true
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	const token = "seen.test"
	err := a.db.Update(func(tx *bolt.Tx) error {
		return put(tx, "access", token, access{
			BearerAccess: BearerAccess{Client: secret(), Scopes: []string{ScopeSeen}},
			Resource:     issuer + "/mcp", Expires: time.Now().Add(time.Hour),
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	details := reviewedRequest(t, a)

	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	// The code arrives without its newline once the terminal has inspected
	// the request, so the approval is sent only while the submission runs.
	typed, typing := io.Pipe()
	approved := make(chan error, 1)
	go func() {
		approved <- Terminal(t.Context(), dir, "approve", struct {
			io.Reader
			io.Writer
		}{typed, io.Discard})
	}()
	if _, err := io.WriteString(typing, details.Code); err != nil {
		t.Fatal(err)
	}

	admitted := a.DispatchWrite(ScopeSeen, token, func() {
		if _, err := io.WriteString(typing, "\n"); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-approved:
			if err == nil {
				t.Fatal("terminal approval completed during the write submission")
			}
			if !errors.Is(err, errApprovalUnknown) {
				t.Fatalf("terminal reported a lost approval reply as %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("terminal kept waiting on the write submission")
		}
	})
	if !admitted {
		t.Fatal("valid write dispatch refused")
	}

	// The listener is serial, so this inspection follows the late approval.
	if _, err := ownerRequest(t.Context(), dir, "inspect"); err != nil {
		t.Fatal("approval committed after the terminal reported it refused")
	}
}

func testApproveDuringStoreWrite(t *testing.T) {
	a := openTest(t, privateDir(t), Defaults())
	details := reviewedRequest(t, a)

	// A store write holds bbolt's lock past the approval's cutoff.
	held := make(chan struct{})
	release := make(chan struct{})
	go func() {
		_ = a.db.Update(func(*bolt.Tx) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	time.AfterFunc(300*time.Millisecond, func() { close(release) })

	if err := a.approve(ctx, details.RequestID, details.Code, false); !errors.Is(err, errDenied) {
		t.Fatalf("approval waiting on the store past its cutoff returned %v", err)
	}
	if _, err := a.inspect(); err != nil {
		t.Fatal("approval committed after its cutoff")
	}
}

func testApproveWithoutStore(t *testing.T) {
	dir := privateDir(t)
	a := openTest(t, dir, Defaults())
	details := reviewedRequest(t, a)
	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	// A store that cannot confirm the write leaves the outcome unknown.
	if err := a.db.Close(); err != nil {
		t.Fatal(err)
	}
	err = Terminal(t.Context(), dir, "approve", struct {
		io.Reader
		io.Writer
	}{strings.NewReader(details.Code + "\n"), io.Discard})
	if !errors.Is(err, errApprovalUnknown) {
		t.Fatalf("terminal reported an unconfirmed approval as %v", err)
	}
}

func reviewedRequest(t *testing.T, a *Authority) review {
	t.Helper()
	owner, err := a.claim(startWindow(t, a).Fragment)
	if err != nil {
		t.Fatal(err)
	}
	req, err := a.authorize(authorizationQuery(registerClient(t, a, registration{Redirects: []string{nativeRedirect}}), nativeRedirect))
	if err != nil {
		t.Fatal(err)
	}
	details, err := a.signin(owner, req.browser, req.requestID)
	if err != nil {
		t.Fatal(err)
	}
	return details
}
