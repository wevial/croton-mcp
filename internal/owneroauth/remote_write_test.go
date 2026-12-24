//go:build linux || darwin

package owneroauth

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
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
	a.start()
	id := registerClient(t, a, registration{Redirects: []string{nativeRedirect}})
	query := authorizationQuery(id, nativeRedirect)
	requireInvalidScope := func(w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"error":"invalid_scope"}` {
			t.Fatalf("expected invalid_scope (HTTP %d)", w.Code)
		}
	}
	for _, disabled := range []string{ScopeOrganize, ScopeSend} {
		query.Set("scope", disabled)
		requireInvalidScope(get("/authorize?" + query.Encode()))
	}

	// Omitted writes.enabled permits Organize and, with SMTP, Send.
	settings.SetWrites(bridge.WritesConfig{})
	settings.RemoteForward = true
	a = reopenTest(t, a, dir, settings)
	a.start()
	id = registerClient(t, a, registration{Redirects: []string{nativeRedirect}, Grants: []string{"authorization_code", "refresh_token"}})
	query = authorizationQuery(id, nativeRedirect)
	// Per-tool scopes are retired; mail.send is now the whole send group.
	for _, invalid := range []string{"mail.delete", "mail.read mail.seen", "mail.read mail.archive", "mail.attachment_export", "mail.read\tmail.organize", ""} {
		query.Set("scope", invalid)
		requireInvalidScope(get("/authorize?" + query.Encode()))
	}
	query.Set("scope", "mail.read mail.organize mail.send")
	req, err := a.authorize(query)
	if err != nil {
		t.Fatal(err)
	}
	details, owner, err := a.signin(req.browser, req.requestID)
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
	if err != nil || !strings.Contains(display.String(), "Requested scopes: mail.read mail.organize mail.send\n") {
		t.Fatal("terminal approval did not show the requested scopes", err)
	}

	code := collectGrant(t, a, owner, req)
	form := codeForm(code, req)
	form.Set("resource", req.Resource+"/")
	requireGrantDenial(t, PostToken(a, form))
	form.Set("resource", req.Resource)
	form.Set("scope", "mail.read mail.seen")
	requireInvalidScope(PostToken(a, form))
	form.Del("scope")
	pair := IssuedPair(t, PostToken(a, form))
	checkAccess := func(want string) {
		t.Helper()
		access, ok := a.Access(pair.Access)
		if !ok || access.Client != id || strings.Join(access.Scopes, " ") != want || pair.Scope != want {
			t.Fatalf("issued scopes = %q, stored = %v, want %s", pair.Scope, access.Scopes, want)
		}

		for _, scope := range []string{ScopeRead, ScopeOrganize, ScopeSend} {
			sent := false
			admitted := a.DispatchWrite(scope, pair.Access, func() { sent = true })
			if sent != (scope != ScopeRead && slices.Contains(strings.Fields(want), scope)) || admitted != sent {
				t.Fatalf("%s dispatch disagrees with the issued scopes", scope)
			}
		}
	}
	checkAccess("mail.read mail.organize mail.send")
	form = refreshForm(id, pair.Refresh)
	form.Set("resource", req.Resource+"/")
	requireGrantDenial(t, PostToken(a, form))
	form.Del("resource")
	pair = IssuedPair(t, PostToken(a, form))
	checkAccess("mail.read mail.organize mail.send")

	// Without Bridge SMTP settings the grant keeps Organize but loses Send.
	settings.RemoteForward = false
	a = reopenTest(t, a, dir, settings)
	if access, ok := a.Access(pair.Access); !ok || strings.Join(access.Scopes, " ") != "mail.read mail.organize" ||
		a.DispatchWrite(ScopeSend, pair.Access, func() { t.Fatal("send dispatched without SMTP settings") }) {
		t.Fatal("the grant kept mail.send without SMTP settings")
	}
	settings.RemoteForward = true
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
		form.Set("scope", ScopeOrganize)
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
	for _, write := range []string{ScopeOrganize, ScopeSend} {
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

	t.Run("UnpairDuringDispatch/"+ScopeOrganize, testUnpairDuringDispatch)
	t.Run("ApproveDuringDispatch/"+ScopeOrganize, testApproveDuringDispatch)
	t.Run("ApproveDuringStoreWrite", testApproveDuringStoreWrite)
	t.Run("ApproveExpiresDuringStoreWrite", testApproveExpiresDuringStoreWrite)
	t.Run("ApproveWaitsThroughWrite", testApproveWaitsThroughWrite)
	t.Run("ApproveWithoutStore", testApproveWithoutStore)
	t.Run("AttachmentExport", testAttachmentExportGrant)
	t.Run("SendNeedsSMTP", testSendGroupGrant)
	t.Run("SendOnly", testSendOnlyGrant)
}

// testAttachmentExportGrant pairs a client for mail.organize before any
// export directory is named. Naming one, which only writes on permit, leaves
// the grant and its organize dispatch unchanged: export joins the group
// rather than adding a scope.
func testAttachmentExportGrant(t *testing.T) {
	off := false
	settings := Defaults()
	settings.SetWrites(bridge.WritesConfig{Enabled: &off})
	if settings.SetExport(bridge.AttachmentsConfig{ExportDir: "/exports.test"}) != "" {
		t.Fatal("writes off handed out an export directory")
	}
	settings.SetWrites(bridge.WritesConfig{})
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	pair, id, _ := terminalPair(t, a, dir, "mail.read mail.organize")

	if settings.SetExport(bridge.AttachmentsConfig{ExportDir: "/exports.test"}) != "/exports.test" {
		t.Fatal("writes on with an export directory did not enable it")
	}
	a = reopenTest(t, a, dir, settings)
	sent := false
	if access, ok := a.Access(pair.Access); !ok || access.Client != id || strings.Join(access.Scopes, " ") != "mail.read mail.organize" ||
		!a.DispatchWrite(ScopeOrganize, pair.Access, func() { sent = true }) || !sent {
		t.Fatal("the organize grant changed when export was named")
	}
	if a.DispatchWrite(ScopeSend, pair.Access, func() { t.Fatal("an ungranted send dispatched") }) {
		t.Fatal("the organize grant admitted mail.send")
	}
}

// testSendGroupGrant requires mail.send, which covers every send tool, to
// dispatch only while Bridge SMTP settings are named, and never under an
// organize grant.
func testSendGroupGrant(t *testing.T) {
	settings := Defaults()
	settings.SetWrites(bridge.WritesConfig{})
	settings.RemoteForward = true
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	organizer, _, _ := terminalPair(t, a, dir, "mail.read mail.organize")
	if a.DispatchWrite(ScopeSend, organizer.Access, func() { t.Fatal("an organize grant dispatched a send") }) {
		t.Fatal("an organize grant admitted mail.send")
	}

	sender, _, _ := terminalPair(t, a, dir, "mail.read mail.send")
	sent := false
	if !a.DispatchWrite(ScopeSend, sender.Access, func() { sent = true }) || !sent {
		t.Fatal("the issued mail.send grant did not dispatch")
	}
	if a.DispatchWrite(ScopeOrganize, sender.Access, func() { t.Fatal("a send grant dispatched an organize write") }) {
		t.Fatal("the send grant admitted mail.organize")
	}

	settings.RemoteForward = false
	a = reopenTest(t, a, dir, settings)
	if access, ok := a.Access(sender.Access); !ok || strings.Join(access.Scopes, " ") != ScopeRead ||
		a.DispatchWrite(ScopeSend, sender.Access, func() { t.Fatal("dispatched without SMTP settings") }) {
		t.Fatal("the send grant outlived the SMTP settings")
	}
}

// testSendOnlyGrant pairs a client for mail.send alone. It writes without
// reading, and once SMTP settings are removed it holds no enabled scope, so
// its bearer is refused outright.
func testSendOnlyGrant(t *testing.T) {
	settings := Defaults()
	settings.SetWrites(bridge.WritesConfig{})
	settings.RemoteForward = true
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	pair, _, display := terminalPair(t, a, dir, ScopeSend)
	if !strings.Contains(display, "Requested scopes: mail.send\n") {
		t.Fatal("terminal approval did not show the requested group")
	}
	if access, ok := a.Access(pair.Access); !ok || !access.Scopes.ExactOne(ScopeSend) || access.Scopes.Has(ScopeRead) {
		t.Fatal("a send-only grant is not exactly mail.send")
	}

	settings.RemoteForward = false
	a = reopenTest(t, a, dir, settings)
	if _, ok := a.Access(pair.Access); ok {
		t.Fatal("a send-only bearer survived the SMTP settings")
	}
}

// terminalPair pairs a new client through terminal owner approval for scope and
// returns its tokens, its client ID and what the terminal approval showed.
func terminalPair(t *testing.T, a *Authority, dir, scope string) (tokenPair, string, string) {
	t.Helper()
	a.start()
	id := registerClient(t, a, registration{Redirects: []string{nativeRedirect}, Grants: []string{"authorization_code", "refresh_token"}})
	query := authorizationQuery(id, nativeRedirect)
	query.Set("scope", scope)
	req, err := a.authorize(query)
	if err != nil {
		t.Fatal(err)
	}
	details, owner, err := a.signin(req.browser, req.requestID)
	if err != nil {
		t.Fatal(err)
	}
	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	display := new(bytes.Buffer)
	err = Terminal(t.Context(), dir, "approve", struct {
		io.Reader
		io.Writer
	}{strings.NewReader(details.Code + "\n"), display})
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
	const token = "organize.test"
	err := a.db.Update(func(tx *bolt.Tx) error {
		return put(tx, "access", token, access{
			BearerAccess: BearerAccess{Client: client, Scopes: []string{ScopeOrganize}}, Grouped: true,
			Resource: issuer + "/mcp", Expires: time.Now().Add(time.Hour),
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
	admitted := a.DispatchWrite(ScopeOrganize, token, func() {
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
	if a.DispatchWrite(ScopeOrganize, token, func() { t.Fatal("revoked bearer reached submission") }) {
		t.Fatal("dispatch admitted after unpair")
	}
}

func testApproveDuringDispatch(t *testing.T) {
	settings := Defaults()
	settings.RemoteWrites = true
	dir := privateDir(t)
	a := openTest(t, dir, settings)
	const token = "organize.test"
	err := a.db.Update(func(tx *bolt.Tx) error {
		return put(tx, "access", token, access{
			BearerAccess: BearerAccess{Client: secret(), Scopes: []string{ScopeOrganize}}, Grouped: true,
			Resource: issuer + "/mcp", Expires: time.Now().Add(time.Hour),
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

	// The code arrives without its newline once the terminal has listed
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

	admitted := a.DispatchWrite(ScopeOrganize, token, func() {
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

	// The listener is serial, so this listing follows the late approval.
	if reviews, err := pendingRequests(t.Context(), dir); err != nil || len(reviews) != 1 || storedDeliveries(t, a) != 0 {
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

	if err := a.approve(ctx, "", details.Code, []string{details.Listing}, false); !errors.Is(err, errDenied) {
		t.Fatalf("approval waiting on the store past its cutoff returned %v", err)
	}
	if reviews, _ := a.reviews(time.Second); len(reviews) != 1 || storedDeliveries(t, a) != 0 {
		t.Fatal("approval committed after its cutoff")
	}
}

func testApproveExpiresDuringStoreWrite(t *testing.T) {
	var armed, expired atomic.Bool
	var calls atomic.Int32
	swept := make(chan struct{})
	settings := Defaults()
	settings.Now = func() time.Time {
		if expired.Load() {
			return time.Now().Add(requestLifetime)
		}
		// Approval reads the clock once, then once more in its sweep.
		if armed.Load() && calls.Add(1) == 2 {
			close(swept)
		}
		return time.Now()
	}
	a := openTest(t, privateDir(t), settings)
	details := reviewedRequest(t, a)

	// Another store write holds the lock while the request reaches its three
	// minutes, after approval's own sweep and with its context still live.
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
	armed.Store(true)
	approved := make(chan error, 1)
	go func() { approved <- a.approve(t.Context(), "", details.Code, []string{details.Listing}, false) }()
	<-swept
	// A check made before the store lock would read the clock by now.
	time.Sleep(100 * time.Millisecond)
	expired.Store(true)
	close(release)

	if err := <-approved; !errors.Is(err, errDenied) {
		t.Fatalf("approval waiting on the store past the request's expiry returned %v", err)
	}
	if storedDeliveries(t, a) != 0 {
		t.Fatal("approval committed after the request expired")
	}
}

func testApproveWaitsThroughWrite(t *testing.T) {
	dir := privateDir(t)
	a := openTest(t, dir, Defaults())
	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	a.start()

	// A write submission in flight holds the authority lock past the wait
	// of approve's first listing.
	a.mu.Lock()
	typed, typing := io.Pipe()
	shown, display := io.Pipe()
	defer typing.Close()
	defer display.Close()
	// A terminal that never reaches the prompt gives up, and its exit fails
	// the test's writes rather than leaving them blocked.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	approved := make(chan error, 1)
	go func() {
		err := Terminal(ctx, dir, "approve", struct {
			io.Reader
			io.Writer
		}{typed, display})
		display.CloseWithError(io.ErrUnexpectedEOF)
		typed.CloseWithError(io.ErrUnexpectedEOF)
		approved <- err
	}()
	line, err := bufio.NewReader(shown).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "Waiting for a client") {
		a.mu.Unlock()
		t.Fatalf("approve did not keep waiting through the held lock: %q", line)
	}
	// The polling listing leaves the owner socket free for other commands.
	err = Admin(ctx, dir, "clients", "", io.Discard)
	a.mu.Unlock()
	if err != nil {
		t.Fatal("client listing failed while approve polled through the held lock", err)
	}
	go func() { _, _ = io.Copy(io.Discard, shown) }()

	req, err := a.authorize(authorizationQuery(registerClient(t, a, registration{Redirects: []string{nativeRedirect}}), nativeRedirect))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(typing, req.comparison+"\n"); err != nil {
		t.Fatal("approve exited before its prompt", err, <-approved)
	}
	if err := <-approved; err != nil {
		t.Fatal(err)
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

// storedDeliveries counts the approvals awaiting collection.
func storedDeliveries(t *testing.T, a *Authority) int {
	t.Helper()
	var stored int
	if err := a.db.View(func(tx *bolt.Tx) error {
		stored = tx.Bucket([]byte("deliveries")).Stats().KeyN
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return stored
}

func reviewedRequest(t *testing.T, a *Authority) review {
	t.Helper()
	a.start()
	req, err := a.authorize(authorizationQuery(registerClient(t, a, registration{Redirects: []string{nativeRedirect}}), nativeRedirect))
	if err != nil {
		t.Fatal(err)
	}
	details, _, err := a.signin(req.browser, req.requestID)
	if err != nil {
		t.Fatal(err)
	}
	return details
}
