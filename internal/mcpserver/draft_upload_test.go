//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// The fake Tailscale CLI reports a running daemon in the owner's tailnet and
// answers whois from a file, by default the owner's other device.
const (
	uploadTailscale = `#!/bin/sh
cd "${0%/*}"
case "$*" in
  'status --json --peers=false') exec cat status ;;
  'whois --json '*) exec cat whois ;;
  *) exit 2 ;;
esac
`
	uploadStatus  = `{"BackendState":"Running","Self":{"ID":"nodeServer.test"},"CurrentTailnet":{"StableID":"Towner.test"}}`
	ownerWhois    = `{"Node":{"StableID":"nodeLaptop.test","User":7},"UserProfile":{"ID":7}}`
	strangerWhois = `{"Node":{"StableID":"nodeGuest.test","User":8},"UserProfile":{"ID":8}}`
	uploadPath    = "/owner/draft-upload"
)

var uploadTo = []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test"}

// uploadFixture serves the private upload page and the HTTP MCP endpoint
// over one synthetic TLS Bridge and one upload slot. The endpoint's OAuth
// handler is the owner's authority.
type uploadFixture struct {
	*forwardFixture
	uploads  *DraftUploads
	cli      string
	settings owneroauth.Settings
	origin   string // the private HTTPS origin
	private  *httptest.Server
	public   *httptest.Server
}

// newUploadFixture serves the upload page and endpoint over an adapter with
// senders as writes.draftSenders, when any are given.
func newUploadFixture(t *testing.T, senders ...bridge.DraftSender) *uploadFixture {
	t.Helper()
	f := draftFixture(t)
	if senders != nil {
		f.useDraftSenders(t, senders...)
	}
	x := &uploadFixture{forwardFixture: f, uploads: NewDraftUploads(f.store.adapter, []string{owneroauth.UploadPrivatePicker}), cli: t.TempDir()}
	for name, data := range map[string]string{"tailscale": uploadTailscale, "status": uploadStatus, "whois": ownerWhois} {
		x.write(t, name, data)
	}
	x.private = httptest.NewUnstartedServer(nil)
	t.Cleanup(x.private.Close)
	x.origin = "https://" + x.private.Listener.Addr().String()
	x.settings = owneroauth.Defaults()
	x.settings.SetWrites(bridge.WritesConfig{})
	x.settings.Tailnet = owneroauth.Tailnet{Origin: x.origin, CLI: filepath.Join(x.cli, "tailscale"), TailnetID: "Towner.test", Owner: 7}

	x.public = httptest.NewUnstartedServer(nil)
	t.Cleanup(x.public.Close)
	origin := "http://" + x.public.Listener.Addr().String()
	a := x.authority(t, origin, x.settings)
	x.private.Config.Handler = a.PrivateHandler(x.uploads)
	x.private.StartTLS()
	x.public.Config.Handler = x.handler(t, origin, x.uploads, nil, a)
	x.public.Start()
	return x
}

func (x *uploadFixture) write(t *testing.T, name, data string) {
	t.Helper()
	requireForwardSetup(t, os.WriteFile(filepath.Join(x.cli, name), []byte(data), 0700))
}

func (x *uploadFixture) authority(t *testing.T, origin string, settings owneroauth.Settings) *owneroauth.Authority {
	t.Helper()
	a, err := owneroauth.Open(ownerStateDir(t), origin, settings)
	requireForwardSetup(t, err)
	t.Cleanup(func() { _ = a.Close() })
	return a
}

// handler serves HTTP MCP with writes on for the group tokens, over uploads.
// Each write dispatch first asks before, when set, whether the bearer is
// still authorized.
func (x *uploadFixture) handler(t *testing.T, origin string, uploads *DraftUploads, before func() bool, oauth http.Handler) http.Handler {
	t.Helper()
	handler, err := NewHTTP(origin, x.settings, false, x.store.adapter, func(group, token string, send func()) bool {
		grant, ok := authorizeGroupToken(token)
		if before != nil && !before() || !ok || grant.Client == "" || !grant.Scopes.Has(group) {
			return false
		}
		send()
		return true
	}, nil, "", uploads, nil, 10*time.Second, bridge.Bounds{}, authorizeGroupToken, oauth)
	requireForwardSetup(t, err)
	return handler
}

// endpoint serves handler on its own listener, with its own write slot.
func (x *uploadFixture) endpoint(t *testing.T, uploads *DraftUploads, before func() bool) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(nil)
	s.Config.Handler = x.handler(t, "http://"+s.Listener.Addr().String(), uploads, before, http.NotFoundHandler())
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// form is a multipart body holding name and content as the file field,
// then each extra field.
func form(name string, content []byte, extra ...string) (string, []byte) {
	return batchForm([]sentFile{{filename: name, content: content}}, extra...)
}

// batchForm is a multipart body holding each file, in order, as a file
// field, then each extra field.
func batchForm(files []sentFile, extra ...string) (string, []byte) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, f := range files {
		file, _ := writer.CreateFormFile("file", f.filename)
		_, _ = file.Write(f.content)
	}
	for _, field := range extra {
		_ = writer.WriteField(field, "synthetic")
	}
	_ = writer.Close()
	return writer.FormDataContentType(), body.Bytes()
}

// send returns the status and page of r sent by the owner's browser, or zero
// when the connection ended before a response.
func send(t *testing.T, client *http.Client, r *http.Request) (int, string) {
	t.Helper()
	resp, err := client.Do(r)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	page, err := io.ReadAll(resp.Body)
	requireForwardSetup(t, err)
	if resp.StatusCode != http.StatusNotFound && resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("the upload page may be stored")
	}
	return resp.StatusCode, string(page)
}

// request builds a request for the private page from the owner's origin.
func (x *uploadFixture) request(t *testing.T, method, contentType string, body io.Reader) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, x.origin+uploadPath, body)
	requireForwardSetup(t, err)
	if method == http.MethodPost {
		r.Header.Set("Origin", x.origin)
		r.Header.Set("Content-Type", contentType)
	}
	return r
}

// upload posts name and content from the owner's device.
func (x *uploadFixture) upload(t *testing.T, name string, content []byte, extra ...string) (int, string) {
	t.Helper()
	return x.uploadBatch(t, []sentFile{{filename: name, content: content}}, extra...)
}

// uploadBatch posts files together from the owner's device.
func (x *uploadFixture) uploadBatch(t *testing.T, files []sentFile, extra ...string) (int, string) {
	t.Helper()
	contentType, body := batchForm(files, extra...)
	return send(t, x.private.Client(), x.request(t, http.MethodPost, contentType, bytes.NewReader(body)))
}

var (
	sharedID     = regexp.MustCompile(`<dt>Upload ID</dt><dd><code class="handle">([^<]+)</code>`)
	sharedName   = regexp.MustCompile(`<dt>Filename</dt><dd><code>([^<]+)</code>`)
	sharedSize   = regexp.MustCompile(`<dt>Decoded size</dt><dd><code>([0-9]+) bytes</code>`)
	sharedDigest = regexp.MustCompile(`<dt>SHA-256</dt><dd><code>([0-9a-f]{64})</code>`)
	sharedExpiry = regexp.MustCompile(`<dt>Expires</dt><dd><code>([^<]+)</code>`)
)

// share uploads name and content as shareBatch does.
func (x *uploadFixture) share(t *testing.T, name string, content []byte) string {
	t.Helper()
	return x.shareBatch(t, []sentFile{{filename: name, content: content}})
}

// shareBatch uploads files together, requires the owner's card to show
// exactly their names, sizes and digests in order, one 15-minute expiry and
// one selectable ID, and returns that ID. Bridge sees nothing but the login
// check.
func (x *uploadFixture) shareBatch(t *testing.T, files []sentFile) string {
	t.Helper()
	started := x.clock()
	status, page := x.uploadBatch(t, files)
	if status != http.StatusOK {
		t.Fatalf("upload returned HTTP %d", status)
	}
	fields := func(pattern *regexp.Regexp, want int) []string {
		t.Helper()
		matches := pattern.FindAllStringSubmatch(page, -1)
		if len(matches) != want {
			t.Fatalf("the owner card shows %s %d times, want %d", pattern, len(matches), want)
		}
		values := make([]string, 0, want)
		for _, match := range matches {
			values = append(values, match[1])
		}
		return values
	}
	names, sizes, digests := fields(sharedName, len(files)), fields(sharedSize, len(files)), fields(sharedDigest, len(files))
	for index, file := range files {
		sum := sha256.Sum256(file.content)
		if names[index] != file.filename || sizes[index] != strconv.Itoa(len(file.content)) || digests[index] != hex.EncodeToString(sum[:]) {
			t.Fatalf("the owner card shows file %d as %q, %s bytes, %s", index, names[index], sizes[index], digests[index])
		}
	}
	expires, err := time.Parse("2006-01-02 15:04:05 UTC", fields(sharedExpiry, 1)[0])
	requireForwardSetup(t, err)
	id := fields(sharedID, 1)[0]
	if expires.Before(started.Add(15*time.Minute).Truncate(time.Second)) || expires.After(x.clock().Add(15*time.Minute)) ||
		!regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`).MatchString(id) || !strings.Contains(page, "not permit sending") {
		t.Fatal("the owner card differs from the upload")
	}
	x.requireNoBridge(t, "an upload")
	return id
}

// clock reads the slot's clock.
func (x *uploadFixture) clock() time.Time {
	x.uploads.mu.Lock()
	defer x.uploads.mu.Unlock()
	return x.uploads.now()
}

// setClock makes the slot read the time as now.
func (x *uploadFixture) setClock(now func() time.Time) {
	x.uploads.mu.Lock()
	defer x.uploads.mu.Unlock()
	x.uploads.now = now
}

// requireEmpty requires the slot to hold no file and no reservation.
func (x *uploadFixture) requireEmpty(t *testing.T, label string) {
	t.Helper()
	x.uploads.mu.Lock()
	defer x.uploads.mu.Unlock()
	if x.uploads.held != nil || x.uploads.reserved {
		t.Fatalf("%s left the upload slot occupied", label)
	}
}

// requireHeld requires the slot to still hold the file id names.
func (x *uploadFixture) requireHeld(t *testing.T, id, label string) {
	t.Helper()
	x.uploads.mu.Lock()
	defer x.uploads.mu.Unlock()
	if x.uploads.held == nil || x.uploads.held.id != id {
		t.Fatalf("%s spent the upload", label)
	}
}

func uploadArgs(id string) map[string]any {
	return map[string]any{"to": uploadTo, "subject": partsSubject, "text": partsText, "uploadId": id}
}

// uploadedReport is the synthetic report.pdf of one upload.
func uploadedReport(index int) []byte {
	return append([]byte("%PDF-1.4\n% synthetic report "+strconv.Itoa(index)+"\n"), exportPayload(4000+index)...)
}

func TestDraftUpload(t *testing.T) {
	// Two mail.organize clients, one after the other, each save a draft
	// from their own upload. Bridge then serves each saved draft back over
	// TLS IMAP with its four To addresses in order and the owner's file
	// under its name, size and digest.
	t.Run("RoundTrip", func(t *testing.T) {
		x := newUploadFixture(t)
		for index, token := range []string{"organize.test", "both.test"} {
			report := uploadedReport(index)
			id := x.share(t, "report.pdf", report)
			session := seenClient(t, x.public, token, "2026-07-28")
			if schema, _ := json.Marshal(listedTool(t, session, createDraftTool).InputSchema); !strings.Contains(string(schema), `"uploadId"`) {
				t.Fatal("upload-enabled create_draft does not advertise uploadId")
			}
			requireRemoteOutcome(t, callTool(t, session, createDraftTool, uploadArgs(id)), "accepted")
			literal, _ := x.requireOneAppend(t)
			x.requireEmpty(t, "a saved draft")

			x.serveSavedDraft(t, literal)
			var found wireSearch
			callJSON(t, x.client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &found)
			if len(found.Results) != 1 {
				t.Fatal("saved draft not found")
			}
			var opened struct {
				Headers struct {
					To string `json:"to"`
				} `json:"headers"`
			}
			callJSON(t, x.client, "get_message", map[string]any{"messageId": found.Results[0].ID}, &opened)
			if opened.Headers.To != strings.Join(uploadTo, ", ") {
				t.Fatalf("reopened To = %q, want all four addresses in order", opened.Headers.To)
			}
			requireFingerprints(t, x.client, found.Results[0].ID, []string{"report.pdf"}, []string{"application/octet-stream"}, report)
			x.takeLog()
		}
	})

	// Only the owner's own device, reaching the private origin's Host with
	// exactly that Origin while writes are on, may upload.
	t.Run("Owner", func(t *testing.T) {
		x := newUploadFixture(t)
		report := uploadedReport(0)
		contentType, body := form("report.pdf", report)
		status, page := send(t, x.private.Client(), x.request(t, http.MethodGet, "", nil))
		if status != http.StatusOK || !strings.Contains(page, `<label for="file">Files to attach</label>`) || !strings.Contains(page, `<input id="file" name="file" type="file" multiple required>`) ||
			!strings.Contains(page, `enctype="multipart/form-data"`) || !strings.Contains(page, "<button>Upload</button>") {
			t.Fatal("the upload page lacks its labelled picker and Upload button")
		}

		beforeUpload, _, _ := strings.Cut(page, "<button>Upload</button>")
		if !strings.Contains(beforeUpload, "18,000,000 bytes") || !strings.Contains(beforeUpload, "24,000,000 bytes") {
			t.Fatal("the upload page lacks its staging and encoded draft limits before Upload")
		}

		refuse := func(label string, want int, r *http.Request, client *http.Client) {
			t.Helper()
			if status, _ := send(t, client, r); status != want {
				t.Fatalf("%s returned HTTP %d, want %d", label, status, want)
			}
			x.requireEmpty(t, label)
			x.requireNoBridge(t, label)
		}
		// The public listener serves no upload route.
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			r, err := http.NewRequestWithContext(t.Context(), method, x.public.URL+uploadPath, bytes.NewReader(body))
			requireForwardSetup(t, err)
			r.Header.Set("Origin", x.public.URL)
			r.Header.Set("Content-Type", contentType)
			refuse("the public "+method, http.StatusNotFound, r, x.public.Client())
		}
		wrongHost := x.request(t, http.MethodPost, contentType, bytes.NewReader(body))
		_, port, _ := net.SplitHostPort(x.private.Listener.Addr().String())
		wrongHost.Host = "croton.test:" + port
		refuse("another Host", http.StatusForbidden, wrongHost, x.private.Client())
		missing := x.request(t, http.MethodPost, contentType, bytes.NewReader(body))
		missing.Header.Del("Origin")
		refuse("a missing Origin", http.StatusForbidden, missing, x.private.Client())
		for _, origin := range []string{"https://sender.test", x.public.URL, strings.Replace(x.origin, "https", "http", 1)} {
			foreign := x.request(t, http.MethodPost, contentType, bytes.NewReader(body))
			foreign.Header.Set("Origin", origin)
			refuse("a foreign Origin", http.StatusForbidden, foreign, x.private.Client())
		}
		twice := x.request(t, http.MethodPost, contentType, bytes.NewReader(body))
		twice.Header.Add("Origin", x.origin)
		refuse("a repeated Origin", http.StatusForbidden, twice, x.private.Client())

		x.write(t, "whois", strangerWhois)
		refuse("another tailnet user's GET", http.StatusForbidden, x.request(t, http.MethodGet, "", nil), x.private.Client())
		refuse("another tailnet user", http.StatusForbidden, x.request(t, http.MethodPost, contentType, bytes.NewReader(body)), x.private.Client())
		x.write(t, "whois", ownerWhois)

		// With writes off, the private listener serves no upload route.
		off := x.settings
		off.SetWrites(bridge.WritesConfig{Enabled: new(false)})
		closed := httptest.NewUnstartedServer(nil)
		t.Cleanup(closed.Close)
		off.Tailnet.Origin = "https://" + closed.Listener.Addr().String()
		closed.Config.Handler = x.authority(t, x.public.URL, off).PrivateHandler(x.uploads)
		closed.StartTLS()
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			r, err := http.NewRequestWithContext(t.Context(), method, closed.URL+uploadPath, bytes.NewReader(body))
			requireForwardSetup(t, err)
			r.Header.Set("Origin", off.Tailnet.Origin)
			r.Header.Set("Content-Type", contentType)
			refuse("disabled writes", http.StatusNotFound, r, closed.Client())
		}

		x.share(t, "report.pdf", report)
	})

	// A nonempty file under a safe basename fills a free slot. Invalid
	// names and fields keep nothing.
	t.Run("Bounds", func(t *testing.T) {
		x := newUploadFixture(t)
		exact := exportPayload(10)
		id := x.share(t, "exact.bin", exact)
		if status, _ := x.upload(t, "other.bin", exportPayload(10)); status != http.StatusConflict {
			t.Fatalf("an occupied slot returned HTTP %d", status)
		}
		x.requireNoBridge(t, "a refused second upload")
		x.requireHeldBatch(t, id, []sentFile{{content: exact}})

		refuse := func(label string, status int) {
			t.Helper()
			if status != http.StatusBadRequest {
				t.Fatalf("%s returned HTTP %d, want %d", label, status, http.StatusBadRequest)
			}
			x.requireEmpty(t, label)
			x.requireNoBridge(t, label)
		}

		status, _ := x.upload(t, "empty.bin", nil)
		refuse("an empty file", status)
		for _, name := range []string{"../report.pdf", "dir/report.pdf", `dir\report.pdf`, ".report.pdf", "-report.pdf", "report pdf", "rapport-é.pdf", "report.pdf\x00", strings.Repeat("a", 101), ""} {
			status, _ := x.upload(t, name, exportPayload(10))
			refuse(fmt.Sprintf("the name %q", name), status)
		}
		status, _ = x.upload(t, "report.pdf", exportPayload(10), "note")
		refuse("a second part", status)
		status, _ = send(t, x.private.Client(), x.request(t, http.MethodPost, "application/octet-stream", bytes.NewReader(exportPayload(10))))
		refuse("a bare body", status)

		// The longest safe name is 100 characters.
		x.share(t, "a"+strings.Repeat("b", 98)+".", exportPayload(1))
	})

	// The file is bound to the Bridge login and session it was uploaded
	// under, not to any bearer, and only an upload-enabled HTTP create_draft
	// with a mail.organize grant takes it.
	t.Run("Binding", func(t *testing.T) {
		x := newUploadFixture(t)
		id := x.share(t, "report.pdf", uploadedReport(0))
		organize := seenClient(t, x.public, "organize.test", "2026-07-28")

		requireToolError(t, callTool(t, seenClient(t, x.public, "reader.test", "2026-07-28"), createDraftTool, uploadArgs(id)), errAccessDenied)
		local := connectTestClient(t, Options{Mail: x.store.adapter, Forward: x.store, Writes: true})
		if schema, _ := json.Marshal(listedTool(t, local, createDraftTool).InputSchema); strings.Contains(string(schema), "uploadId") {
			t.Fatal("stdio create_draft advertises uploadId")
		}
		requireToolError(t, callTool(t, local, createDraftTool, uploadArgs(id)), errInvalidArgument)
		with := func(change func(map[string]any)) map[string]any {
			args := uploadArgs(id)
			change(args)
			return args
		}
		for _, args := range []map[string]any{
			with(func(args map[string]any) { args["messageId"], args["partIds"] = x.id, []string{x.id} }),
			with(func(args map[string]any) { args["messageId"] = x.id }),
			with(func(args map[string]any) { args["partIds"] = []string{x.id} }),
			with(func(args map[string]any) { args["uploadId"] = id + "A" }),
			with(func(args map[string]any) { args["uploadId"] = id[:21] }),
			with(func(args map[string]any) { args["uploadId"] = id + "==" }),
			with(func(args map[string]any) { args["uploadId"] = "" }),
			with(func(args map[string]any) { args["uploadId"] = nil }),
			with(func(args map[string]any) { args["uploadId"] = []string{id} }),
			with(func(args map[string]any) { args["UploadId"] = id; delete(args, "uploadId") }),
		} {
			requireToolError(t, callTool(t, organize, createDraftTool, args), errInvalidArgument)
		}
		x.requireNoBridge(t, "a refused redemption")
		x.requireHeld(t, id, "a refused redemption")

		// A bearer revoked by its write dispatch saves nothing.
		revoked := seenClient(t, x.endpoint(t, x.uploads, func() bool { return false }), "organize.test", "2026-07-28")
		requireToolError(t, callTool(t, revoked, createDraftTool, uploadArgs(id)), errAccessDenied)
		x.requireNoAppend(t, []string{`LIST "" "*"`})
		x.requireEmpty(t, "a revoked redemption")

		// A file outlives neither its session nor its process nor its 15
		// minutes.
		id = x.share(t, "report.pdf", uploadedReport(1))
		_, closed, err := x.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		x.locked(func() { x.conn.Close() })
		waitFor(t, closed, "the Bridge client closing its session")
		requireToolError(t, callTool(t, organize, createDraftTool, uploadArgs(id)), errNotFound)
		x.requireNoBridge(t, "a redemption after reconnecting")
		x.requireEmpty(t, "a reconnect")

		id = x.share(t, "report.pdf", uploadedReport(2))
		restarted := seenClient(t, x.endpoint(t, NewDraftUploads(x.store.adapter, x.uploads.routes), nil), "organize.test", "2026-07-28")
		requireToolError(t, callTool(t, restarted, createDraftTool, uploadArgs(id)), errNotFound)
		x.requireNoBridge(t, "a redemption after a restart")

		x.uploads.take(id, x.store.adapter, nil)

		// Under a frozen clock, a file uploaded at uploaded saves a draft
		// until just before 15 minutes have passed, and not at 15 minutes.
		uploaded := time.Now()
		x.setClock(func() time.Time { return uploaded })
		id = x.share(t, "report.pdf", uploadedReport(4))
		x.setClock(func() time.Time { return uploaded.Add(15*time.Minute - time.Nanosecond) })
		requireRemoteOutcome(t, callTool(t, organize, createDraftTool, uploadArgs(id)), "accepted")
		x.requireOneAppend(t)
		x.setClock(func() time.Time { return uploaded })
		id = x.share(t, "report.pdf", uploadedReport(5))
		x.setClock(func() time.Time { return uploaded.Add(15 * time.Minute) })
		requireToolError(t, callTool(t, organize, createDraftTool, uploadArgs(id)), errNotFound)
		x.requireNoBridge(t, "an expired redemption")
		x.requireEmpty(t, "an expired redemption")
		x.setClock(time.Now)

		// A login change after the file is taken, before the APPEND
		// starts, saves nothing.
		id = x.share(t, "report.pdf", uploadedReport(3))
		_, closing, err := x.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		x.takeLog()
		switched := seenClient(t, x.endpoint(t, x.uploads, func() bool {
			x.login(t, "other@bridge.test")
			x.locked(func() { x.conn.Close() })
			<-closing
			return true
		}), "organize.test", "2026-07-28")
		requireToolError(t, callTool(t, switched, createDraftTool, uploadArgs(id)), errUnavailable)
		x.requireNoAppend(t, []string{`LIST "" "*"`})
		x.requireEmpty(t, "a redemption across a login change")

		// A session that closes once the APPEND starts, before its final
		// byte, saves nothing either.
		id = x.share(t, "report.pdf", uploadedReport(6))
		_, closing, err = x.store.adapter.Sender(t.Context())
		requireForwardSetup(t, err)
		x.takeLog()
		dispatches := 0
		dropped := seenClient(t, x.endpoint(t, x.uploads, func() bool {
			if dispatches++; dispatches == 2 {
				x.locked(func() { x.conn.Close() })
				<-closing
			}
			return true
		}), "organize.test", "2026-07-28")
		requireToolError(t, callTool(t, dropped, createDraftTool, uploadArgs(id)), errUnavailable)
		x.requireIncompleteAppend(t)
		x.requireEmpty(t, "a redemption across a closed session")
	})
}

// uploadBatch is n synthetic files, in the order the owner picks them, as
// any draft or message carries them.
func uploadBatch(n int) []sentFile {
	names := []string{"report.pdf", "notes.txt", "photo.jpg"}
	files := make([]sentFile, n)
	for index := range n {
		files[index] = sentFile{names[index], "application/octet-stream", uploadedReport(index)}
	}
	return files
}

// requireHeldBatch takes the batch id names and requires it to hold
// exactly the contents of files, in order.
func (x *uploadFixture) requireHeldBatch(t *testing.T, id string, files []sentFile) {
	t.Helper()
	held, _, code := x.uploads.take(id, x.store.adapter, nil)
	if code != "" || !slices.EqualFunc(held.contents, files, func(content []byte, file sentFile) bool { return bytes.Equal(content, file.content) }) {
		t.Fatal("the slot holds other files than the upload")
	}
}

func TestDraftUploadBatch(t *testing.T) {
	// The card wraps long names and digests within it.
	t.Run("Receipt", func(t *testing.T) {
		x := newUploadFixture(t)
		long := []sentFile{{filename: strings.Repeat("n", 96) + ".pdf", content: exportPayload(1)}, {filename: "b.bin", content: exportPayload(2)}}
		status, page := x.uploadBatch(t, long)
		id := sharedID.FindStringSubmatch(page)
		if status != http.StatusOK || id == nil || !strings.Contains(page, "<code>"+long[0].filename+"</code>") ||
			!strings.Contains(page, "code { font-family: ui-monospace, monospace; overflow-wrap: anywhere; }") {
			t.Fatal("the card does not wrap long names and digests")
		}
		x.requireHeldBatch(t, id[1], long)
	})

	// Three files and four To addresses saved by one HTTP create_draft are
	// sent by exactly that send_draft approval, and by no shorter one.
	t.Run("Submit", func(t *testing.T) {
		x := newUploadFixture(t)
		files := uploadBatch(3)
		id := x.shareBatch(t, files)
		requireRemoteOutcome(t, callTool(t, seenClient(t, x.public, "organize.test", "2026-07-28"), createDraftTool, uploadArgs(id)), "accepted")
		literal, _ := x.requireOneAppend(t)
		requireFiles(t, requireComposedParts(t, literal, uploadTo...), files)
		x.requireEmpty(t, "a saved batch")

		x.serveSavedDraft(t, literal)
		var found wireSearch
		callJSON(t, x.client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &found)
		if len(found.Results) != 1 {
			t.Fatal("saved draft not found")
		}
		draft := found.Results[0].ID
		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, x.forwardFixture, p.config, nil, authorizeGroupToken), "all.test", "2026-07-28")
		listed := listFingerprints(t, session, draft)
		if len(listed) != 3 {
			t.Fatalf("%d files listed, want 3", len(listed))
		}
		approve := func(files []map[string]any) map[string]any {
			args := sendPartsArgs(draft, files)
			args["to"] = uploadTo
			return args
		}
		x.takeLog()
		requireToolError(t, callTool(t, session, sendDraftTool, approve(listed[:2])), errInvalidArgument)
		requireNoSMTP(t, p, "a two-file approval")

		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, approve(listed)), "accepted")
		requireFiles(t, requireSentParts(t, <-p.deliveries, uploadTo...), files)
		time.Sleep(100 * time.Millisecond)
		if p.connections.Load() != 1 || p.data.Load() != 1 || len(p.deliveries) != 0 {
			t.Fatal("expected exactly one SMTP transaction")
		}
		x.requireNoWrite(t)
	})

	// partMetadata names only mail parts: beside an uploadId it is refused
	// before the batch is taken, which then saves as before.
	t.Run("Metadata", func(t *testing.T) {
		x := newUploadFixture(t)
		files := uploadBatch(2)
		id := x.shareBatch(t, files)
		session := seenClient(t, x.public, "organize.test", "2026-07-28")
		args := uploadArgs(id)
		args["partMetadata"] = []map[string]any{{"partId": id, "filename": "report.pdf", "contentType": "application/pdf"}}
		requireToolError(t, callTool(t, session, createDraftTool, args), errInvalidArgument)
		x.requireHeld(t, id, "partMetadata beside an uploadId")
		x.requireNoBridge(t, "partMetadata beside an uploadId")

		requireRemoteOutcome(t, callTool(t, session, createDraftTool, uploadArgs(id)), "accepted")
		literal, _ := x.requireOneAppend(t)
		requireFiles(t, requireComposedParts(t, literal, uploadTo...), files)
		x.requireEmpty(t, "a saved batch")
	})

	// A bad later name or another field keeps no file, and the next
	// upload still succeeds.
	t.Run("Bounds", func(t *testing.T) {
		x := newUploadFixture(t)
		refuse := func(label string, status int) {
			t.Helper()
			if status != http.StatusBadRequest {
				t.Fatalf("%s returned HTTP %d, want %d", label, status, http.StatusBadRequest)
			}
			x.requireEmpty(t, label)
			x.requireNoBridge(t, label)
			next := uploadBatch(2)
			x.requireHeldBatch(t, x.shareBatch(t, next), next)
		}

		bad := uploadBatch(2)
		bad[1].filename = "../bad.bin"
		status, _ := x.uploadBatch(t, bad)
		refuse("an unsafe later name", status)
		var other bytes.Buffer
		writer := multipart.NewWriter(&other)
		for _, field := range []string{"file", "attachment"} {
			file, err := writer.CreateFormFile(field, "a.bin")
			requireForwardSetup(t, err)
			_, err = file.Write(exportPayload(10))
			requireForwardSetup(t, err)
		}
		requireForwardSetup(t, writer.Close())
		status, _ = send(t, x.private.Client(), x.request(t, http.MethodPost, writer.FormDataContentType(), &other))
		refuse("a later file under another field", status)
	})

	// Taking a batch is atomic and comes before the APPEND, so racing calls
	// save every file at most once, and an unconfirmed save is never
	// replayed.
	t.Run("Once", func(t *testing.T) {
		x := newUploadFixture(t)
		files := uploadBatch(3)
		id := x.shareBatch(t, files)
		taken := make(chan bool, 8)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				_, _, code := x.uploads.take(id, x.store.adapter, nil)
				taken <- code == ""
			})
		}
		wg.Wait()
		close(taken)
		wins := 0
		for ok := range taken {
			if ok {
				wins++
			}
		}
		if wins != 1 {
			t.Fatalf("%d racing takes won, want 1", wins)
		}

		// Three listeners, each with its own write slot, race to redeem one
		// batch: one saves it and the others are refused before Bridge.
		id = x.shareBatch(t, files)
		sessions := []*mcp.ClientSession{
			seenClient(t, x.public, "organize.test", "2026-07-28"),
			seenClient(t, x.endpoint(t, x.uploads, nil), "both.test", "2026-07-28"),
			seenClient(t, x.endpoint(t, x.uploads, nil), "all.test", "2026-07-28"),
		}
		texts := make([]string, len(sessions))
		start := make(chan struct{})
		for index, session := range sessions {
			wg.Go(func() {
				<-start
				result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: createDraftTool, Arguments: uploadArgs(id)})
				if err == nil && len(result.Content) == 1 {
					texts[index] = result.Content[0].(*mcp.TextContent).Text
				}
			})
		}
		close(start)
		wg.Wait()
		slices.Sort(texts)
		if !slices.Equal(texts, []string{`{"error":{"code":"not_found"}}`, `{"error":{"code":"not_found"}}`, `{"outcome":"accepted"}`}) {
			t.Fatalf("racing redemptions = %q, want one accepted and two not_found", texts)
		}
		literal, _ := x.requireOneAppend(t)
		requireFiles(t, requireComposedParts(t, literal, uploadTo...), files)
		x.requireEmpty(t, "racing redemptions")

		// A save whose completion is lost is unknown, and the batch is gone.
		id = x.shareBatch(t, files)
		x.locked(func() { x.appendReply = "drop" })
		session := sessions[0]
		requireRemoteOutcome(t, callTool(t, session, createDraftTool, uploadArgs(id)), "unknown")
		_, appended := x.takeLog()
		if len(appended) != 1 {
			t.Fatalf("%d complete APPENDs, want 1", len(appended))
		}
		requireFiles(t, requireComposedParts(t, appended[0], uploadTo...), files)
		x.locked(func() { x.appendReply = "" })
		requireToolError(t, callTool(t, session, createDraftTool, uploadArgs(id)), errNotFound)
		x.requireNoBridge(t, "a retry after an unknown save")
		x.requireEmpty(t, "an unknown save")
	})
}

// pngBytes is a valid synthetic PNG of width by height pixels.
func pngBytes(t *testing.T, width, height int) []byte {
	t.Helper()
	var encoded bytes.Buffer
	requireForwardSetup(t, png.Encode(&encoded, image.NewPaletted(image.Rect(0, 0, width, height), color.Palette{color.Black, color.White})))
	return encoded.Bytes()
}

// pngBatch is a valid PNG, text and a valid PNG with an uppercase suffix, as
// a draft or message carries them, not in alphabetical order.
func pngBatch(t *testing.T) []sentFile {
	t.Helper()
	return []sentFile{
		{"zebra.png", "image/png", pngBytes(t, 3, 2)},
		{"notes.txt", "application/octet-stream", []byte("synthetic notes\r\n")},
		{"Alpha.PNG", "image/png", pngBytes(t, 5, 4)},
	}
}

// saveBatch uploads files, saves them by uploadId and returns the draft that
// Bridge received, which must carry exactly files in order.
func (x *uploadFixture) saveBatch(t *testing.T, files []sentFile) string {
	t.Helper()
	id := x.shareBatch(t, files)
	requireRemoteOutcome(t, callTool(t, seenClient(t, x.public, "organize.test", "2026-07-28"), createDraftTool, uploadArgs(id)), "accepted")
	literal, _ := x.requireOneAppend(t)
	requireFiles(t, requireComposedParts(t, literal, uploadTo...), files)
	return literal
}

func TestUploadPNG(t *testing.T) {
	// Verified PNGs are saved as image/png beside a generic file, in order
	// and unchanged.
	t.Run("Batch", func(t *testing.T) {
		newUploadFixture(t).saveBatch(t, pngBatch(t))
	})

	// Only a whole PNG within the limits, here exactly at both, under a
	// .png name is image/png. Every other file is kept as a generic one. The
	// oversized PNGs are otherwise valid, so only the limits exclude them.
	t.Run("Fallback", func(t *testing.T) {
		small, octets := pngBytes(t, 3, 2), "application/octet-stream"
		iend := len(small) - 12 // the IEND chunk is 12 bytes
		newUploadFixture(t).saveBatch(t, []sentFile{
			{"exact.png", "image/png", pngBytes(t, 8192, 1024)},
			{"truncated.png", octets, small[:iend]},
			{"signature.png", octets, small[:8]},
			{"trailing.png", octets, append(slices.Clone(small), 0)},
			{"wide.png", octets, pngBytes(t, 8193, 1)},
			{"tall.png", octets, pngBytes(t, 1, 8193)},
			{"large.png", octets, pngBytes(t, 4096, 2049)},
			{"photo.bin", octets, small},
		})
	})

	// The reopened draft lists the saved types, and only an approval of
	// exactly those types sends it.
	t.Run("Approval", func(t *testing.T) {
		x := newUploadFixture(t)
		files := pngBatch(t)
		x.serveSavedDraft(t, x.saveBatch(t, files))
		var found wireSearch
		callJSON(t, x.client, "search_mail", map[string]any{"mailbox": draftsMailbox}, &found)
		if len(found.Results) != 1 {
			t.Fatal("saved draft not found")
		}
		draft := found.Results[0].ID
		var names, types []string
		var contents [][]byte
		for _, file := range files {
			names, types, contents = append(names, file.filename), append(types, file.contentType), append(contents, file.content)
		}
		requireFingerprints(t, x.client, draft, names, types, contents...)

		p := newSMTPPeer(t, "", "")
		session := seenClient(t, forwardEndpoint(t, x.forwardFixture, p.config, nil, authorizeGroupToken), "all.test", "2026-07-28")
		args := sendPartsArgs(draft, listFingerprints(t, session, draft))
		args["to"] = uploadTo
		changed := listFingerprints(t, session, draft)
		changed[2]["contentType"] = "application/octet-stream"
		generic := sendPartsArgs(draft, changed)
		generic["to"] = uploadTo
		x.takeLog()
		requireToolError(t, callTool(t, session, sendDraftTool, generic), errInvalidArgument)
		requireNoSMTP(t, p, "a generic approval of a PNG")

		requireRemoteOutcome(t, callTool(t, session, sendDraftTool, args), "accepted")
		requireFiles(t, requireSentParts(t, <-p.deliveries, uploadTo...), files)
		time.Sleep(100 * time.Millisecond)
		if p.connections.Load() != 1 || p.data.Load() != 1 || len(p.deliveries) != 0 {
			t.Fatal("expected exactly one SMTP transaction")
		}
		x.requireNoWrite(t)
	})
}
