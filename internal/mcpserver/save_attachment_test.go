//go:build linux || darwin

package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/config"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"golang.org/x/sys/unix"
)

// exportPayload is synthetic attachment content with NUL and 8-bit octets.
func exportPayload(size int) []byte {
	payload := make([]byte, size)
	for index := range payload {
		payload[index] = byte(index*7 + 3)
	}
	return payload
}

// wrappedBase64 encodes content in 76-character CRLF lines, as MIME does.
func wrappedBase64(content []byte) string {
	encoded := base64.StdEncoding.EncodeToString(content)
	var lines []string
	for len(encoded) > 76 {
		lines, encoded = append(lines, encoded[:76]), encoded[76:]
	}
	return strings.Join(append(lines, encoded), "\r\n")
}

// leafStructure is one application/octet-stream leaf whose sender-chosen
// name tries to leave the export directory.
func leafStructure(encoding, disposition string, size int) string {
	return fmt.Sprintf(`("application" "octet-stream" ("name" "../../report.bin") NIL NIL %q %d NIL (%q ("filename" "../../report.bin")) NIL NIL)`, encoding, size, disposition)
}

// setAttachment serves body as section 2, after a plain text section 1.
func (f *forwardFixture) setAttachment(leaf, body string) {
	f.set(multiStructure("mixed", plainStructure("Hello"), leaf), "2", body)
	f.takeLog()
}

var exportTokens = map[string]owneroauth.BearerAccess{
	"clientless.test": {Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeExport}},
	"reader.test":     {Client: "r", Scopes: []string{owneroauth.ScopeRead}},
	"others.test":     {Client: "o", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeSeen, owneroauth.ScopeStar, owneroauth.ScopeMove, owneroauth.ScopeArchive, owneroauth.ScopeTrash, owneroauth.ScopeRestore, owneroauth.ScopeSpam, owneroauth.ScopeLabelApply, owneroauth.ScopeLabelRemove}},
	"export.test":     {Client: "x", Scopes: []string{owneroauth.ScopeExport}},
	"exportread.test": {Client: "y", Scopes: []string{owneroauth.ScopeRead, owneroauth.ScopeExport}},
}

func authorizeExportToken(token string) (owneroauth.BearerAccess, bool) {
	grant, ok := exportTokens[token]
	return grant, ok
}

// exportEndpoint serves HTTP with an export directory. A false guard refuses
// the write dispatch that publishes a file, as an unpair during the call would.
func exportEndpoint(t *testing.T, mail Mail, writes bool, dir string, guard func() bool) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(nil)
	var dispatchWrite func(string, string, func()) bool
	if writes {
		dispatchWrite = func(scope, token string, send func()) bool {
			grant, ok := authorizeExportToken(token)
			if !ok || grant.Client == "" || !grant.Scopes.Has(scope) || (guard != nil && !guard()) {
				return false
			}
			send()
			return true
		}
	}
	handler, err := NewHTTP("http://"+s.Listener.Addr().String(), "", nil, false, mail, dispatchWrite, nil, dir, nil, 10*time.Second, authorizeExportToken, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	s.Config.Handler = handler
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// loadOwner loads owner as a private owner configuration file.
func loadOwner(t *testing.T, owner string) bridge.Config {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "croton.json")
	if err := os.WriteFile(path, []byte(owner), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return loaded
}

// ownerJSON encodes fields as an owner configuration.
func ownerJSON(t *testing.T, fields map[string]any) string {
	t.Helper()
	encoded, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// exportStdio serves stdio under writes and attachments loaded from an
// owner configuration file.
func exportStdio(t *testing.T, f *forwardFixture, owner string) *mcp.ClientSession {
	t.Helper()
	loaded := loadOwner(t, owner)
	return connectTestClient(t, Options{Mail: f.store.adapter, Triage: f.store.adapter, Writes: loaded.Writes.On(), WriteScopes: loaded.Writes.Scopes, ExportDir: loaded.Attachments.ExportDir})
}

func localExport(t *testing.T, f *forwardFixture, dir string) *mcp.ClientSession {
	t.Helper()
	return connectTestClient(t, Options{Mail: f.store.adapter, Triage: f.store.adapter, Writes: true, ExportDir: dir})
}

// newExportDir returns an empty owner-private directory on a path without
// symlinks.
func newExportDir(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "exports")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func listParts(t *testing.T, session *mcp.ClientSession, messageID string) []attachmentResult {
	t.Helper()
	var listed listAttachmentsResult
	callJSON(t, session, "list_attachments", map[string]any{"messageId": messageID}, &listed)
	return listed.Attachments
}

// listPart returns the part ID of the one listed attachment.
func listPart(t *testing.T, session *mcp.ClientSession, messageID string) string {
	t.Helper()
	parts := listParts(t, session, messageID)
	if len(parts) != 1 || parts[0].PartID == "" {
		t.Fatalf("attachments = %+v, want one savable part", parts)
	}
	return parts[0].PartID
}

func saveArgs(partID string) map[string]any {
	return map[string]any{"partId": partID}
}

var exportName = regexp.MustCompile(`^attachment-[0-9a-f]{32}$`)

// requireSaved requires a result of exactly the generated basename and the
// decoded size, naming no directory, and returns the basename.
func requireSaved(t *testing.T, result *mcp.CallToolResult, dir string, size int) string {
	t.Helper()
	var fields map[string]any
	decodeResult(t, result, &fields)
	name, _ := fields["file"].(string)
	if len(fields) != 2 || !exportName.MatchString(name) || fields["size"] != float64(size) {
		t.Fatalf("save_attachment result = %s, want only a generated file and size %d", resultText(t, result), size)
	}
	if text := resultText(t, result); strings.Contains(text, dir) || strings.Contains(text, "report.bin") {
		t.Fatalf("save_attachment result discloses a path: %s", text)
	}
	return name
}

// takeExports returns and removes every file in dir. Each must be a complete
// mode-0600 regular file under a generated name.
func takeExports(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !exportName.MatchString(entry.Name()) || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("export %q has mode %v", entry.Name(), info.Mode())
		}
		if files[entry.Name()], err = os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func requireNoExport(t *testing.T, dir, label string) {
	t.Helper()
	if files := takeExports(t, dir); len(files) != 0 {
		t.Fatalf("%s published %d files", label, len(files))
	}
}

func (f *forwardFixture) requireNoBridgeCommands(t *testing.T, label string) {
	t.Helper()
	if log, _ := f.takeLog(); len(log) != 0 {
		t.Fatalf("%s sent Bridge commands %q", label, commandLines(log))
	}
}

func requireSaveHints(t *testing.T, session *mcp.ClientSession) {
	t.Helper()
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range list.Tools {
		if tool.Name != saveAttachmentTool {
			continue
		}
		hints := tool.Annotations
		if hints.ReadOnlyHint || hints.DestructiveHint == nil || *hints.DestructiveHint || hints.IdempotentHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
			t.Fatalf("save_attachment hints = %+v, want a non-destructive, non-idempotent write", hints)
		}
	}
}

var structureRead = []string{"EXAMINE INBOX", "UID SEARCH UID 1", "UID FETCH 1 (UID BODYSTRUCTURE)"}

func TestSaveAttachment(t *testing.T) {
	t.Run("Access", func(t *testing.T) {
		f := plainForwardFixture(t)
		payload := exportPayload(600)
		body := wrappedBase64(payload)
		f.setAttachment(leafStructure("base64", "attachment", len(body)), body)
		partID := listPart(t, f.client, f.id)
		f.takeLog()
		dir := newExportDir(t)

		// The owner names an absolute, clean export directory.
		for _, invalid := range []string{"exports", dir + "/", dir + "/../exports", "/"} {
			cfg := f.config
			cfg.Attachments.ExportDir = invalid
			if _, err := bridge.ValidateConfig(cfg); bridge.CodeOf(err) != bridge.CodeInvalidConfig {
				t.Fatalf("export directory %q validated: %v", invalid, err)
			}
		}

		// As serve does, settings derived from the loaded owner configuration
		// advertise and keep mail.attachment_export, and hand HTTP the export
		// directory, only while writes are on and the owner names one.
		stored := oauth2.Arguments{owneroauth.ScopeRead, owneroauth.ScopeExport}
		attachments := map[string]any{"exportDir": dir}
		for _, tc := range []struct {
			owner, wantDir string
		}{
			{ownerJSON(t, map[string]any{"attachments": attachments}), dir},
			{ownerJSON(t, map[string]any{"writes": map[string]any{"enabled": true}, "attachments": attachments}), dir},
			{`{}`, ""},
			{ownerJSON(t, map[string]any{"writes": map[string]any{"enabled": false}, "attachments": attachments}), ""},
		} {
			loaded := loadOwner(t, tc.owner)
			settings := owneroauth.Defaults()
			settings.SetWrites(loaded.Writes)
			exportDir := settings.SetExport(loaded.Attachments)
			enabled := tc.wantDir != ""
			effective := oauth2.Arguments{owneroauth.ScopeRead}
			if enabled {
				effective = stored
			}
			if got := settings.EffectiveScopes(stored); exportDir != tc.wantDir || slices.Contains(settings.Scopes(), owneroauth.ScopeExport) != enabled || !slices.Equal(got, effective) {
				t.Fatalf("%s: export directory %q, scopes %v, effective %v", tc.owner, exportDir, settings.Scopes(), got)
			}
			handler, err := NewHTTP("http://127.0.0.1:8787", "", settings.Scopes(), false, f.store.adapter, nil, nil, exportDir, nil, time.Second, authorizeExportToken, http.NotFoundHandler())
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/mcp", strings.NewReader("{}")))
			if challenge := w.Header().Get("WWW-Authenticate"); w.Code != http.StatusUnauthorized || strings.Contains(challenge, owneroauth.ScopeExport) != enabled {
				t.Fatalf("%s: challenge %q", tc.owner, challenge)
			}
		}

		// Stdio lists save_attachment only when the loaded owner
		// configuration has writes on, grants mail.attachment_export and
		// names an export directory.
		withDir := func(writes map[string]any) string {
			return ownerJSON(t, map[string]any{"writes": writes, "attachments": attachments})
		}
		save := []string{saveAttachmentTool}
		for _, tc := range []struct {
			name, owner string
			want        []string
		}{
			{"writes off", withDir(map[string]any{"enabled": false, "scopes": []string{"mail.attachment_export"}}), nil},
			{"no export directory", `{"writes":{"scopes":["mail.attachment_export"]}}`, nil},
			{"every other scope", withDir(map[string]any{"scopes": []string{"mail.seen", "mail.star", "mail.move", "mail.archive", "mail.trash", "mail.restore", "mail.spam", "mail.label_apply", "mail.label_remove"}}), triageTools},
			{"mail.attachment_export", withDir(map[string]any{"scopes": []string{"mail.attachment_export"}}), save},
			{"every scope", withDir(map[string]any{}), slices.Concat(triageTools, save)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				session := exportStdio(t, f, tc.owner)
				requireCatalog(t, session, slices.Concat(readTools, tc.want)...)
				requireSaveHints(t, session)
				if !slices.Contains(tc.want, saveAttachmentTool) {
					requireUnknownWriters(t, session, saveAttachmentTool)
					f.requireNoBridgeCommands(t, "an unlisted save_attachment")
					requireNoExport(t, dir, "an unlisted save_attachment")
					return
				}

				requireSaved(t, callTool(t, session, saveAttachmentTool, saveArgs(partID)), dir, len(payload))
				if files := takeExports(t, dir); len(files) != 1 {
					t.Fatalf("save published %d files", len(files))
				}
				f.takeLog()
			})
		}

		// HTTP lists and dispatches it only for an identified client's exact
		// mail.attachment_export grant, with writes on and an export
		// directory. A denied call reads nothing from Bridge and writes no
		// file.
		disabled := exportEndpoint(t, f.store.adapter, false, dir, nil)
		unnamed := exportEndpoint(t, f.store.adapter, true, "", nil)
		endpoint := exportEndpoint(t, f.store.adapter, true, dir, nil)
		for _, tc := range []struct {
			server         *httptest.Server
			token, version string
			want           []string
		}{
			{disabled, "export.test", "2026-07-28", nil},
			{disabled, "exportread.test", "2025-11-25", readTools},
			{endpoint, "clientless.test", "2026-07-28", readTools},
			{endpoint, "reader.test", "2026-07-28", readTools},
			{endpoint, "others.test", "2025-11-25", slices.Concat(readTools, triageTools)},
			{endpoint, "export.test", "2025-11-25", save},
			{endpoint, "exportread.test", "2026-07-28", slices.Concat(readTools, save)},
		} {
			session := seenClient(t, tc.server, tc.token, tc.version)
			requireCatalog(t, session, tc.want...)
			requireSaveHints(t, session)
			if !slices.Contains(tc.want, saveAttachmentTool) {
				requireToolError(t, callTool(t, session, saveAttachmentTool, saveArgs(partID)), errAccessDenied)
			}
		}
		session := seenClient(t, unnamed, "exportread.test", "2026-07-28")
		requireCatalog(t, session, readTools...)
		requireUnknownWriters(t, session, saveAttachmentTool)
		f.requireNoBridgeCommands(t, "a denied save_attachment")
		requireNoExport(t, dir, "a denied save_attachment")

		session = seenClient(t, endpoint, "export.test", "2026-07-28")
		name := requireSaved(t, callTool(t, session, saveAttachmentTool, saveArgs(partID)), dir, len(payload))
		if files := takeExports(t, dir); !bytes.Equal(files[name], payload) || len(files) != 1 {
			t.Fatal("remote save did not publish the decoded attachment")
		}
	})

	t.Run("Wire", func(t *testing.T) {
		f := plainForwardFixture(t)
		dir := newExportDir(t)
		session := localExport(t, f, dir)
		save := func(partID string) *mcp.CallToolResult {
			t.Helper()
			return callTool(t, session, saveAttachmentTool, saveArgs(partID))
		}
		requireCommands := func(label string, want ...string) {
			t.Helper()
			log, _ := f.takeLog()
			if got := commandLines(log); !slices.Equal(got, want) {
				t.Fatalf("%s sent %q, want %q", label, got, want)
			}
		}
		peek := func(size int) string { return fmt.Sprintf("UID FETCH 1 (UID BODY.PEEK[2]<0.%d>)", size+1) }

		// Only an attachment-disposition leaf in base64 or 7bit gets a part
		// ID. Inline and quoted-printable leaves, an attached container and
		// a nested message are listed without one. Bridge's Gluon renders a
		// multipart entity without matching boundaries as a single part that
		// keeps its multipart type, also listed without one, and an embedded
		// message with a multipart body as multipart/rfc822, whose enclosed
		// attachment is neither listed nor savable. A multipart/digest child
		// without its own Content-Type is an embedded message that Gluon
		// reports as text/plain, so no digest child gets one.
		container := `(("application" "octet-stream" NIL NIL NIL "base64" 8 NIL NIL NIL NIL) "mixed" ("boundary" "inner") ("attachment" ("filename" "all.zip")) NIL NIL)`
		nested := `("message" "rfc822" NIL NIL NIL "7bit" 40 (NIL "Nested" NIL NIL NIL NIL NIL NIL NIL NIL) ("text" "plain" NIL NIL NIL "7bit" 5 1 NIL NIL NIL NIL) 3 NIL ("attachment" ("filename" "fwd.eml")) NIL NIL)`
		unbounded := `("multipart" "mixed" ("boundary" "absent") NIL NIL "7bit" 8 NIL ("attachment" ("filename" "broken.zip")) NIL NIL)`
		embedded := `(("text" "plain" ("charset" "utf-8") NIL NIL "7bit" 5 1 NIL NIL NIL NIL) ("application" "octet-stream" ("name" "inner.bin") NIL NIL "base64" 8 NIL ("attachment" ("filename" "inner.bin")) NIL NIL) "rfc822" NIL NIL NIL NIL)`
		digest := multiStructure("digest", `("text" "plain" NIL NIL NIL "7bit" 8 1 NIL ("attachment" ("filename" "digest.txt")) NIL NIL)`)
		f.set(multiStructure("mixed", plainStructure("Hello"), leafStructure("base64", "attachment", 8), leafStructure("base64", "inline", 8), leafStructure("quoted-printable", "attachment", 8), container, nested, unbounded, embedded, digest), "2", "AAAAAAAA")
		var listed listAttachmentsResult
		callJSON(t, session, "list_attachments", map[string]any{"messageId": f.id}, &listed)
		parts := listed.Attachments
		if len(parts) != 7 || parts[0].PartID == "" || slices.ContainsFunc(parts[1:], func(part attachmentResult) bool { return part.PartID != "" }) {
			t.Fatalf("attachments = %+v, want a part ID for the first only", parts)
		}
		if parts[5].Filename != "broken.zip" || parts[5].ContentType != "multipart/mixed" || parts[6].Filename != "digest.txt" || !listed.Truncation.MIMEDepth {
			t.Fatalf("attachments = %+v, truncation %+v, want broken.zip, then digest.txt last and nested contents withheld", parts, listed.Truncation)
		}

		// A base64 attachment is read with EXAMINE and one BODY.PEEK of
		// exactly its section after a fresh BODYSTRUCTURE, so \Seen is
		// unchanged.
		payload := exportPayload(3000)
		body := wrappedBase64(payload)
		f.setAttachment(leafStructure("base64", "attachment", len(body)), body)
		partID := listPart(t, session, f.id)
		name := requireSaved(t, save(partID), dir, len(payload))
		requireCommands("base64 save", slices.Concat(structureRead, structureRead, []string{peek(len(body))})...)
		if files := takeExports(t, dir); !bytes.Equal(files[name], payload) || len(files) != 1 {
			t.Fatal("base64 save did not publish the decoded attachment")
		}

		// A 7bit attachment is saved as received, as is a message whose root
		// is the attachment, at section 1.
		text := "synthetic,rows\r\n" + strings.Repeat("9", 998) + "\r\n1,2"
		f.setAttachment(leafStructure("7bit", "attachment", len(text)), text)
		name = requireSaved(t, save(listPart(t, session, f.id)), dir, len(text))
		if files := takeExports(t, dir); string(files[name]) != text || len(files) != 1 {
			t.Fatal("7bit save did not publish the attachment")
		}
		f.set(leafStructure("base64", "attachment", len(body)), "1", body)
		name = requireSaved(t, save(listPart(t, session, f.id)), dir, len(payload))
		if files := takeExports(t, dir); !bytes.Equal(files[name], payload) || len(files) != 1 {
			t.Fatal("root save did not publish the decoded attachment")
		}

		// Of two savable attachments, only the selected section is read and
		// saved.
		first, second := wrappedBase64(exportPayload(700)), wrappedBase64(payload)
		f.set(multiStructure("mixed", plainStructure("Hello"), leafStructure("base64", "attachment", len(first)), leafStructure("base64", "attachment", len(second))), "3", second)
		f.takeLog()
		parts = listParts(t, session, f.id)
		if len(parts) != 2 || parts[0].PartID == "" || parts[1].PartID == "" || parts[0].PartID == parts[1].PartID {
			t.Fatalf("attachments = %+v, want two distinct part IDs", parts)
		}
		name = requireSaved(t, save(parts[1].PartID), dir, len(payload))
		requireCommands("the second attachment", slices.Concat(structureRead, structureRead, []string{fmt.Sprintf("UID FETCH 1 (UID BODY.PEEK[3]<0.%d>)", len(second)+1)})...)
		if files := takeExports(t, dir); !bytes.Equal(files[name], payload) || len(files) != 1 {
			t.Fatal("the second attachment was not the one saved")
		}

		// The fresh BODYSTRUCTURE must still show a savable section.
		f.setAttachment(leafStructure("base64", "attachment", len(body)), body)
		partID = listPart(t, session, f.id)
		f.setAttachment(leafStructure("base64", "inline", len(body)), body)
		requireToolError(t, save(partID), errUnsupported)
		requireCommands("an inline recheck", structureRead...)
		requireNoExport(t, dir, "an inline recheck")

		// A changed generation is stale after EXAMINE.
		f.setAttachment(leafStructure("base64", "attachment", len(body)), body)
		partID = listPart(t, session, f.id)
		f.takeLog()
		f.mu.Lock()
		f.generation++
		f.mu.Unlock()
		requireToolError(t, save(partID), errStaleID)
		requireCommands("a stale generation", "EXAMINE INBOX")
		requireNoExport(t, dir, "a stale generation")
		f.mu.Lock()
		f.generation--
		f.mu.Unlock()

		// A part ID from before Bridge reopened as another login is stale
		// before any Bridge command for it. A fresh selection saves.
		f.login(t, "other@bridge.test")
		f.mu.Lock()
		conn := f.conn
		f.mu.Unlock()
		_ = conn.Close()
		if _, err := f.store.adapter.GetMessageMetadata(t.Context(), f.id); err != nil {
			t.Fatal(err)
		}
		// The previous login's message ID still lists, without part IDs.
		if parts := listParts(t, session, f.id); len(parts) != 1 || parts[0].PartID != "" {
			t.Fatalf("previous login's attachments = %+v, want no part ID", parts)
		}
		f.takeLog()
		requireToolError(t, save(partID), errStaleID)
		requireCommands("a previous login")
		requireNoExport(t, dir, "a previous login")
		var found wireSearch
		callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX"}, &found)
		if len(found.Results) != 1 {
			t.Fatal("expected a fresh selection after the login change")
		}
		f.id = found.Results[0].ID
		requireSaved(t, save(listPart(t, session, f.id)), dir, len(payload))
		takeExports(t, dir)

		// While a section is fetched, every section octet Croton reads counts
		// against one 384 KiB budget per save; response framing, status text
		// and every other string do not. The fixture sends each reply whole,
		// and the meter counts the section octets the client's transport
		// returned, beneath every Croton read bound, so it exceeds 384 KiB if
		// the client read past the budget. Reads for a section displaced by a
		// FLAGS-only update for the same UID, which go-imap drains, a retry
		// and a replay after a reconnect share the save's budget.
		meter := func(flagsFirst, longFirst, dropFirst int) {
			f.sectionRead()
			f.mu.Lock()
			defer f.mu.Unlock()
			f.flagsFirst, f.longFirst, f.dropFirst = flagsFirst, longFirst, dropFirst
		}
		// requireMetered checks the section octets read, which must be want
		// unless it is negative, as when a literal refused by its announced
		// length was partly buffered.
		requireMetered := func(label string, want int) {
			t.Helper()
			read := f.sectionRead()
			f.mu.Lock()
			f.quoted, f.bareLF, f.status, f.whole = false, false, false, false
			f.mu.Unlock()
			if read > bridge.MaxAttachmentEncodedBytes || (want >= 0 && read != int64(want)) {
				t.Fatalf("%s read %d section octets, want %d of at most %d", label, read, want, bridge.MaxAttachmentEncodedBytes)
			}
		}
		// A section of exactly 384 KiB saves: 256 KiB in 21 844 base64 lines
		// of 16 characters and a final line of 24, joined by CRLF. A quoted
		// mailbox name in an untagged STATUS before it is not section data.
		limit := exportPayload(bridge.MaxAttachmentBytes)
		encoded := base64.StdEncoding.EncodeToString(limit)
		var lines []string
		for len(encoded) > 24 {
			lines, encoded = append(lines, encoded[:16]), encoded[16:]
		}
		exact := strings.Join(append(lines, encoded), "\r\n")
		if len(lines) != 21844 || len(exact) != bridge.MaxAttachmentEncodedBytes {
			t.Fatalf("limit fixture has %d lines and %d octets", len(lines), len(exact))
		}
		f.setAttachment(leafStructure("base64", "attachment", len(exact)), exact)
		partID = listPart(t, session, f.id)
		meter(0, 0, 0)
		f.mu.Lock()
		f.status = true
		f.mu.Unlock()
		name = requireSaved(t, save(partID), dir, len(limit))
		requireCommands("a section at the limit", slices.Concat(structureRead, structureRead, []string{peek(len(exact))})...)
		requireMetered("a section at the limit", len(exact))
		if files := takeExports(t, dir); !bytes.Equal(files[name], limit) || len(files) != 1 {
			t.Fatal("a section at the limit was not saved")
		}

		// A small displaced section is fetched again and saved.
		f.setAttachment(leafStructure("base64", "attachment", len(body)), body)
		partID = listPart(t, session, f.id)
		meter(1, 0, 0)
		name = requireSaved(t, save(partID), dir, len(payload))
		requireCommands("a displaced section", slices.Concat(structureRead, structureRead, []string{peek(len(body)), peek(len(body))})...)
		requireMetered("a displaced section", 2*len(body))
		if files := takeExports(t, dir); !bytes.Equal(files[name], payload) || len(files) != 1 {
			t.Fatal("a displaced section was not saved after its retry")
		}
		// One displaced reply longer than its declaration refuses the save,
		// though the section fetched again would match it.
		meter(1, 1, 0)
		requireToolError(t, save(partID), errBoundsExceeded)
		requireCommands("a longer small displaced section", slices.Concat(structureRead, []string{peek(len(body))})...)
		requireMetered("a longer small displaced section", -1)
		requireNoExport(t, dir, "a longer small displaced section")
		// One at the limit is drained whole and leaves too little for a
		// retry, which is not sent, also when its literal header ends in a
		// bare LF, which go-imap accepts.
		f.setAttachment(leafStructure("base64", "attachment", len(exact)), exact)
		for _, bareLF := range []bool{false, true} {
			label := fmt.Sprintf("a displaced section at the limit (bare LF %t)", bareLF)
			partID = listPart(t, session, f.id)
			meter(1, 0, 0)
			f.mu.Lock()
			f.bareLF = bareLF
			f.mu.Unlock()
			requireToolError(t, save(partID), errBoundsExceeded)
			requireCommands(label, slices.Concat(structureRead, structureRead, []string{peek(len(exact))})...)
			requireMetered(label, len(exact))
			requireNoExport(t, dir, label)
		}
		// A displaced literal longer than declared is refused by its announced
		// length, before go-imap drains any of it.
		meter(1, 1, 0)
		requireToolError(t, save(partID), errBoundsExceeded)
		requireCommands("a longer displaced section", slices.Concat(structureRead, []string{peek(len(exact))})...)
		requireMetered("a longer displaced section", -1)
		requireNoExport(t, dir, "a longer displaced section")
		// After Bridge drops the connection following a section at the limit,
		// the replay on a new connection rechecks the message but sends no
		// second FETCH, while a small section is fetched again and saved.
		meter(0, 0, 1)
		requireToolError(t, save(partID), errBoundsExceeded)
		requireCommands("a dropped section at the limit", slices.Concat(structureRead, []string{peek(len(exact))}, structureRead)...)
		requireMetered("a dropped section at the limit", len(exact))
		requireNoExport(t, dir, "a dropped section at the limit")
		f.setAttachment(leafStructure("base64", "attachment", len(body)), body)
		partID = listPart(t, session, f.id)
		meter(0, 0, 1)
		name = requireSaved(t, save(partID), dir, len(payload))
		requireCommands("a dropped section", slices.Concat(structureRead, structureRead, []string{peek(len(body))}, structureRead, []string{peek(len(body))})...)
		requireMetered("a dropped section", 2*len(body))
		if files := takeExports(t, dir); !bytes.Equal(files[name], payload) || len(files) != 1 {
			t.Fatal("a dropped section was not saved after its replay")
		}

		// A quoted section within its declaration saves. Of a section
		// declared at 384 KiB and answered one octet longer, the client
		// reads the quoted string up to the budget and not its first excess
		// octet, and refuses the literal by its announced length.
		quote := func(whole bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.quoted, f.whole = true, whole
		}
		unwrapped := base64.StdEncoding.EncodeToString(payload)
		f.setAttachment(leafStructure("base64", "attachment", len(unwrapped)), unwrapped)
		meter(0, 0, 0)
		quote(false)
		name = requireSaved(t, save(listPart(t, session, f.id)), dir, len(payload))
		requireCommands("a quoted section", slices.Concat(structureRead, structureRead, []string{peek(len(unwrapped))})...)
		requireMetered("a quoted section", len(unwrapped))
		if files := takeExports(t, dir); !bytes.Equal(files[name], payload) || len(files) != 1 {
			t.Fatal("a quoted section was not saved")
		}
		over := strings.Repeat("A", bridge.MaxAttachmentEncodedBytes+1)
		for _, tc := range []struct {
			label string
			want  int
		}{{"a quoted overrun", bridge.MaxAttachmentEncodedBytes}, {"a literal overrun", -1}} {
			f.setAttachment(leafStructure("base64", "attachment", bridge.MaxAttachmentEncodedBytes), over)
			meter(0, 0, 0)
			if tc.label == "a quoted overrun" {
				quote(true)
			}
			requireToolError(t, save(listPart(t, session, f.id)), errBoundsExceeded)
			requireMetered(tc.label, tc.want)
			requireCommands(tc.label, slices.Concat(structureRead, structureRead, []string{peek(bridge.MaxAttachmentEncodedBytes)})...)
			requireNoExport(t, dir, tc.label)
		}

		// A section declared over 384 KiB, or a 7bit one over 256 KiB, is
		// refused before it is read.
		for _, leaf := range []string{
			leafStructure("base64", "attachment", bridge.MaxAttachmentEncodedBytes+1),
			leafStructure("7bit", "attachment", bridge.MaxAttachmentBytes+1),
		} {
			f.setAttachment(leaf, "")
			requireToolError(t, save(listPart(t, session, f.id)), errBoundsExceeded)
			requireCommands("an oversize section", slices.Concat(structureRead, structureRead)...)
			requireNoExport(t, dir, "an oversize section")
		}
		// Base64 one octet under that bound is read whole, and refused before
		// decoding because it would decode to over 256 KiB, as is a smaller
		// section that decodes to one byte over.
		edge := strings.Repeat("A", bridge.MaxAttachmentEncodedBytes-4) + "\r\n\n"
		f.setAttachment(leafStructure("base64", "attachment", len(edge)), edge)
		requireToolError(t, save(listPart(t, session, f.id)), errBoundsExceeded)
		requireCommands("an encoded edge", slices.Concat(structureRead, structureRead, []string{peek(len(edge))})...)
		requireNoExport(t, dir, "an encoded edge")
		large := wrappedBase64(exportPayload(bridge.MaxAttachmentBytes + 1))
		if len(large) > bridge.MaxAttachmentEncodedBytes {
			t.Fatal("oversize decoded fixture exceeds the encoded bound")
		}
		f.setAttachment(leafStructure("base64", "attachment", len(large)), large)
		requireToolError(t, save(listPart(t, session, f.id)), errBoundsExceeded)
		requireCommands("an oversize decode", slices.Concat(structureRead, structureRead, []string{peek(len(large))})...)
		requireNoExport(t, dir, "an oversize decode")

		// A section longer than declared is refused by its literal's announced
		// length, before any octet past the declaration is read.
		longer := wrappedBase64(exportPayload(300))
		f.setAttachment(leafStructure("base64", "attachment", len(longer)-4), longer)
		requireToolError(t, save(listPart(t, session, f.id)), errBoundsExceeded)
		requireCommands("a longer section", slices.Concat(structureRead, structureRead, []string{peek(len(longer) - 4)})...)
		requireNoExport(t, dir, "a longer section")
		// So is any octet of a section declared empty, which otherwise saves
		// as an empty file.
		f.setAttachment(leafStructure("base64", "attachment", 0), longer)
		requireToolError(t, save(listPart(t, session, f.id)), errBoundsExceeded)
		requireCommands("a nonempty section declared empty", slices.Concat(structureRead, structureRead, []string{peek(0)})...)
		requireNoExport(t, dir, "a nonempty section declared empty")
		f.setAttachment(leafStructure("7bit", "attachment", 0), "")
		name = requireSaved(t, save(listPart(t, session, f.id)), dir, 0)
		requireCommands("an empty section", slices.Concat(structureRead, structureRead, []string{peek(0)})...)
		if files := takeExports(t, dir); len(files) != 1 || len(files[name]) != 0 {
			t.Fatal("an empty section was not saved as an empty file")
		}

		// Malformed base64, and 7bit with 8-bit or NUL octets, a bare CR or
		// LF, or a line over 998 octets, publish nothing.
		for _, tc := range []struct{ encoding, body string }{
			{"base64", "QUJD\r\n!!!!"},
			{"base64", "QUJ"},
			{"base64", "QUJD QUJD"},
			{"base64", "QU==QUJD"},
			{"7bit", "caf\xe9\r\n"},
			{"7bit", "nul\x00\r\n"},
			{"7bit", "a,b\n1,2\n"},
			{"7bit", "a,b\r1,2"},
			{"7bit", strings.Repeat("9", 999) + "\r\n"},
		} {
			f.setAttachment(leafStructure(tc.encoding, "attachment", len(tc.body)), tc.body)
			requireToolError(t, save(listPart(t, session, f.id)), errUnsupported)
			requireNoExport(t, dir, "malformed "+tc.encoding)
		}

		// Only an exact part ID is accepted; a message ID is not one.
		f.takeLog()
		for _, invalid := range []map[string]any{{}, {"partId": ""}, {"partId": partID, "path": "/tmp"}, {"partID": partID}} {
			requireToolError(t, callTool(t, session, saveAttachmentTool, invalid), errInvalidArgument)
		}
		requireToolError(t, save(f.id), errStaleID)
		f.requireNoBridgeCommands(t, "an invalid part ID")
		requireNoExport(t, dir, "an invalid part ID")

		// The fixture keeps \Seen, which any section FETCH without PEEK
		// would set. After every save and refusal above, the message is
		// still unread, and a fetch without PEEK would have shown as read.
		readState := func() string {
			t.Helper()
			var found wireSearch
			callJSON(t, session, "search_mail", map[string]any{"mailbox": "INBOX"}, &found)
			if len(found.Results) != 1 {
				t.Fatalf("search_mail returned %d results, want 1", len(found.Results))
			}
			return found.Results[0].ReadState
		}
		if state := readState(); state != "unread" {
			t.Fatalf("read state after saves = %q, want unread", state)
		}
		f.reply("UID FETCH 1 (UID BODY[2]<0.9>)")
		if state := readState(); state != "read" {
			t.Fatalf("read state after a fetch without PEEK = %q, want read", state)
		}
	})

	t.Run("File", func(t *testing.T) {
		f := plainForwardFixture(t)
		payload := exportPayload(5000)
		body := wrappedBase64(payload)
		f.setAttachment(leafStructure("base64", "attachment", len(body)), body)
		partID := listPart(t, f.client, f.id)
		refuse := func(dir, code, label string) {
			t.Helper()
			f.takeLog()
			requireToolError(t, callTool(t, localExport(t, f, dir), saveAttachmentTool, saveArgs(partID)), code)
			f.requireNoBridgeCommands(t, label)
		}

		// Each save publishes one complete mode-0600 file under a new
		// generated name and never replaces another.
		dir := newExportDir(t)
		session := localExport(t, f, dir)
		first := requireSaved(t, callTool(t, session, saveAttachmentTool, saveArgs(partID)), dir, len(payload))
		second := requireSaved(t, callTool(t, session, saveAttachmentTool, saveArgs(partID)), dir, len(payload))
		files := takeExports(t, dir)
		if first == second || len(files) != 2 || !bytes.Equal(files[first], payload) || !bytes.Equal(files[second], payload) {
			t.Fatalf("saves published %v, want two distinct complete files", slices.Collect(maps.Keys(files)))
		}

		// A symlink anywhere in the path, a missing directory and one open
		// to group or others are refused before any Bridge read.
		target := newExportDir(t)
		link := filepath.Join(filepath.Dir(target), "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		refuse(link, errUnavailable, "a symlinked export directory")
		parent := filepath.Join(filepath.Dir(dir), "parent")
		if err := os.Symlink(filepath.Dir(target), parent); err != nil {
			t.Fatal(err)
		}
		refuse(filepath.Join(parent, "exports"), errUnavailable, "a symlinked parent")
		requireNoExport(t, target, "a symlinked path")
		refuse(filepath.Join(dir, "missing"), errUnavailable, "a missing export directory")
		shared := newExportDir(t)
		if err := os.Chmod(shared, 0o750); err != nil {
			t.Fatal(err)
		}
		refuse(shared, errUnavailable, "a shared export directory")
		requireNoExport(t, shared, "a shared export directory")

		// On macOS, mode 0700 does not stop an allow ACL entry that new files
		// inherit, so the directory is refused.
		if runtime.GOOS == "darwin" {
			inherited := newExportDir(t)
			if err := exec.Command("/bin/chmod", "+a", "everyone allow list,search,file_inherit,directory_inherit", inherited).Run(); err != nil {
				t.Fatal(err)
			}
			refuse(inherited, errUnavailable, "an inherited ACL")
			requireNoExport(t, inherited, "an inherited ACL")
		}

		// Entries the owner keeps in the directory, hidden or not, are never
		// removed or changed by a save.
		kept := newExportDir(t)
		owned := []string{".croton-probe", ".croton-0.part", "notes"}
		for _, entry := range owned {
			if err := os.WriteFile(filepath.Join(kept, entry), []byte("owner"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		name := requireSaved(t, callTool(t, localExport(t, f, kept), saveAttachmentTool, saveArgs(partID)), kept, len(payload))
		entries, err := os.ReadDir(kept)
		if err != nil || len(entries) != 4 {
			t.Fatalf("a save beside owner files left %d entries: %v", len(entries), err)
		}
		for _, entry := range owned {
			if content, err := os.ReadFile(filepath.Join(kept, entry)); err != nil || string(content) != "owner" {
				t.Fatalf("owner entry %s changed: %v", entry, err)
			}
		}
		if content, err := os.ReadFile(filepath.Join(kept, name)); err != nil || !bytes.Equal(content, payload) {
			t.Fatalf("the saved file is not the attachment: %v", err)
		}

		// On macOS, a deny delete_child ACL entry or an append-only flag could
		// stop a failed save removing its temporary file, so either is refused
		// before any entry is created.
		if runtime.GOOS == "darwin" {
			for _, tc := range []struct{ set, clear []string }{
				{[]string{"/bin/chmod", "+a", "everyone deny delete_child"}, []string{"/bin/chmod", "-N"}},
				{[]string{"/usr/bin/chflags", "uappnd"}, []string{"/usr/bin/chflags", "nouappnd"}},
			} {
				blocked := newExportDir(t)
				if err := exec.Command(tc.set[0], append(tc.set[1:], blocked)...).Run(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = exec.Command(tc.clear[0], append(tc.clear[1:], blocked)...).Run() })
				refuse(blocked, errUnavailable, tc.set[len(tc.set)-1])
				if entries, err := os.ReadDir(blocked); err != nil || len(entries) != 0 {
					t.Fatalf("%s: a refused save left %d entries: %v", tc.set[len(tc.set)-1], len(entries), err)
				}
			}
		}
		// Linux refuses an append-only directory the same way. Setting the
		// flag needs CAP_LINUX_IMMUTABLE, so only a privileged run checks it.
		if appendOnly := newExportDir(t); runtime.GOOS == "linux" && exec.Command("chattr", "+a", appendOnly).Run() == nil {
			t.Cleanup(func() { _ = exec.Command("chattr", "-a", appendOnly).Run() })
			refuse(appendOnly, errUnavailable, "an append-only directory")
			if entries, err := os.ReadDir(appendOnly); err != nil || len(entries) != 0 {
				t.Fatalf("an append-only directory kept %d entries: %v", len(entries), err)
			}
		}
		// Without statx, Linux cannot see those flags, so it refuses the
		// directory too, before creating anything.
		if restore, ok := failStatx(); ok {
			unknown := newExportDir(t)
			func() {
				defer restore()
				refuse(unknown, errUnavailable, "a directory without statx")
			}()
			if entries, err := os.ReadDir(unknown); err != nil || len(entries) != 0 {
				t.Fatalf("a directory without statx kept %d entries: %v", len(entries), err)
			}
		}

		// A generated name that already exists is never replaced: the save
		// fails, the owner's file keeps its bytes and no temporary file stays.
		// If the temporary file cannot be removed, the save says so.
		collide := newExportDir(t)
		fixed := strings.Repeat("0", 32)
		generate := randomName
		randomName = func() string { return fixed }
		t.Cleanup(func() { randomName = generate })
		if err := os.WriteFile(filepath.Join(collide, "attachment-"+fixed), []byte("owner"), 0o600); err != nil {
			t.Fatal(err)
		}
		requireToolError(t, callTool(t, localExport(t, f, collide), saveAttachmentTool, saveArgs(partID)), errUnavailable)
		if files := takeExports(t, collide); len(files) != 1 || string(files["attachment-"+fixed]) != "owner" {
			t.Fatal("a colliding save replaced the existing file")
		}
		if err := os.WriteFile(filepath.Join(collide, "attachment-"+fixed), []byte("owner"), 0o600); err != nil {
			t.Fatal(err)
		}
		remove := unlinkat
		unlinkat = func(int, string, int) error { return unix.EACCES }
		func() {
			defer func() { unlinkat = remove }()
			requireToolError(t, callTool(t, localExport(t, f, collide), saveAttachmentTool, saveArgs(partID)), errCleanupFailed)
		}()
		if err := os.Remove(filepath.Join(collide, ".croton-"+fixed+".part")); err != nil {
			t.Fatalf("an unremovable temporary file was not left for the owner: %v", err)
		}
		if files := takeExports(t, collide); len(files) != 1 || string(files["attachment-"+fixed]) != "owner" {
			t.Fatal("a save that could not clean up replaced the existing file")
		}
		randomName = generate

		// A directory holding 32 entries is full until the owner clears one.
		full := newExportDir(t)
		for index := range maxExportFiles {
			if err := os.WriteFile(filepath.Join(full, fmt.Sprintf("owner-%02d", index)), []byte("kept"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		refuse(full, errBoundsExceeded, "a full export directory")
		if err := os.Remove(filepath.Join(full, "owner-00")); err != nil {
			t.Fatal(err)
		}
		requireSaved(t, callTool(t, localExport(t, f, full), saveAttachmentTool, saveArgs(partID)), full, len(payload))
		entries, err = os.ReadDir(full)
		if err != nil || len(entries) != maxExportFiles {
			t.Fatalf("full directory holds %d entries: %v", len(entries), err)
		}
		for _, entry := range entries {
			if exportName.MatchString(entry.Name()) {
				continue
			}
			if kept, err := os.ReadFile(filepath.Join(full, entry.Name())); err != nil || string(kept) != "kept" {
				t.Fatalf("owner file %s changed", entry.Name())
			}
		}

		// Saves to one directory are serialized: one already holding its
		// lock makes another busy.
		locked := newExportDir(t)
		held, err := os.Open(locked)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(int(held.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		refuse(locked, errBusy, "a locked export directory")
		_ = held.Close()
		requireNoExport(t, locked, "a locked export directory")

		// A remote bearer refused at publish leaves no file, not even the
		// temporary one.
		denied := newExportDir(t)
		remote := seenClient(t, exportEndpoint(t, f.store.adapter, true, denied, func() bool { return false }), "export.test", "2026-07-28")
		requireToolError(t, callTool(t, remote, saveAttachmentTool, saveArgs(partID)), errAccessDenied)
		if entries, err := os.ReadDir(denied); err != nil || len(entries) != 0 {
			t.Fatalf("a refused publish left %d entries: %v", len(entries), err)
		}

		// A call canceled while its bearer guard waits publishes nothing,
		// even when the guard then allows it.
		canceled := newExportDir(t)
		export, code := openExportDir(canceled)
		if code != "" {
			t.Fatal(code)
		}
		ctx, cancel := context.WithCancel(t.Context())
		guarded := bridge.WithWriteDispatch(ctx, func(publish func()) bool {
			cancel()
			publish()
			return true
		})
		_, code = export.publish(guarded, payload)
		export.Close()
		if code != errCanceled {
			t.Fatalf("a save canceled at its guard returned %q", code)
		}
		if entries, err := os.ReadDir(canceled); err != nil || len(entries) != 0 {
			t.Fatalf("a save canceled at its guard left %d entries: %v", len(entries), err)
		}
	})
}
