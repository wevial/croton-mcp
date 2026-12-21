package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/testkit"
)

// fakeMail is a deterministic Mail implementation for protocol-level tests;
// err fails every call.
type fakeMail struct {
	folders     []bridge.Folder
	searched    []bridge.MessageMetadata
	partial     bool
	metadata    bridge.MessageMetadata
	body        []byte
	headers     map[string]bridge.MessageHeaders
	headerErr   map[string]error
	headerReads int
	structure   bridge.MessageAttachmentStructure
	err         error
}

func (mail *fakeMail) ListFolders(context.Context) ([]bridge.Folder, error) {
	return mail.folders, mail.err
}

func (mail *fakeMail) FolderCounts(context.Context, string) (bridge.Folder, bridge.MailboxStatus, error) {
	return bridge.Folder{}, bridge.MailboxStatus{}, mail.err
}

func (mail *fakeMail) Status(context.Context, string) (bridge.MailboxStatus, error) {
	return bridge.MailboxStatus{}, mail.err
}

func (mail *fakeMail) SearchMailPage(context.Context, bridge.SearchQuery) (bridge.SearchPage, error) {
	return bridge.SearchPage{Messages: mail.searched, Truncated: mail.partial}, mail.err
}

func (mail *fakeMail) GetMessageMetadata(context.Context, string) (bridge.MessageMetadata, error) {
	return mail.metadata, mail.err
}

func (mail *fakeMail) GetMessage(context.Context, string) (bridge.NormalizedMessage, error) {
	if mail.err != nil {
		return bridge.NormalizedMessage{}, mail.err
	}

	return bridge.NormalizeMessage(bytes.NewReader(mail.body), bridge.NormalizeOptions{})
}

func (mail *fakeMail) GetMessageHeaders(_ context.Context, identifier string) (bridge.MessageHeaders, error) {
	mail.headerReads++
	if mail.err != nil {
		return bridge.MessageHeaders{}, mail.err
	}
	if err := mail.headerErr[identifier]; err != nil {
		return bridge.MessageHeaders{}, err
	}

	return mail.headers[identifier], nil
}

func (mail *fakeMail) GetMessageAttachmentStructure(context.Context, string) (bridge.MessageAttachmentStructure, error) {
	return mail.structure, mail.err
}

func (mail *fakeMail) SearchThreadLinks(context.Context, bridge.ThreadLinkQuery) (bridge.ThreadLinks, error) {
	return bridge.ThreadLinks{}, mail.err
}

func (mail *fakeMail) SentMailbox(context.Context, string) (string, error) {
	return "", mail.err
}

func connectTestClient(t *testing.T, options Options) *mcp.ClientSession {
	t.Helper()

	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	serverSession, err := New(options).sdk.Connect(context.Background(), serverTransport, nil)
	if err != nil {
		t.Fatalf("connect server: %v", err)
	}
	t.Cleanup(func() { _ = serverSession.Close() })

	client := mcp.NewClient(&mcp.Implementation{Name: "croton-test-client", Version: "0.0.0"}, nil)
	clientSession, err := client.Connect(context.Background(), clientTransport, nil)
	if err != nil {
		t.Fatalf("connect client: %v", err)
	}
	t.Cleanup(func() { _ = clientSession.Close() })

	return clientSession
}

func callTool(t *testing.T, session *mcp.ClientSession, name string, arguments any) *mcp.CallToolResult {
	t.Helper()

	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	return result
}

func resultText(t *testing.T, result *mcp.CallToolResult) string {
	t.Helper()

	if len(result.Content) != 1 {
		t.Fatalf("content items = %d, want 1", len(result.Content))
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content type = %T, want *mcp.TextContent", result.Content[0])
	}
	return text.Text
}

func decodeResult(t *testing.T, result *mcp.CallToolResult, target any) {
	t.Helper()

	if result.IsError {
		t.Fatalf("unexpected tool error: %s", resultText(t, result))
	}
	if err := json.Unmarshal([]byte(resultText(t, result)), target); err != nil {
		t.Fatalf("tool result is not valid JSON: %v: %s", err, resultText(t, result))
	}
}

func requireToolError(t *testing.T, result *mcp.CallToolResult, wantCode string) {
	t.Helper()

	text := resultText(t, result)
	if !result.IsError || text != `{"error":{"code":"`+wantCode+`"}}` {
		t.Fatalf("result = %s (isError %v), want tool error %q", text, result.IsError, wantCode)
	}
}

func TestToolCatalogIsExactlySevenReadOnlyTools(t *testing.T) {
	t.Parallel()

	session := connectTestClient(t, Options{Mail: &fakeMail{}})

	listed, err := session.ListTools(context.Background(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}

	want := map[string]bool{"get_message": true, "get_thread": true, "list_attachments": true, "list_folders": true, "search_mail": true, "select_digest_candidates": true, serverStatusTool: true}
	if len(listed.Tools) != len(want) {
		t.Fatalf("tool count = %d, want %d", len(listed.Tools), len(want))
	}
	for _, tool := range listed.Tools {
		if !want[tool.Name] {
			t.Fatalf("unexpected tool %q", tool.Name)
		}
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint || tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint {
			t.Errorf("tool %q is not annotated read-only and closed-world", tool.Name)
		}

		schemaJSON, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatalf("marshal %q input schema: %v", tool.Name, err)
		}
		var schema struct {
			Type                 string `json:"type"`
			AdditionalProperties *bool  `json:"additionalProperties"`
			Properties           map[string]struct {
				Type      string `json:"type"`
				MaxLength *int   `json:"maxLength"`
				MaxBytes  *int   `json:"x-maxBytes"`
				Maximum   *int   `json:"maximum"`
				Minimum   *int   `json:"minimum"`
				MinItems  *int   `json:"minItems"`
				MaxItems  *int   `json:"maxItems"`
				Items     *struct {
					Type      string `json:"type"`
					MinLength *int   `json:"minLength"`
					MaxLength *int   `json:"maxLength"`
					MaxBytes  *int   `json:"x-maxBytes"`
				} `json:"items"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(schemaJSON, &schema); err != nil {
			t.Fatalf("decode %q input schema: %v", tool.Name, err)
		}
		if schema.Type != "object" || schema.AdditionalProperties == nil || *schema.AdditionalProperties {
			t.Errorf("tool %q schema is not a closed object", tool.Name)
		}
		for name, property := range schema.Properties {
			switch {
			case property.Type == "string" && property.MaxLength != nil && property.MaxBytes != nil && *property.MaxLength > 0:
			case property.Type == "integer" && property.Minimum != nil && property.Maximum != nil:
			case property.Type == "boolean":
			case property.Type == "array" && property.MinItems != nil && *property.MinItems > 0 && property.MaxItems != nil && *property.MaxItems >= *property.MinItems &&
				property.Items != nil && property.Items.Type == "string" && property.Items.MinLength != nil && *property.Items.MinLength > 0 &&
				property.Items.MaxLength != nil && property.Items.MaxBytes != nil && *property.Items.MaxLength >= *property.Items.MinLength:
			default:
				t.Errorf("%s.%s is not a bounded property: %+v", tool.Name, name, property)
			}
		}
		if folders, ok := schema.Properties["extraFolders"]; tool.Name == "get_thread" && (!ok || folders.MaxItems == nil || *folders.MaxItems != maxThreadExtraFolders ||
			folders.Items == nil || folders.Items.MaxLength == nil || *folders.Items.MaxLength != maxMailboxArgumentBytes) {
			t.Errorf("get_thread.extraFolders = %+v, want 1 to %d names of up to %d bytes", folders, maxThreadExtraFolders, maxMailboxArgumentBytes)
		}
	}

	capabilities, err := json.Marshal(session.InitializeResult().Capabilities)
	if err != nil {
		t.Fatalf("marshal capabilities: %v", err)
	}
	if string(capabilities) != `{"tools":{}}` {
		t.Fatalf("capabilities = %s, want only a fixed tool catalog", capabilities)
	}
	if _, err := session.ListResources(context.Background(), &mcp.ListResourcesParams{}); err == nil {
		t.Error("resources/list unexpectedly succeeded")
	}
	if _, err := session.ListPrompts(context.Background(), &mcp.ListPromptsParams{}); err == nil {
		t.Error("prompts/list unexpectedly succeeded")
	}
}

// TestReadmeToolList requires the README to name every tool the full stdio
// catalog registers exactly once, under the heading of its mail group, and no
// other tool or retired setting. A word with an underscore counts as a tool
// name; a plain word counts only when it is a registered tool.
func TestReadmeToolList(t *testing.T) {
	server, adapter := startIntegrationAdapter(t, testkit.Options{Stateful: triageSeeds()})
	// The full catalog includes the opt-in list_sender_addresses.
	cfg := integrationConfig(t, server, bridge.BoundsPatch{})
	cfg.Writes.ExposeDraftSenders = true
	exposing, err := bridge.NewAdapter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exposing.Close() })
	forward := NewForwardPreviews(exposing)
	forward.Submission = newSMTPPeer(t, "", "").config
	session := connectTestClient(t, Options{Mail: adapter, Triage: adapter, Forward: forward, Writes: true, ExportDir: t.TempDir()})
	listed, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, tool := range listed.Tools {
		group, ok := mailGroups[tool.Name]
		if !ok {
			group = owneroauth.ScopeRead
		}
		want[tool.Name] = group
	}
	for name := range mailGroups {
		if _, ok := want[name]; !ok {
			t.Fatalf("full catalog does not register %s", name)
		}
	}

	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	// Only rendered text counts, headings included, and a tool name counts
	// whether or not it is code.
	visible := readmeVisible(string(raw))
	got := map[string]string{}
	group := ""
	for _, line := range visible {
		if heading, ok := strings.CutPrefix(line, "#"); ok {
			group = ""
			if name := strings.Trim(strings.TrimLeft(heading, "#"), " `\n"); strings.HasPrefix(line, "### ") && slices.Contains([]string{owneroauth.ScopeRead, owneroauth.ScopeOrganize, owneroauth.ScopeSend}, name) {
				group = name
			}
		}
		for _, match := range readmeToolName.FindAllStringSubmatch(line, -1) {
			name := match[1]
			if _, ok := want[name]; !ok && !strings.Contains(name, "_") {
				continue
			}
			if _, ok := got[name]; ok {
				t.Errorf("README names %s more than once", name)
			}
			got[name] = group
		}
	}
	for name, group := range want {
		if got[name] != group {
			t.Errorf("README lists %s under %q, want %q", name, got[name], group)
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("README names %s, which the catalog does not register", name)
		}
	}

	// A claim may wrap across lines or blocks, carry emphasis or code markup,
	// or sit in link text; a retired key may also sit in a link destination.
	prose := func(text string) string {
		return strings.ToLower(strings.Join(strings.Fields(readmeMarkup.Replace(text)), " "))
	}
	rendered, linked := prose(strings.Join(visible, " ")), prose(string(raw))
	for _, retired := range []string{"mutations", "remoteWrites", "no tagged release", "never sends mail", "labels are not supported"} {
		if retired = strings.ToLower(retired); strings.Contains(rendered, retired) || strings.Contains(linked, retired) {
			t.Errorf("README still says %q", retired)
		}
	}
}

// readmeVisible returns the README's lines as rendered: without HTML
// comments (even an unclosed one), link destinations, link reference
// definitions, backslash escapes or the blockquote markers that open a line.
func readmeVisible(raw string) []string {
	text := readmeComment.ReplaceAllString(raw, "")
	text = readmeReference.ReplaceAllString(text, "")
	text = readmeLinkTarget.ReplaceAllString(text, "]")
	text = readmeEscape.ReplaceAllString(text, "$1")
	var lines []string
	for line := range strings.Lines(text) {
		lines = append(lines, readmeQuote.ReplaceAllString(line, ""))
	}
	return lines
}

// readmeToolName matches a word that may be a tool name, readmeComment an
// HTML comment, readmeReference a link reference definition,
// readmeLinkTarget the destination of an inline link, readmeEscape a
// backslash escape, readmeQuote the blockquote markers that open a line and
// readmeMarkup the inline markup characters.
var (
	readmeToolName   = regexp.MustCompile(`(?:^|[^a-z0-9])([a-z]+(?:_[a-z]+)*)`)
	readmeComment    = regexp.MustCompile(`(?s)<!--.*?(?:-->|$)`)
	readmeReference  = regexp.MustCompile(`(?m)^ {0,3}\[[^\]]+\]:.*$`)
	readmeLinkTarget = regexp.MustCompile(`\]\([^)]*\)`)
	readmeEscape     = regexp.MustCompile(`\\([[:punct:]])`)
	readmeQuote      = regexp.MustCompile(`^(?:[ \t]*>)+[ \t]?`)
	readmeMarkup     = strings.NewReplacer("*", "", "_", "", "`", "", "~", "", "\\", "", "[", "", "]", "")
)
