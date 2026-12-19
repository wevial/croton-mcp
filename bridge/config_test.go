package bridge_test

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/wevial/croton-mcp/bridge"
)

func TestTLSConfigSerializesSPKIPinWithExplicitName(t *testing.T) {
	value := strings.Repeat("a", 64)
	encoded, err := json.Marshal(bridge.TLSConfig{SPKISHA256: value})
	if err != nil {
		t.Fatalf("marshal TLS config: %v", err)
	}
	if got, want := string(encoded), `{"spkiSha256":"`+value+`"}`; got != want {
		t.Fatalf("TLS config JSON = %s, want %s", got, want)
	}
}

func TestDraftSaveBudget(t *testing.T) {
	t.Parallel()

	command, err := json.Marshal(credentialHelper(t, "valid"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, field     string
		draft, ordinary int
	}{
		{name: "omitted", draft: 20000, ordinary: 5000},
		{name: "shorter", field: `,"commandTimeoutMs":1000`, draft: 1000, ordinary: 1000},
		{name: "longer", field: `,"commandTimeoutMs":30000`, draft: 30000, ordinary: 30000},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var input bridge.Config
			raw := `{"imap":{"credentialCommand":` + string(command) + `,"tls":{"spkiSha256":"` + strings.Repeat("a", 64) + `"}` + test.field + `}}`
			if err := json.Unmarshal([]byte(raw), &input); err != nil {
				t.Fatal(err)
			}
			config, err := bridge.ValidateConfig(input)
			if err != nil {
				t.Fatalf("ValidateConfig: %v", err)
			}
			if config.Bounds.DraftTimeoutMs != test.draft || config.IMAP.CommandTimeoutMs != test.ordinary || config.IMAP.ConnectTimeoutMs != 5000 {
				t.Fatalf("draft, command and connect timeouts = %d, %d and %d ms, want %d, %d and 5000",
					config.Bounds.DraftTimeoutMs, config.IMAP.CommandTimeoutMs, config.IMAP.ConnectTimeoutMs, test.draft, test.ordinary)
			}
		})
	}
}

func TestValidateConfigMergesDefaultsAndClampsBounds(t *testing.T) {
	t.Parallel()

	config, err := bridge.ValidateConfig(bridge.Config{
		IMAP: bridge.IMAPConfig{
			CredentialCommand: credentialHelper(t, "valid"),
			TLS: bridge.TLSConfig{
				SPKISHA256: strings.Repeat("a", 64),
			},
		},
		Bounds: bridge.BoundsPatch{
			MaxSearchResults:   bridge.Int(300),
			MaxBodyBytes:       bridge.Int(128),
			MaxPreviewChars:    bridge.Int(0),
			MaxThreadFetches:   bridge.Int(99),
			MaxAttachmentCount: bridge.Int(101),
			MaxFolderResults:   bridge.Int(10),
			MaxOutputBytes:     bridge.Int(400001),
			MaxThreadMessages:  bridge.Int(101),
			MaxHeaderBytes:     bridge.Int(65537),
			MaxMimeParts:       bridge.Int(201),
		},
	})
	if err != nil {
		t.Fatalf("ValidateConfig: %v", err)
	}

	if got, want := config.IMAP.Host, "127.0.0.1"; got != want {
		t.Fatalf("default host = %q, want %q", got, want)
	}
	if got, want := config.IMAP.Port, 1143; got != want {
		t.Fatalf("default port = %d, want %d", got, want)
	}
	if got, want := config.IMAP.TLSMode, bridge.TLSModeStartTLS; got != want {
		t.Fatalf("default TLS mode = %q, want %q", got, want)
	}

	for _, test := range []struct {
		name string
		got  int
		want int
	}{
		{name: "search", got: config.Bounds.MaxSearchResults, want: 250},
		{name: "body", got: config.Bounds.MaxBodyBytes, want: 128},
		{name: "preview", got: config.Bounds.MaxPreviewChars, want: 0},
		{name: "thread fetches", got: config.Bounds.MaxThreadFetches, want: 99},
		{name: "attachments", got: config.Bounds.MaxAttachmentCount, want: 100},
		{name: "folders", got: config.Bounds.MaxFolderResults, want: 10},
		{name: "output", got: config.Bounds.MaxOutputBytes, want: 400000},
		{name: "thread messages", got: config.Bounds.MaxThreadMessages, want: 100},
		{name: "headers", got: config.Bounds.MaxHeaderBytes, want: 65536},
		{name: "MIME parts", got: config.Bounds.MaxMimeParts, want: 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if test.got != test.want {
				t.Fatalf("bound = %d, want %d", test.got, test.want)
			}
		})
	}
}

func TestValidateConfigRejectsMissingTrustRelativeCommandsAndUnboundedTimeouts(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name   string
		config bridge.Config
		code   string
	}{
		{
			name:   "missing trust",
			config: bridge.Config{IMAP: bridge.IMAPConfig{CredentialCommand: credentialHelper(t, "valid")}},
			code:   bridge.CodeTLSRequired,
		},
		{
			name: "relative command",
			config: bridge.Config{IMAP: bridge.IMAPConfig{
				CredentialCommand: []string{"pass"},
				TLS:               bridge.TLSConfig{SPKISHA256: strings.Repeat("a", 64)},
			}},
			code: bridge.CodeInvalidConfig,
		},

		{
			name: "unbounded connect timeout",
			config: bridge.Config{IMAP: bridge.IMAPConfig{
				CredentialCommand: credentialHelper(t, "valid"),
				TLS:               bridge.TLSConfig{SPKISHA256: strings.Repeat("a", 64)},
				ConnectTimeoutMs:  60001,
			}},
			code: bridge.CodeInvalidConfig,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if _, err := bridge.ValidateConfig(test.config); bridge.CodeOf(err) != test.code {
				t.Fatalf("ValidateConfig error = %v, want %q", err, test.code)
			}
		})
	}
}

func TestValidateConfigDoesNotReadTrustAnchorFiles(t *testing.T) {
	t.Parallel()

	config, err := bridge.ValidateConfig(bridge.Config{IMAP: bridge.IMAPConfig{
		CredentialCommand: credentialHelper(t, "valid"),
		TLS:               bridge.TLSConfig{TrustAnchorFile: "/not-a-real-test-trust-anchor.pem"},
	}})
	if err != nil {
		t.Fatalf("ValidateConfig read a trust-anchor file: %v", err)
	}
	if got, want := config.IMAP.TLS.TrustAnchorFile, "/not-a-real-test-trust-anchor.pem"; got != want {
		t.Fatalf("trust-anchor path = %q, want %q", got, want)
	}
}

func TestValidateConfigChecksSMTPOnlyWhereUsed(t *testing.T) {
	t.Parallel()

	config := bridge.Config{
		IMAP: bridge.IMAPConfig{
			CredentialCommand: credentialHelper(t, "valid"),
			TLS:               bridge.TLSConfig{SPKISHA256: strings.Repeat("a", 64)},
		},
		Forward: bridge.ForwardConfig{SMTPPort: 1025},
	}
	validated, err := bridge.ValidateConfig(config)
	if err != nil {
		t.Fatal("preview-only stdio rejected unused SMTP settings", err)
	}
	if bridge.CodeOf(config.Forward.ValidateSMTP(validated.IMAP.Host)) != bridge.CodeInvalidConfig {
		t.Fatal("SMTP use accepted settings without a state directory")
	}

	config.Forward.Enabled = true
	if _, err := bridge.ValidateConfig(config); bridge.CodeOf(err) != bridge.CodeInvalidConfig {
		t.Fatal("stdio submission accepted settings without a state directory", err)
	}
}

func TestValidateConfigChecksDraftSenders(t *testing.T) {
	t.Parallel()

	config := bridge.Config{IMAP: bridge.IMAPConfig{
		CredentialCommand: credentialHelper(t, "valid"),
		TLS:               bridge.TLSConfig{SPKISHA256: strings.Repeat("a", 64)},
	}}
	validated, err := bridge.ValidateConfig(config)
	if err != nil || len(validated.DraftSenders) != 0 || validated.ExposeDraftSenders {
		t.Fatal("an absent draftSenders list approved or exposed a sender", err)
	}
	var writes bridge.WritesConfig
	if err := json.Unmarshal([]byte(`{"exposeDraftSenders":true}`), &writes); err != nil {
		t.Fatal(err)
	}
	config.Writes = writes
	if validated, err = bridge.ValidateConfig(config); err != nil || !validated.ExposeDraftSenders {
		t.Fatal("the exposeDraftSenders opt-in was not kept", err)
	}

	aliases := func(login, domain string, count int) []bridge.DraftSender {
		senders := make([]bridge.DraftSender, 0, count)
		for index := range count {
			senders = append(senders, bridge.DraftSender{Login: login, Address: "alias" + strconv.Itoa(index) + "@" + domain})
		}
		return senders
	}
	for _, count := range []int{12, 32} {
		config.Writes.DraftSenders = aliases("owner@bridge.test", "Example.TEST", count)
		validated, err = bridge.ValidateConfig(config)
		if err != nil || !slices.Equal(validated.DraftSenders, aliases("owner@bridge.test", "example.test", count)) {
			t.Fatalf("%d distinct pairs were not kept in order with canonical domains: %v", count, err)
		}
	}

	duplicateLast := aliases("owner@bridge.test", "example.test", 32)
	duplicateLast[31] = bridge.DraftSender{Login: "owner@BRIDGE.test", Address: "alias0@EXAMPLE.test"}
	for _, senders := range [][]bridge.DraftSender{
		append(aliases("owner@bridge.test", "example.test", 17), aliases("other@bridge.test", "example.test", 16)...),
		duplicateLast,
		{{Login: "owner@bridge.test", Address: "alias@example.test"}, {Login: "owner@BRIDGE.test", Address: "alias@EXAMPLE.test"}},
		{{Login: "owner@bridge.test", Address: "owner@Bridge.TEST"}},
		{{Login: "owner@bridge.test", Address: "Alias <alias@example.test>"}},
		{{Login: "owner@bridge.test", Address: "alias@example.test, other@example.test"}},
		{{Login: "owner@bridge.test"}},
		{{Address: "alias@example.test"}},
	} {
		config.Writes.DraftSenders = senders
		if _, err := bridge.ValidateConfig(config); bridge.CodeOf(err) != bridge.CodeInvalidConfig {
			t.Fatalf("ValidateConfig accepted draftSenders %v: %v", senders, err)
		}
	}
}
