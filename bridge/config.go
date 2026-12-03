package bridge

import (
	"encoding/json"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	TLSModeStartTLS = "starttls"
	TLSModeImplicit = "implicit"

	defaultHost           = "127.0.0.1"
	defaultPort           = 1143
	defaultConnectTimeout = 5 * time.Second
	defaultCommandTimeout = 5 * time.Second
)

// MaxOperationTimeout caps every configured connect and command timeout.
const MaxOperationTimeout = time.Minute

// Config is the untrusted, in-memory connection configuration supplied to bridge.
// CredentialCommand is an exception: it is an operator-controlled privileged
// capability that executes the configured absolute argv verbatim.
type Config struct {
	IMAP        IMAPConfig        `json:"imap"`
	Bounds      BoundsPatch       `json:"bounds"`
	Audit       AuditConfig       `json:"audit"`
	Writes      WritesConfig      `json:"writes"`
	Forward     ForwardConfig     `json:"forward"`
	Attachments AttachmentsConfig `json:"attachments"`
}

// AttachmentsConfig names the owner's private directory on the Croton host
// that save_attachment writes into. Empty leaves save_attachment off.
type AttachmentsConfig struct {
	ExportDir string `json:"exportDir,omitempty"`
}

// IMAPConfig configures the local Proton Mail Bridge endpoint.
type IMAPConfig struct {
	Host              string    `json:"host"`
	Port              int       `json:"port"`
	TLSMode           string    `json:"tlsMode"`
	CredentialCommand []string  `json:"credentialCommand"`
	TLS               TLSConfig `json:"tls"`
	ConnectTimeoutMs  int       `json:"connectTimeoutMs"`
	CommandTimeoutMs  int       `json:"commandTimeoutMs"`
	// WrapTransport, when set, wraps each IMAP connection once TLS is
	// established, beneath every Croton read bound. Owner configuration
	// never sets it; tests use it to observe what the client reads.
	WrapTransport func(net.Conn) net.Conn `json:"-"`
}

// TLSConfig supplies explicit trust material for the Bridge certificate.
type TLSConfig struct {
	// TrustAnchorFile names one regular file containing the exact Bridge leaf
	// certificate PEM. Certificate-authority bundles are intentionally rejected.
	// File anchors are supported only on Linux, Darwin, and FreeBSD; use
	// SPKISHA256 on other platforms.
	TrustAnchorFile string `json:"trustAnchorFile,omitempty"`
	// SPKISHA256 is the lowercase hexadecimal SHA-256 pin of the
	// certificate's SubjectPublicKeyInfo, not of the complete certificate.
	SPKISHA256 string `json:"spkiSha256,omitempty"`
	MinVersion string `json:"minVersion,omitempty"`
}

// AuditConfig controls metadata-only audit logging in the MCP layer.
type AuditConfig struct {
	Enabled bool `json:"enabled"`
}

// WritesConfig is the owner's switch for mail writes over stdio and HTTP.
// Absent or true makes eligible writes available, except that HTTP Archive
// and Trash need an explicit true; false keeps both transports read-only. It never
// approves an individual call or grants an HTTP scope.
// Scopes narrows stdio writes only; HTTP grants stay independent of it.
type WritesConfig struct {
	Enabled *bool        `json:"enabled,omitempty"`
	Scopes  *WriteScopes `json:"scopes,omitempty"`
}

func (cfg WritesConfig) On() bool {
	return cfg.Enabled == nil || *cfg.Enabled
}

// Local write scopes use the HTTP scope identifiers for the same actions.
const (
	WriteScopeSeen               = "mail.seen"
	WriteScopeMove               = "mail.move"
	WriteScopeArchive            = "mail.archive"
	WriteScopeTrash              = "mail.trash"
	WriteScopeForward            = "mail.forward"
	WriteScopeSend               = "mail.send"
	WriteScopeReply              = "mail.reply"
	WriteScopeDraft              = "mail.draft"
	WriteScopeStar               = "mail.star"
	WriteScopeRestore            = "mail.restore"
	WriteScopeSpam               = "mail.spam"
	WriteScopeLabelApply         = "mail.label_apply"
	WriteScopeLabelRemove        = "mail.label_remove"
	WriteScopeReplyAll           = "mail.reply_all"
	WriteScopeDraftSend          = "mail.draft_send"
	WriteScopeExport             = "mail.attachment_export"
	WriteScopeSendAttachments    = "mail.send_attachments"
	WriteScopeReplyAttachments   = "mail.reply_attachments"
	WriteScopeForwardAttachments = "mail.forward_attachments"
	WriteScopeDraftEdit          = "mail.draft_edit"
	WriteScopeDraftDiscard       = "mail.draft_discard"
)

var writeScopes = []string{WriteScopeSeen, WriteScopeMove, WriteScopeArchive, WriteScopeTrash, WriteScopeForward, WriteScopeSend, WriteScopeReply, WriteScopeDraft, WriteScopeStar, WriteScopeRestore, WriteScopeSpam, WriteScopeLabelApply, WriteScopeLabelRemove, WriteScopeReplyAll, WriteScopeDraftSend, WriteScopeExport, WriteScopeSendAttachments, WriteScopeReplyAttachments, WriteScopeForwardAttachments, WriteScopeDraftEdit, WriteScopeDraftDiscard}

// WriteScopes is the owner's list of local write actions. Nil grants every
// supported action; an empty list grants none.
type WriteScopes []string

// UnmarshalJSON accepts only an array of distinct, exactly spelled scopes.
func (scopes *WriteScopes) UnmarshalJSON(data []byte) error {
	var names []string
	if err := json.Unmarshal(data, &names); err != nil || names == nil || !WriteScopes(names).valid() {
		return errorCode(CodeInvalidConfig)
	}

	*scopes = names
	return nil
}

func (scopes WriteScopes) valid() bool {
	for index, scope := range scopes {
		if !slices.Contains(writeScopes, scope) || slices.Contains(scopes[:index], scope) {
			return false
		}
	}
	return true
}

// Grants reports whether the list, or its absence, grants one known scope.
func (scopes *WriteScopes) Grants(scope string) bool {
	return slices.Contains(writeScopes, scope) && (scopes == nil || slices.Contains(*scopes, scope))
}

const (
	DefaultForwardDailyLimit = 10
	MaxForwardDailyLimit     = 100
	MaxRememberedRecipients  = 100
)

// ForwardConfig describes the operator's settings for a local SMTP session.
type ForwardConfig struct {
	Enabled              bool     `json:"enabled"`
	SMTPPort             int      `json:"smtpPort"`
	SMTPTLSMode          string   `json:"smtpTLSMode"`
	SMTPSPKISHA256       string   `json:"smtpSPKISHA256"`
	StateDir             string   `json:"stateDir"`
	RememberedRecipients []string `json:"rememberedRecipients,omitempty"`
	AutoRemember         *bool    `json:"autoRemember,omitempty"`
	DailyLimit           *int     `json:"dailyLimit,omitempty"`
}

// CanonicalForwardMailbox preserves the local part, including case and tags.
func CanonicalForwardMailbox(address string) (string, bool) {
	if !ValidForwardMailbox(address) {
		return "", false
	}

	local, domain, _ := strings.Cut(address, "@")
	if ip, ok := strings.CutPrefix(domain, "[IPv6:"); ok {
		addr, _ := netip.ParseAddr(strings.TrimSuffix(ip, "]"))
		return local + "@[IPv6:" + addr.String() + "]", true
	}
	return local + "@" + strings.ToLower(domain), true
}

// MaxForwardRecipients bounds the mailboxes of one SMTP envelope.
const MaxForwardRecipients = 10

// ValidForwardRecipients reports whether recipients holds 1 to
// MaxForwardRecipients valid mailboxes that stay distinct under
// CanonicalForwardMailbox.
func ValidForwardRecipients(recipients []string) bool {
	if len(recipients) == 0 || len(recipients) > MaxForwardRecipients {
		return false
	}
	seen := make(map[string]bool, len(recipients))
	for _, recipient := range recipients {
		address, ok := CanonicalForwardMailbox(recipient)
		if !ok || seen[address] {
			return false
		}
		seen[address] = true
	}
	return true
}

// SMTPConfigured reports whether the owner named a Bridge SMTP port. A remote
// send_forward, and send_mail, send_mail_with_attachments, reply_mail,
// reply_mail_with_attachments, forward_with_attachments, reply_all_mail and
// send_draft on either transport, need it; stdio send_forward also needs
// Enabled.
func (cfg ForwardConfig) SMTPConfigured() bool {
	return cfg.SMTPPort != 0
}

// ValidateSMTP checks the submission settings on the validated IMAP host. It
// runs only where those settings are used, so preview-only stdio ignores them
// and omits send_mail, send_mail_with_attachments, reply_mail,
// reply_mail_with_attachments, forward_with_attachments, reply_all_mail and
// send_draft unless they pass.
func (cfg ForwardConfig) ValidateSMTP(host string) error {
	if _, err := ParseLoopbackEndpoint(host, cfg.SMTPPort); err != nil {
		return err
	}
	if !cfg.validTLSMode() {
		return errorCode(CodeInvalidConfig)
	}
	if !filepath.IsAbs(cfg.StateDir) || filepath.Clean(cfg.StateDir) != cfg.StateDir || cfg.StateDir == "/" {
		return errorCode(CodeInvalidConfig)
	}
	_, err := (TLSConfig{SPKISHA256: cfg.SMTPSPKISHA256}).spkiPin()
	return err
}

func (cfg ForwardConfig) AutoRememberEnabled() bool {
	return cfg.AutoRemember == nil || *cfg.AutoRemember
}

func (cfg ForwardConfig) validPolicy() bool {
	if cfg.DailyLimit != nil && (*cfg.DailyLimit < 1 || *cfg.DailyLimit > MaxForwardDailyLimit) ||
		len(cfg.RememberedRecipients) > MaxRememberedRecipients {
		return false
	}
	for _, address := range cfg.RememberedRecipients {
		if !ValidForwardMailbox(address) {
			return false
		}
	}
	return true
}

func (cfg ForwardConfig) validTLSMode() bool {
	return cfg.SMTPTLSMode == "" || cfg.SMTPTLSMode == TLSModeStartTLS || cfg.SMTPTLSMode == TLSModeImplicit
}

// ValidatedConfig has defaults and hard ceilings applied and is safe to use for connections.
type ValidatedConfig struct {
	IMAP   IMAPConfig
	Bounds Bounds
	Audit  AuditConfig
}

// ValidateConfig validates configuration without reading files or inheriting process configuration.
func ValidateConfig(input Config) (ValidatedConfig, error) {
	imap := input.IMAP
	if imap.Host == "" {
		imap.Host = defaultHost
	}
	if imap.Port == 0 {
		imap.Port = defaultPort
	}
	if _, err := ParseLoopbackEndpoint(imap.Host, imap.Port); err != nil {
		return ValidatedConfig{}, err
	}

	if imap.TLSMode == "" {
		imap.TLSMode = TLSModeStartTLS
	}
	if imap.TLSMode != TLSModeStartTLS && imap.TLSMode != TLSModeImplicit {
		return ValidatedConfig{}, errorCode(CodeInvalidConfig)
	}
	if !isSafeCredentialCommand(imap.CredentialCommand) {
		return ValidatedConfig{}, errorCode(CodeInvalidConfig)
	}
	if _, err := imap.TLS.validateTrustAndVersion(); err != nil {
		return ValidatedConfig{}, err
	}
	if _, err := imap.TLS.spkiPin(); err != nil {
		return ValidatedConfig{}, err
	}

	var err error
	if imap.ConnectTimeoutMs, err = timeoutMilliseconds(imap.ConnectTimeoutMs, defaultConnectTimeout); err != nil {
		return ValidatedConfig{}, err
	}
	if imap.CommandTimeoutMs, err = timeoutMilliseconds(imap.CommandTimeoutMs, defaultCommandTimeout); err != nil {
		return ValidatedConfig{}, err
	}

	bounds, err := mergeBounds(input.Bounds)
	if err != nil {
		return ValidatedConfig{}, err
	}

	if input.Writes.Scopes != nil && !input.Writes.Scopes.valid() {
		return ValidatedConfig{}, errorCode(CodeInvalidConfig)
	}

	if dir := input.Attachments.ExportDir; dir != "" && (!filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/") {
		return ValidatedConfig{}, errorCode(CodeInvalidConfig)
	}

	if !input.Forward.validPolicy() {
		return ValidatedConfig{}, errorCode(CodeInvalidConfig)
	}

	if input.Forward.Enabled {
		if err := input.Forward.ValidateSMTP(imap.Host); err != nil {
			return ValidatedConfig{}, err
		}
	}

	return ValidatedConfig{IMAP: imap, Bounds: bounds, Audit: input.Audit}, nil
}

func timeoutMilliseconds(value int, fallback time.Duration) (int, error) {
	if value == 0 {
		return int(fallback / time.Millisecond), nil
	}
	if value < 0 || value > int(MaxOperationTimeout/time.Millisecond) {
		return 0, errorCode(CodeInvalidConfig)
	}
	return value, nil
}
