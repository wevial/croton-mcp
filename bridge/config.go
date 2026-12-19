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
	// Bridge can take longer than defaultCommandTimeout to confirm a stored
	// draft.
	defaultDraftTimeout = 20 * time.Second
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
// Groups narrows stdio writes only; HTTP grants stay independent of it.
// DraftSenders lists the additional From addresses create_draft and
// send_draft may name for each login; it is empty by default and grants
// nothing else. ExposeDraftSenders, false when absent, lets each client
// that may call create_draft list the current login's approved senders.
type WritesConfig struct {
	Enabled            *bool         `json:"enabled,omitempty"`
	Groups             *WriteGroups  `json:"groups,omitempty"`
	DraftSenders       []DraftSender `json:"draftSenders,omitempty"`
	ExposeDraftSenders bool          `json:"exposeDraftSenders,omitempty"`
}

func (cfg WritesConfig) On() bool {
	return cfg.Enabled == nil || *cfg.Enabled
}

// Local write groups use the HTTP scope identifiers for the same tools.
const (
	WriteGroupOrganize = "mail.organize"
	WriteGroupSend     = "mail.send"
)

var writeGroups = []string{WriteGroupOrganize, WriteGroupSend}

// WriteGroups is the owner's list of local write groups. Nil grants every
// group; an empty list grants none.
type WriteGroups []string

// UnmarshalJSON accepts only an array of distinct, exactly spelled groups.
func (groups *WriteGroups) UnmarshalJSON(data []byte) error {
	var names []string
	if err := json.Unmarshal(data, &names); err != nil || names == nil || !WriteGroups(names).valid() {
		return errorCode(CodeInvalidConfig)
	}

	*groups = names
	return nil
}

func (groups WriteGroups) valid() bool {
	for index, group := range groups {
		if !slices.Contains(writeGroups, group) || slices.Contains(groups[:index], group) {
			return false
		}
	}
	return true
}

// Grants reports whether the list, or its absence, grants one known group.
func (groups *WriteGroups) Grants(group string) bool {
	return slices.Contains(writeGroups, group) && (groups == nil || slices.Contains(*groups, group))
}

// MaxDraftSenders bounds writes.draftSenders.
const MaxDraftSenders = 32

// DraftSender is one owner-approved pair: while Login is the authenticated
// Bridge login, a draft may be saved and submitted from Address instead.
// Both are bare mailboxes, and Address is never Login.
type DraftSender struct {
	Login   string `json:"login"`
	Address string `json:"address"`
}

// canonicalDraftSenders returns senders under CanonicalForwardMailbox, or
// false unless they are at most MaxDraftSenders distinct pairs of distinct
// bare mailboxes.
func canonicalDraftSenders(senders []DraftSender) ([]DraftSender, bool) {
	if len(senders) > MaxDraftSenders {
		return nil, false
	}
	canonical := make([]DraftSender, 0, len(senders))
	for _, sender := range senders {
		login, loginOK := CanonicalForwardMailbox(sender.Login)
		address, addressOK := CanonicalForwardMailbox(sender.Address)
		pair := DraftSender{Login: login, Address: address}
		if !loginOK || !addressOK || login == address || slices.Contains(canonical, pair) {
			return nil, false
		}
		canonical = append(canonical, pair)
	}
	return canonical, true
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
// reply_mail_with_attachments, forward_with_attachments, reply_all_mail,
// send_draft and unsubscribe on either transport, need it; stdio send_forward
// also needs Enabled.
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
	IMAP               IMAPConfig
	Bounds             Bounds
	Audit              AuditConfig
	DraftSenders       []DraftSender
	ExposeDraftSenders bool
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
	// Read the draft allowance before the command default hides an omission.
	draftTimeoutMs, err := timeoutMilliseconds(imap.CommandTimeoutMs, defaultDraftTimeout)
	if err != nil {
		return ValidatedConfig{}, err
	}
	if imap.CommandTimeoutMs, err = timeoutMilliseconds(imap.CommandTimeoutMs, defaultCommandTimeout); err != nil {
		return ValidatedConfig{}, err
	}

	bounds, err := mergeBounds(input.Bounds)
	if err != nil {
		return ValidatedConfig{}, err
	}
	bounds.DraftTimeoutMs = draftTimeoutMs

	if input.Writes.Groups != nil && !input.Writes.Groups.valid() {
		return ValidatedConfig{}, errorCode(CodeInvalidConfig)
	}
	senders, ok := canonicalDraftSenders(input.Writes.DraftSenders)
	if !ok {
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

	return ValidatedConfig{IMAP: imap, Bounds: bounds, Audit: input.Audit, DraftSenders: senders, ExposeDraftSenders: input.Writes.ExposeDraftSenders}, nil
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
