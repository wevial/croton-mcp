// Package bridge provides a bounded, read-only connection boundary for Proton Mail Bridge.
package bridge

import "errors"

const (
	CodeInvalidConfig      = "invalid_config"
	CodeInvalidEndpoint    = "invalid_endpoint"
	CodeTLSRequired        = "tls_trust_required"
	CodeTLSMismatch        = "tls_mismatch"
	CodeTLSNegotiation     = "tls_negotiation_failed"
	CodeCredentialCommand  = "credential_command_failed"
	CodeCredentialTimeout  = "credential_command_timed_out"
	CodeCredentialOutput   = "credential_command_invalid_output"
	CodeCredentialOverflow = "credential_command_output_too_large"
	CodeBridgeUnreachable  = "bridge_unreachable"
	CodeBoundsExceeded     = "bounds_exceeded"
	CodeOperationCanceled  = "operation_canceled"
	CodeCommandTimedOut    = "command_timed_out"
	CodeAccessDenied       = "access_denied"
	CodeAuthentication     = "authentication_failed"
	CodeMailboxNotFound    = "mailbox_not_found"
	CodeStaleMessageID     = "stale_message_id"
	CodeLoginChanged       = "login_changed"
	CodeMessageNotFound    = "message_not_found"
	CodeInvalidRequest     = "invalid_request"
	CodeUnsupported        = "unsupported"
	CodeIMAPCommand        = "imap_command_failed"
	CodeIMAPProtocol       = "imap_protocol_error"
	CodeAdapterClosed      = "adapter_closed"
)

// Error is a stable, secret-safe error exposed across the bridge boundary.
type Error struct {
	Code         string
	EncodedBytes int // Set for a measured, oversized replacement draft.
	// Gone marks a message ID whose message is gone: its unchanged
	// generation no longer holds its UID, or its mailbox is no longer
	// listed.
	Gone bool
}

// Error returns only the stable code; it never includes credentials, commands, or peer material.
func (err *Error) Error() string {
	return err.Code
}

func errorCode(code string) error {
	return &Error{Code: code}
}

// CodeOf returns the stable code for a bridge error, or the empty string for an unknown error.
func CodeOf(err error) string {
	var bridgeError *Error
	if errors.As(err, &bridgeError) {
		return bridgeError.Code
	}

	return ""
}
