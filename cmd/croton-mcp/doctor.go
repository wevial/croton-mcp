package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

// runDoctor checks the local send setup in the order stdio applies it,
// without running the credential helper, dialing Bridge or writing state.
// It reports fixed codes only. Success is no proof of a live connection,
// remaining allowance or delivery.
func runDoctor(ctx context.Context, cfg bridge.Config, stderr io.Writer) error {
	// forward.enabled adds only ValidateSMTP to stdio validation, so defer
	// it to the ordered SMTP check below rather than failing first.
	unordered := cfg
	unordered.Forward.Enabled = false
	validated, err := bridge.ValidateConfig(unordered)
	if err != nil {
		return err
	}

	switch {
	case !cfg.Writes.On():
		return errors.New("writes_off")
	case !cfg.Writes.Groups.Grants(bridge.WriteGroupSend):
		return errors.New("send_not_granted")
	case !cfg.Forward.SMTPConfigured() || cfg.Forward.ValidateSMTP(validated.IMAP.Host) != nil:
		return errors.New("smtp_not_configured")
	}

	switch err := forwardpolicy.Check(ctx, cfg.Forward.StateDir); err {
	case nil:
		_, err = fmt.Fprintln(stderr, "send_setup_ok")
		return err
	case forwardpolicy.ErrMissing:
		return errors.New("quota_missing")
	default:
		return errors.New("quota_unavailable")
	}
}
