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
	code, err := checkSendSetup(ctx, cfg)
	if err != nil {
		return err
	}
	if code != "send_setup_ok" {
		return errors.New(code)
	}
	_, err = fmt.Fprintln(stderr, code)
	return err
}

// checkSendSetup returns doctor's code for cfg, or the error stdio
// validation reports for an invalid configuration.
func checkSendSetup(ctx context.Context, cfg bridge.Config) (string, error) {
	// forward.enabled adds only ValidateSMTP to stdio validation, so defer
	// it to the ordered SMTP check below rather than failing first.
	unordered := cfg
	unordered.Forward.Enabled = false
	validated, err := bridge.ValidateConfig(unordered)
	if err != nil {
		return "", err
	}

	switch {
	case !cfg.Writes.On():
		return "writes_off", nil
	case !cfg.Writes.Groups.Grants(bridge.WriteGroupSend):
		return "send_not_granted", nil
	case !cfg.Forward.SMTPConfigured() || cfg.Forward.ValidateSMTP(validated.IMAP.Host) != nil:
		return "smtp_not_configured", nil
	}

	switch forwardpolicy.Check(ctx, cfg.Forward.StateDir) {
	case nil:
		return "send_setup_ok", nil
	case forwardpolicy.ErrMissing:
		return "quota_missing", nil
	default:
		return "quota_unavailable", nil
	}
}
