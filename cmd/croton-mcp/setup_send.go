package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
)

// setupSendRecovery directs the owner to recovery rather than repair.
const setupSendRecovery = "; setup-send left it untouched. Follow the recovery for this code under Check the send setup in docs/INSTALL.md"

var errSetupSendCancelled = errors.New("setup-send cancelled; nothing was created")

// runSetupSend runs doctor's checks, explains what the send setup lacks and,
// only for a state directory that does not exist and that the owner attests
// no client has ever used, initializes it after confirmation on the owner's
// terminal. It never edits the configuration, runs the credential helper,
// dials Bridge or touches an existing directory.
func runSetupSend(ctx context.Context, cfg bridge.Config, terminal func() (io.ReadWriteCloser, error), stderr io.Writer) error {
	code, err := checkSendSetup(ctx, cfg)
	if err != nil {
		return err
	}
	switch code {
	case "send_setup_ok":
		_, err := fmt.Fprintln(stderr, "send_setup_ok: forward.stateDir is already initialized; setup-send changed nothing")
		return err
	case "writes_off":
		return errors.New("writes_off: sending needs writes.enabled true; set it yourself, then run setup-send again. Nothing was created")
	case "send_not_granted":
		return errors.New("send_not_granted: sending needs mail.send in writes.groups; add it yourself, then run setup-send again. Nothing was created")
	case "smtp_not_configured":
		return errors.New("smtp_not_configured: sending needs forward.smtpPort and an absolute forward.stateDir, with any smtpTLSMode and smtpSPKISHA256 valid; set them yourself, then run setup-send again. Nothing was created")
	case "quota_unavailable":
		return errors.New("quota_unavailable: the parent of forward.stateDir is missing, or the directory or a parent fails its ownership, mode, symlink or ACL checks, or holds no intact quota database" + setupSendRecovery)
	}
	// An empty directory may hold no reservations only because they were lost.
	if _, err := os.Lstat(cfg.Forward.StateDir); !errors.Is(err, fs.ErrNotExist) {
		return errors.New("quota_missing: forward.stateDir exists but is empty, so a client may have used it before" + setupSendRecovery)
	}

	tty, err := terminal()
	if err != nil {
		return errors.New("owner terminal unavailable; nothing was created")
	}
	defer tty.Close()

	limit := bridge.DefaultForwardDailyLimit
	if cfg.Forward.DailyLimit != nil {
		limit = *cfg.Forward.DailyLimit
	}
	if _, err := fmt.Fprintf(tty, "forward.stateDir does not exist yet. setup-send can create it with an empty quota database.\n\n"+
		"Each send reserves one slot of its Bridge login's daily limit, %d per rolling 24 hours until a stored limit\n"+
		"takes over, before it connects to SMTP. The slot stays spent even if the send fails or its outcome is uncertain.\n"+
		"The directory holds the reservations of every login and configuration that points at it, and Croton counts\n"+
		"only the reservations it holds.\n\n"+
		"Create it only if no Croton client, login or configuration has ever used this path. Its absence alone does not\n"+
		"prove that. If one might have, answer no and follow the quota_missing recovery under Check the send setup in\n"+
		"docs/INSTALL.md.\n\n"+
		"Type yes to confirm that no client has ever used this path and create it: ", limit); err != nil {
		return errors.New("owner terminal unavailable; nothing was created")
	}

	// The signal context holds off Ctrl-C, so the prompt watches it instead.
	answer := make(chan string, 1)
	go func() {
		line, err := bufio.NewReader(tty).ReadSlice('\n')
		if err != nil {
			line = nil
		}
		answer <- strings.TrimSpace(string(line))
	}()
	select {
	case <-ctx.Done():
		return errSetupSendCancelled
	case line := <-answer:
		if line != "yes" {
			return errSetupSendCancelled
		}
	}

	// Initialize creates the directory exclusively, so a racing one wins.
	if err := forwardpolicy.Initialize(cfg.Forward.StateDir); err != nil {
		return errors.New("initialization failed. Run doctor, then follow the advice for a failed first initialization under Initialize the forward state directory in docs/INSTALL.md")
	}
	if _, err := fmt.Fprintln(tty, "\nInitialized forward.stateDir. Restart every stdio session and the HTTP listener before sending."); err != nil {
		return errors.New("owner terminal unavailable")
	}
	return nil
}
