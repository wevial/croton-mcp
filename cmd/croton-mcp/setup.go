//go:build linux || darwin

package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/config"
	"github.com/wevial/croton-mcp/internal/forwardpolicy"
	"golang.org/x/sys/unix"
)

// maxSetupAnswer bounds one terminal answer, newline included.
const maxSetupAnswer = 4096

var (
	errSetupExists = errors.New("configuration file already exists; setup never replaces it")
	errSetupPath   = errors.New("configuration path must be new, with no symlinks and only parents that are yours or root's and not writable by others")
)

// runSetup asks the owner on tty for local Bridge settings and publishes a
// new read-only stdio configuration. It never runs the credential helper,
// dials Bridge or replaces a file.
func runSetup(arguments []string, tty io.ReadWriter) error {
	flags := flag.NewFlagSet("setup", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "absolute path of the new configuration file")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return errors.New("invalid arguments")
	}
	given := false
	flags.Visit(func(f *flag.Flag) { given = given || f.Name == "config" })
	if !given {
		home := os.Getenv("HOME")
		if !filepath.IsAbs(home) {
			return errors.New("HOME must be an absolute path")
		}
		*path = filepath.Join(home, ".config", "croton", "mail.json")
	}
	if !filepath.IsAbs(*path) || filepath.Clean(*path) != *path || *path == "/" || !printable(*path) {
		return errors.New("--config must be a clean absolute path")
	}
	executable, err := os.Executable()
	if err != nil || !printable(executable) {
		return errors.New("croton-mcp path unavailable")
	}
	// Spare the owner the prompts; publishing still refuses a racing file.
	if err := checkNewConfig(*path); err != nil {
		return err
	}

	answers := bufio.NewReaderSize(tty, maxSetupAnswer)
	ask := func(prompt, fallback string) (string, error) {
		if fallback != "" {
			prompt += " [" + fallback + "]"
		}
		if _, err := fmt.Fprint(tty, prompt+": "); err != nil {
			return "", errors.New("owner terminal unavailable")
		}
		line, err := answers.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return "", errors.New("answer too long")
		} else if err != nil {
			return "", errors.New("setup cancelled")
		}
		if answer := strings.TrimSpace(string(line)); answer != "" {
			return answer, nil
		}
		return fallback, nil
	}

	var cfg bridge.Config
	imap := &cfg.IMAP
	if imap.Host, err = ask("Bridge IMAP host", "127.0.0.1"); err != nil {
		return err
	}
	port, err := ask("Bridge IMAP port", "1143")
	if err != nil {
		return err
	}
	imap.Port, _ = strconv.Atoi(port)
	if _, err := bridge.ParseLoopbackEndpoint(imap.Host, imap.Port); err != nil {
		return errors.New("host must be a loopback IP address such as 127.0.0.1, with a port from 1 to 65535")
	}
	if imap.TLSMode, err = ask("Bridge IMAP security (starttls or implicit)", bridge.TLSModeStartTLS); err != nil {
		return err
	}
	if imap.TLSMode != bridge.TLSModeStartTLS && imap.TLSMode != bridge.TLSModeImplicit {
		return errors.New("security must be starttls or implicit")
	}

	pin, err := ask("Certificate pin (trustAnchorFile or spkiSha256)", "trustAnchorFile")
	if err != nil {
		return err
	}
	var errPin error
	switch pin {
	case "trustAnchorFile":
		if imap.TLS.TrustAnchorFile, err = ask("Absolute path of the exported Bridge certificate PEM", ""); err != nil {
			return err
		}
		errPin = errors.New("trust anchor must be an absolute path to the Bridge leaf certificate PEM, not a symlink or CA")
		if !filepath.IsAbs(imap.TLS.TrustAnchorFile) || !printable(imap.TLS.TrustAnchorFile) {
			return errPin
		}
	case "spkiSha256":
		if imap.TLS.SPKISHA256, err = ask("SHA-256 of the certificate's SubjectPublicKeyInfo", ""); err != nil {
			return err
		}
		errPin = errors.New("SPKI pin must be 64 lowercase hexadecimal digits")
	default:
		return errors.New("certificate pin must be trustAnchorFile or spkiSha256")
	}
	if _, err := bridge.NewTLSConfig(imap.TLS); err != nil {
		return errPin
	}

	helper, err := ask("Absolute path of your credential helper", "")
	if err != nil {
		return err
	}
	// The kernel answers for execute permission, so a macOS ACL entry denying
	// it counts as a missing mode bit; nothing runs the helper.
	info, err := os.Lstat(helper)
	if !filepath.IsAbs(helper) || !printable(helper) || err != nil || !info.Mode().IsRegular() || !ownedByOwner(info) ||
		info.Mode().Perm()&0o100 == 0 || info.Mode().Perm()&0o022 != 0 || forwardpolicy.CheckACL(helper, info) != nil ||
		unix.Faccessat(unix.AT_FDCWD, helper, unix.X_OK, unix.AT_EACCESS) != nil {
		return errors.New("credential helper must be an absolute path to your own executable regular file, not a symlink and not group or world writable")
	}
	imap.CredentialCommand = []string{helper}

	writes := false
	cfg.Writes.Enabled = &writes
	cfg.Audit.Enabled = true
	if _, err := bridge.ValidateConfig(cfg); err != nil {
		return err
	}

	// Write only what setup asked for: no bounds, forward or attachments.
	data, err := json.MarshalIndent(map[string]any{
		"imap": map[string]any{
			"host": imap.Host, "port": imap.Port, "tlsMode": imap.TLSMode,
			"tls": imap.TLS, "credentialCommand": imap.CredentialCommand,
		},
		"audit":  cfg.Audit,
		"writes": cfg.Writes,
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := publishConfig(*path, append(data, '\n')); err != nil {
		return err
	}

	loaded, err := config.Load(*path)
	if err != nil {
		return err
	}
	adapter, err := bridge.NewAdapter(loaded)
	if err != nil {
		return err
	}
	_ = adapter.Close()

	if _, err := fmt.Fprintf(tty, "\nWrote a read-only configuration with audit on. Croton has not run your helper or contacted Bridge.\n"+
		"Register this stdio command with your MCP client:\n\n  %s --config %s\n\n", shellQuote(executable), shellQuote(*path)); err != nil {
		return errors.New("owner terminal unavailable")
	}
	return nil
}

// checkNewConfig reports whether path could be published, walking its
// existing parents as publishConfig does without creating any of them.
func checkNewConfig(path string) error {
	dir, err := openParents(path, false)
	if errors.Is(err, unix.ENOENT) {
		return nil // a missing parent has no configuration in it
	} else if err != nil {
		return errSetupPath
	}
	defer func() { _ = unix.Close(dir) }()
	var stat unix.Stat_t
	if err := unix.Fstatat(dir, filepath.Base(path), &stat, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return errSetupExists
	} else if !errors.Is(err, unix.ENOENT) {
		return errSetupPath
	}
	return nil
}

// publishConfig creates the missing parents of path with mode 0700 and links
// in a complete 0600 file. An existing or racing file always wins.
func publishConfig(path string, data []byte) error {
	dir, err := openParents(path, true)
	if err != nil {
		return errSetupPath
	}
	defer func() { _ = unix.Close(dir) }()

	// Link a private, fully written file into place, so readers never see a
	// partial file and an existing name, symlinks included, is never replaced.
	random := make([]byte, 8)
	_, _ = rand.Read(random)
	name := filepath.Base(path)
	temporary := "." + name + ".setup-" + hex.EncodeToString(random)
	fd, err := unix.Openat(dir, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return errSetupPath
	}
	defer func() { _ = unix.Unlinkat(dir, temporary, 0) }()
	file := os.NewFile(uintptr(fd), temporary)
	err = file.Chmod(0o600)
	if err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err != nil || closeErr != nil {
		return errors.New("configuration write failed")
	}

	if err := unix.Linkat(dir, temporary, dir, name, 0); errors.Is(err, unix.EEXIST) {
		return errSetupExists
	} else if err != nil {
		return errSetupPath
	}
	_ = unix.Fsync(dir)
	return nil
}

// openParents opens the parent directory of path from the root, never
// following links. Each directory must be root's or the owner's, and writable
// by others only when sticky. With create, missing parents are made with mode
// 0700; without it, a missing parent is reported as unix.ENOENT.
func openParents(path string, create bool) (int, error) {
	dir, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	walked := "/"
	for _, name := range strings.Split(filepath.Dir(path), "/") {
		if name == "" {
			continue // the root
		}
		if !trustedDirectory(dir, walked) {
			_ = unix.Close(dir)
			return -1, errSetupPath
		}
		const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
		next, err := unix.Openat(dir, name, flags, 0)
		if create && errors.Is(err, unix.ENOENT) {
			err = unix.Mkdirat(dir, name, 0o700)
			created := err == nil
			if created || errors.Is(err, unix.EEXIST) {
				next, err = unix.Openat(dir, name, flags, 0)
			}
			// Mkdirat honours the umask; a new parent is exactly 0700.
			if err == nil && created {
				if err = unix.Fchmod(next, 0o700); err != nil {
					_ = unix.Close(next)
				}
			}
		}
		_ = unix.Close(dir)
		if err != nil {
			return -1, err
		}
		dir, walked = next, filepath.Join(walked, name)
	}
	if !trustedDirectory(dir, walked) {
		_ = unix.Close(dir)
		return -1, errSetupPath
	}
	return dir, nil
}

// trustedDirectory reports whether the directory fd, opened at path, is root's
// or the owner's, writable by others only when sticky, and has no ACL entry
// granting what its mode withholds.
func trustedDirectory(fd int, path string) bool {
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return false
	}
	dir := os.NewFile(uintptr(dup), path)
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return false
	}
	uid := info.Sys().(*syscall.Stat_t).Uid
	return (uid == 0 || uid == uint32(os.Geteuid())) && (info.Mode().Perm()&0o022 == 0 || info.Mode()&fs.ModeSticky != 0) &&
		forwardpolicy.CheckACL(path, info) == nil
}

func ownedByOwner(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

// printable reports whether s shows on a terminal exactly as written.
func printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
