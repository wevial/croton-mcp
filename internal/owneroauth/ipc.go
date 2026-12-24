package owneroauth

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const socketName = "owner.sock"

var (
	errOffline         = errors.New("owner socket unavailable")
	errApprovalUnknown = errors.New("approval outcome unknown; check croton-mcp clients")
	errNoListing       = errors.New("pending requests unavailable")
)

// JSON can use six bytes per byte of the 2048-byte redirect and 256-byte
// client name. The remaining space covers the loopback resource, IDs and framing.
const maxOwnerReplyBytes = 16 << 10

// peerCheck asks the kernel about a peer. Tests replace it.
var peerCheck = ownerPeer

func sameUser(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	return raw.Control(func(fd uintptr) { ok = peerCheck(int(fd), os.Geteuid()) }) == nil && ok
}

type reply struct {
	OK            bool
	Closes        time.Time     `json:",omitzero"` // when the pairing window closes
	Review        *review       `json:",omitempty"`
	Client        *pairedClient `json:",omitempty"`
	UnknownClient bool          `json:",omitempty"`
	Unknown       bool          `json:",omitempty"` // the store could not confirm whether an approval committed
}

// listenSocket replaces the socket name that an earlier process left in the
// state directory. The caller holds the exclusive database lock.
func (a *Authority) listenSocket(name string) (*net.UnixListener, error) {
	path := filepath.Join(filepath.Dir(a.db.Path()), name)
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSocket == 0 || os.Remove(path) != nil {
			return nil, errState
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, errState
	}

	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errState
	}
	return listener, nil
}

// ListenOwner runs only while the caller holds the exclusive database lock.
func (a *Authority) ListenOwner(ctx context.Context) (func(), error) {
	listener, err := a.listenSocket(socketName)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		stop := context.AfterFunc(ctx, func() { listener.Close() })
		defer stop()

		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			a.handleOwner(conn)
			conn.Close()
		}
	}()
	return func() { cancel(); <-done }, nil
}

func (a *Authority) handleOwner(conn *net.UnixConn) {
	if !sameUser(conn) {
		return
	}
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return
	}

	// An approval carries the code, its cutoff and the listing handles shown.
	data, err := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
	if err != nil {
		return
	}

	command, arg, _ := strings.Cut(strings.TrimSuffix(data, "\n"), " ")
	encoder := json.NewEncoder(conn)
	var out reply
	switch {
	case command == "pair" && arg == "":
		out = reply{OK: true, Closes: a.start()}
	case command == "pending" && arg == "":
		// The listener is serial, so a held lock ends the listing without a
		// final status, which the terminal retries, and the next owner
		// command is served.
		reviews, ok := a.reviews(250 * time.Millisecond)
		if !ok {
			return
		}
		for _, details := range reviews {
			if encoder.Encode(reply{OK: true, Review: &details}) != nil {
				return
			}
		}
		out.OK = true
	case command == "clients" && arg == "":
		out.OK = listClients(a.db, func(client pairedClient) error {
			return encoder.Encode(reply{OK: true, Client: &client})
		}) == nil
	case command == "unpair" && validClientID(arg):
		a.mu.Lock()
		a.openWindow()
		// Only a live request counts as revoked.
		a.pruneRequests()
		// A pending registration has no paired record to name it.
		name, paired := a.pairedName(arg)
		if !paired {
			name = a.window.clients[arg].Name
			for _, r := range a.requests {
				if r.Client == arg {
					name = r.name
				}
			}
		}
		// The window stays open after an approval, so revoke what is pending too.
		revoked := a.retire(arg)
		err := unpair(a.db, arg)
		if revoked && errors.Is(err, errUnknownClient) {
			err = nil
		}
		a.mu.Unlock()
		if err == nil {
			a.audit(AuditEvent{Event: "oauth_unpair", ClientID: arg, ClientName: name})
		}
		out.OK = err == nil
		out.UnknownClient = errors.Is(err, errUnknownClient)

		// The lock can wait for a write submission, so the reply gets its own deadline.
		if conn.SetDeadline(time.Now().Add(time.Second)) != nil {
			return
		}
	case command == "approve":
		fields := strings.Fields(arg)
		if len(fields) < 3 || len(fields) > 2+requestLimit {
			break
		}
		cutoff, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			break
		}
		// The terminal stops waiting a second after its cutoff, so an approval
		// still waiting on a write submission at the cutoff commits nothing.
		ctx, cancel := context.WithDeadline(context.Background(), time.UnixMilli(cutoff))
		err = a.approve(ctx, "", fields[0], fields[2:], false)
		cancel()
		out.OK = err == nil
		out.Unknown = errors.Is(err, errState)

		// A commit just before the cutoff still gets its reply out.
		if conn.SetDeadline(time.Now().Add(time.Second)) != nil {
			return
		}
	}
	_ = encoder.Encode(out)
}

// dialSocket connects to the socket name in the state directory and returns
// the connection only once the kernel confirms the same user serves it.
func dialSocket(ctx context.Context, dir, name string) (net.Conn, error) {
	if err := secureDir(dir, false); err != nil {
		return nil, err
	}

	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errOffline
	}
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return nil, errState
	}

	dialer := net.Dialer{Timeout: time.Second}
	conn, err := dialer.DialContext(ctx, "unix", path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, errOffline
	}
	if err != nil {
		return nil, errState
	}
	if !sameUser(conn.(*net.UnixConn)) {
		conn.Close()
		return nil, errDenied
	}
	return conn, nil
}

func sendOwnerRequest(ctx context.Context, dir, command string) (net.Conn, error) {
	conn, err := dialSocket(ctx, dir, socketName)
	if err != nil {
		return nil, err
	}

	if conn.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		conn.Close()
		return nil, errState
	}
	if _, err := fmt.Fprintln(conn, command); err != nil {
		conn.Close()
		return nil, errState
	}

	return conn, nil
}

func ownerRequest(ctx context.Context, dir, command string) (reply, error) {
	conn, err := sendOwnerRequest(ctx, dir, command)
	if err != nil {
		return reply{}, err
	}
	defer conn.Close()

	var out reply
	if json.NewDecoder(io.LimitReader(conn, maxOwnerReplyBytes)).Decode(&out) != nil || !out.OK {
		return reply{}, errDenied
	}
	return out, nil
}

// pendingRequests reads one bounded JSON line per pending request, followed
// by the final status.
func pendingRequests(ctx context.Context, dir string) ([]review, error) {
	conn, err := sendOwnerRequest(ctx, dir, "pending")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var reviews []review
	rows := bufio.NewScanner(conn)
	rows.Buffer(nil, maxOwnerReplyBytes)
	for rows.Scan() {
		var out reply
		if json.Unmarshal(rows.Bytes(), &out) != nil || !out.OK {
			return nil, errDenied
		}
		if out.Review == nil {
			return reviews, nil
		}
		if len(reviews) == requestLimit {
			return nil, errState
		}
		reviews = append(reviews, *out.Review)
	}
	if errors.Is(rows.Err(), bufio.ErrTooLong) {
		return nil, errState
	}
	// A listing that ends without a final status, as when a write submission
	// holds the authority lock, can be retried.
	return nil, errNoListing
}

// Terminal writes untrusted client details only to the controlling terminal.
// The owner approves by entering the comparison code that only the browser
// that started sign-in shows.
func Terminal(ctx context.Context, dir, command string, tty io.ReadWriter) error {
	if command == "pair" {
		out, err := ownerRequest(ctx, dir, "pair")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(tty, "Pairing window open until %s. Connect your client, then run croton-mcp approve.\n", out.Closes.Local().Format("15:04:05"))
		return err
	}
	if command != "approve" {
		return errDenied
	}

	reviews, err := pendingRequests(ctx, dir)
	for waited := false; (err == nil && len(reviews) == 0) || errors.Is(err, errNoListing); waited = true {
		if !waited {
			if _, err := fmt.Fprintln(tty, "Waiting for a client to start sign-in..."); err != nil {
				return errDenied
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		reviews, err = pendingRequests(ctx, dir)
	}
	if err != nil {
		return err
	}
	// Only a request this terminal displayed can be approved.
	var shown []string
	for _, r := range reviews {
		if r.Listing == "" || strings.ContainsFunc(r.Listing, unicode.IsSpace) {
			return errState
		}
		shown = append(shown, r.Listing)
		if r.Device != "" {
			if _, err := fmt.Fprintf(tty, "Upload-only client from verified device: %+q\nTailnet account: %+q\n", r.Device, r.Account); err != nil {
				return errDenied
			}
		}
		if slices.Contains(strings.Fields(r.Scopes), ScopeDraft) {
			if _, err := fmt.Fprintln(tty, "mail.draft lets this client create drafts and list your sender addresses."); err != nil {
				return errDenied
			}
		}
		_, err = fmt.Fprintf(tty, "Self-reported client name: %+q\nClient ID: %+q\nFull redirect: %+q\nResource: %+q\nRequested scopes: %s\nS256 challenge: %+q\n\n", r.Name, r.Client, r.Redirect, r.Resource, r.Scopes, r.Challenge)
		if err != nil {
			return errDenied
		}
	}
	if _, err := fmt.Fprint(tty, "Enter the comparison code shown in the browser that started sign-in: "); err != nil {
		return errDenied
	}
	line, err := bufio.NewReader(io.LimitReader(tty, 128)).ReadString('\n')
	code := strings.ToUpper(strings.TrimSpace(line))
	if err != nil || code == "" || len(code) > 32 || strings.ContainsFunc(code, unicode.IsSpace) {
		return errDenied
	}

	// The owner socket waits two seconds from after this point.
	cutoff := time.Now().Add(time.Second).UnixMilli()
	conn, err := sendOwnerRequest(ctx, dir, "approve "+code+" "+strconv.FormatInt(cutoff, 10)+" "+strings.Join(shown, " "))
	if err != nil {
		return err
	}
	defer conn.Close()

	// Only a reply that arrives can report a refusal. A lost reply or a store
	// failure may follow a commit.
	var result reply
	if json.NewDecoder(io.LimitReader(conn, maxOwnerReplyBytes)).Decode(&result) != nil || result.Unknown {
		return errApprovalUnknown
	}
	if !result.OK {
		return errDenied
	}
	return nil
}
