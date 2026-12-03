package bridge

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// expiresOnFlag reports its deadline as passed once expired is set, without
// closing Done, so the connection stays open and only the wrapper's mapping
// sees the expiry.
type expiresOnFlag struct {
	context.Context
	expired *atomic.Bool
}

func (ctx expiresOnFlag) Err() error {
	if ctx.expired.Load() {
		return context.DeadlineExceeded
	}
	return nil
}

// The deadline expires after go-imap has read the EXPUNGE's whole tagged NO
// but before the bounded wrapper returns. The refusal keeps its meaning, so
// RemoveLabel reports partial rather than unknown.
func TestExpungeUIDKeepsWholeRefusalPastDeadline(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
		<-done
	})

	var expired atomic.Bool
	go func() {
		defer close(done)
		if _, err := server.Write([]byte("* OK [CAPABILITY IMAP4rev1 UIDPLUS] synthetic\r\n")); err != nil {
			return
		}
		reader := bufio.NewReader(server)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			tag, command, _ := strings.Cut(strings.TrimSuffix(line, "\r\n"), " ")
			reply := tag + " OK done\r\n"
			if command == "UID EXPUNGE 7" {
				expired.Store(true)
				reply = tag + " NO refused\r\n"
			}
			if _, err := server.Write([]byte(reply)); err != nil {
				return
			}
		}
	}()

	setup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	session, err := newIMAPSessionOver(setup, client, false)
	if err != nil {
		t.Fatalf("newIMAPSessionOver: %v", err)
	}

	err = session.ExpungeUID(expiresOnFlag{Context: setup, expired: &expired}, 7)
	if !expired.Load() {
		t.Fatal("the EXPUNGE was not sent")
	}
	if errors.Is(err, errNotSent) || CodeOf(err) != CodeIMAPCommand {
		t.Fatalf("ExpungeUID = %v, want the whole refusal", err)
	}
}
