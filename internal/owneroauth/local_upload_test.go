//go:build linux

package owneroauth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type countedUploads struct{ reserved, kept atomic.Int32 }

func (u *countedUploads) Reserve() bool { u.reserved.Add(1); return true }
func (u *countedUploads) Release()      {}
func (u *countedUploads) Keep(context.Context, []string, [][]byte, func() bool) (DraftUpload, bool) {
	u.kept.Add(1)
	return DraftUpload{ID: "c3ludGhldGljLXVwbG9hZA"}, true
}

// TestLocalPeer checks, over real sockets, that each end asks the kernel who
// the other is and that no file moves when the answer is another user or none.
func TestLocalPeer(t *testing.T) {
	refusals := map[string]func(fd, uid int) bool{
		"other UID":     func(fd, uid int) bool { return ownerPeer(fd, uid+1) },
		"failed lookup": func(_, uid int) bool { return ownerPeer(-1, uid) },
	}
	// The kernel answers for the real peer again once refuse is cleared.
	var refuse atomic.Pointer[func(fd, uid int) bool]
	peerCheck = func(fd, uid int) bool {
		if check := refuse.Load(); check != nil {
			return (*check)(fd, uid)
		}
		return ownerPeer(fd, uid)
	}
	t.Cleanup(func() { peerCheck = ownerPeer })
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "notes.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte("synthetic notes"))
	form.Close()

	for name, check := range refusals {
		t.Run("server refuses "+name, func(t *testing.T) {
			dir := privateDir(t)
			listener, err := openTest(t, dir, Defaults()).ListenUpload()
			if err != nil {
				t.Fatal(err)
			}
			uploads := &countedUploads{}
			server := &http.Server{Handler: (&Authority{}).LocalHandler(uploads)}
			served := make(chan struct{})
			go func() { _ = server.Serve(listener); close(served) }()
			t.Cleanup(func() { server.Close(); <-served })

			// A plain dial leaves the check to the server.
			client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, uploadSocketName))
			}}}
			post := func() (*http.Response, error) {
				return client.Post("http://localhost/upload", form.FormDataContentType(), bytes.NewReader(body.Bytes()))
			}
			refuse.Store(&check)
			response, err := post()
			refuse.Store(nil)
			if err == nil {
				response.Body.Close()
				t.Fatalf("refused peer got HTTP %d", response.StatusCode)
			}
			if uploads.reserved.Load() != 0 {
				t.Fatal("refused peer reached the intake")
			}
			// The next connection is checked afresh.
			response, err = post()
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusOK || uploads.kept.Load() != 1 {
				t.Fatalf("same user after a refusal got HTTP %d", response.StatusCode)
			}
		})

		t.Run("client refuses "+name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, uploadSocketName), Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			refuse.Store(&check)
			defer refuse.Store(nil)
			if conn, err := DialUpload(t.Context(), dir); conn != nil || !errors.Is(err, errDenied) {
				t.Fatalf("dial returned %v, want a refusal", err)
			}
			deadline := time.Now().Add(20 * time.Second)
			_ = listener.SetDeadline(deadline)
			peer, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			_ = peer.SetDeadline(deadline)
			if sent, err := io.ReadAll(peer); err != nil || len(sent) != 0 {
				t.Fatalf("refused server read %d bytes: %v", len(sent), err)
			}
		})
	}
}
