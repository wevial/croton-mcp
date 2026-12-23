package owneroauth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
)

const uploadSocketName = "upload.sock"

var errUploadOffline = errors.New("local upload unavailable. Run serve with --local-upload and mail writes on")

// uploadListener accepts only connections from the serving user, and closes
// any other before reading from it.
type uploadListener struct{ *net.UnixListener }

func (l uploadListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if sameUser(conn) {
			return conn, nil
		}
		conn.Close()
	}
}

// ListenUpload opens the upload socket beside the owner socket, for the
// serving user alone. Closing the listener removes it. It runs only while the
// caller holds the exclusive database lock.
func (a *Authority) ListenUpload() (net.Listener, error) {
	listener, err := a.listenSocket(uploadSocketName)
	if err != nil {
		return nil, err
	}
	// The directory is already private to the serving user.
	if os.Chmod(listener.Addr().String(), 0600) != nil {
		listener.Close()
		return nil, errState
	}
	return uploadListener{listener}, nil
}

// LocalHandler takes the files a program of the serving user stages over the
// upload socket, whose listener already checked the peer. POST /upload is its
// only route, and the reply holds the handle alone.
func (a *Authority) LocalHandler(uploads DraftUploads) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.serve(w, r, func(w http.ResponseWriter, r *http.Request) error {
			if r.URL.EscapedPath() != "/upload" || r.Method != http.MethodPost {
				w.WriteHeader(http.StatusNotFound)
				return nil
			}
			stageUpload(w, r, uploads, nil)
			return nil
		})
	})
}

// DialUpload connects to the upload socket of the server that runs on dir
// and checks that the same user serves it, before any file is sent.
func DialUpload(ctx context.Context, dir string) (net.Conn, error) {
	conn, err := dialSocket(ctx, dir, uploadSocketName)
	if errors.Is(err, errOffline) {
		return nil, errUploadOffline
	}
	return conn, err
}
