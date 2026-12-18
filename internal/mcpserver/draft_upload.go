package mcpserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
)

// An upload ID is 128 random bits as unpadded base64url.
const (
	draftUploadLifetime = 15 * time.Minute
	draftUploadIDBytes  = 16
	draftUploadIDLength = 22
)

var errUploadRefused = errors.New("upload refused")

// DraftUploads holds, in memory only, at most one file the owner uploaded
// from the private page for one HTTP create_draft. The file is bound to the
// Bridge login and session that Sender returned when it was kept, never to
// an OAuth token. It leaves the slot when a call takes it, at expiry, or when
// that session closes, and a restart forgets it.
type DraftUploads struct {
	mail     *bridge.Adapter
	now      func() time.Time
	mu       sync.Mutex
	reserved bool
	held     *draftUpload
}

// draftUpload is one kept file. Nothing changes it once it is in the slot.
type draftUpload struct {
	id, fields string
	content    []byte
	login      string
	closed     <-chan struct{}
	expires    time.Time
	done       chan struct{} // closed when it leaves the slot
}

// NewDraftUploads returns an empty slot whose uploads mail binds.
func NewDraftUploads(mail *bridge.Adapter) *DraftUploads {
	return &DraftUploads{mail: mail, now: time.Now}
}

// Reserve takes the slot while it is neither reserved nor holding a file.
func (uploads *DraftUploads) Reserve() bool {
	uploads.mu.Lock()
	defer uploads.mu.Unlock()
	if uploads.reserved || uploads.held != nil {
		return false
	}
	uploads.reserved = true
	return true
}

// Release frees a reservation that Keep did not fill.
func (uploads *DraftUploads) Release() {
	uploads.mu.Lock()
	defer uploads.mu.Unlock()
	uploads.reserved = false
}

// Keep fills the reserved slot with a copy of content under filename, sent as
// application/octet-stream, bound to the current Bridge login and session.
func (uploads *DraftUploads) Keep(ctx context.Context, filename string, content []byte) (owneroauth.DraftUpload, error) {
	fields, ok := fileHeaders(filename, "application/octet-stream")
	if !ok || len(content) == 0 || len(content) > maxComposeAttachmentBytes {
		return owneroauth.DraftUpload{}, errUploadRefused
	}
	login, closed, err := uploads.mail.Sender(ctx)
	if err != nil || !bridge.ValidForwardMailbox(login) {
		return owneroauth.DraftUpload{}, errUploadRefused
	}
	id := make([]byte, draftUploadIDBytes)
	_, _ = rand.Read(id)
	held := &draftUpload{
		id: base64.RawURLEncoding.EncodeToString(id), fields: fields, content: bytes.Clone(content),
		login: login, closed: closed, done: make(chan struct{}),
	}

	uploads.mu.Lock()
	if !uploads.reserved {
		uploads.mu.Unlock()
		return owneroauth.DraftUpload{}, errUploadRefused
	}
	held.expires = uploads.now().Add(draftUploadLifetime)
	uploads.reserved, uploads.held = false, held
	uploads.mu.Unlock()
	go func() {
		timer := time.NewTimer(draftUploadLifetime)
		defer timer.Stop()
		select {
		case <-held.closed:
		case <-timer.C:
		case <-held.done:
		}
		uploads.mu.Lock()
		defer uploads.mu.Unlock()
		uploads.drop(held)
	}()

	sum := sha256.Sum256(content)
	return owneroauth.DraftUpload{ID: held.id, Filename: filename, DecodedSize: len(content), SHA256: hex.EncodeToString(sum[:]), Expires: held.expires}, nil
}

// take removes the file id names from the slot, so no other call can use it,
// and returns it while it is unexpired and its session open.
func (uploads *DraftUploads) take(id string) (*draftUpload, bool) {
	uploads.mu.Lock()
	defer uploads.mu.Unlock()
	held := uploads.held
	if held == nil || subtle.ConstantTimeCompare([]byte(held.id), []byte(id)) != 1 {
		return nil, false
	}
	uploads.drop(held)
	select {
	case <-held.closed:
		return nil, false
	default:
		return held, uploads.now().Before(held.expires)
	}
}

// drop empties the slot if it still holds held. Caller holds mu.
func (uploads *DraftUploads) drop(held *draftUpload) {
	if uploads.held == held {
		uploads.held = nil
		close(held.done)
	}
}

// validUploadID reports whether id is spelled as Keep issues them.
func validUploadID(id string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	return err == nil && len(id) == draftUploadIDLength && len(raw) == draftUploadIDBytes
}

// composeUpload takes the owner's upload id names, then fixes message's MIME
// from the login it was bound to, with its bytes as the one file under the
// owner's name. It returns the bound session's lifetime.
func composeUpload(uploads *DraftUploads, message *forwardPreview, id string) (string, <-chan struct{}, string) {
	held, ok := uploads.take(id)
	if !ok {
		return "", nil, errNotFound
	}
	message.From, message.Attachments, message.FileHeaders = held.login, [][]byte{held.content}, []string{held.fields}
	wire := serializeForward(*message, time.Now())
	if len(wire) > bridge.MaxForwardMIMEBytes {
		return "", nil, errBoundsExceeded
	}
	return wire, held.closed, ""
}
