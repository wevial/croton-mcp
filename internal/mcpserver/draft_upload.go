package mcpserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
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

// DraftUploads holds, in memory only, at most one batch of one to three
// files the owner uploaded together from the private page, or a paired Mac
// staged, for one HTTP create_draft. The batch is bound to the Bridge login
// and session that Sender returned when it was kept, never to an OAuth
// token, and a staged batch also to its upload grant. It leaves the slot when
// a call takes it, at expiry, or when that session closes, and a restart
// forgets it. A staged batch whose grant ended works for no call and gives
// up the slot to the next upload.
type DraftUploads struct {
	mail     *bridge.Adapter
	now      func() time.Time
	mu       sync.Mutex
	reserved bool
	held     *draftUpload
}

// draftUpload is one kept batch, its files in the owner's order. Nothing
// changes it once it is in the slot.
type draftUpload struct {
	id       string
	fields   []string
	contents [][]byte
	login    string
	closed   <-chan struct{}
	live     func() bool // set for a staged batch: whether its grant still holds
	expires  time.Time
	done     chan struct{} // closed when it leaves the slot
}

// NewDraftUploads returns an empty slot whose uploads mail binds.
func NewDraftUploads(mail *bridge.Adapter) *DraftUploads {
	return &DraftUploads{mail: mail, now: time.Now}
}

// Reserve takes the slot while it is neither reserved nor holding a batch,
// after dropping a staged batch whose grant ended.
func (uploads *DraftUploads) Reserve() bool {
	uploads.mu.Lock()
	defer uploads.mu.Unlock()
	if held := uploads.held; held != nil && held.live != nil && !held.live() {
		uploads.drop(held)
	}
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

// Keep fills the reserved slot with copies of one to three nonempty contents
// of at most maxComposeAttachmentBytes together, each under its filename and
// sent as application/octet-stream, bound to the current Bridge login and
// session and, when set, to live. It keeps all of them or none.
func (uploads *DraftUploads) Keep(ctx context.Context, filenames []string, contents [][]byte, live func() bool) (owneroauth.DraftUpload, bool) {
	if len(contents) == 0 || len(contents) > maxComposeAttachments || len(filenames) != len(contents) {
		return owneroauth.DraftUpload{}, false
	}
	upload := owneroauth.DraftUpload{Files: make([]owneroauth.DraftUploadFile, len(contents))}
	fields, kept := make([]string, len(contents)), make([][]byte, len(contents))
	total := 0
	for index, content := range contents {
		var ok bool
		fields[index], ok = fileHeaders(filenames[index], "application/octet-stream")
		if total += len(content); !ok || len(content) == 0 || total > maxComposeAttachmentBytes {
			return owneroauth.DraftUpload{}, false
		}
		sum := sha256.Sum256(content)
		upload.Files[index] = owneroauth.DraftUploadFile{Filename: filenames[index], DecodedSize: len(content), SHA256: hex.EncodeToString(sum[:])}
		kept[index] = bytes.Clone(content)
	}
	login, closed, err := uploads.mail.Sender(ctx)
	if err != nil || !bridge.ValidForwardMailbox(login) {
		return owneroauth.DraftUpload{}, false
	}
	id := make([]byte, draftUploadIDBytes)
	_, _ = rand.Read(id)
	held := &draftUpload{
		id: base64.RawURLEncoding.EncodeToString(id), fields: fields, contents: kept, login: login, closed: closed, live: live, done: make(chan struct{}),
	}

	uploads.mu.Lock()
	// The grant is checked again last, as the login check may have waited.
	if live != nil && !live() {
		uploads.mu.Unlock()
		return owneroauth.DraftUpload{}, false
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

	upload.ID, upload.Expires = held.id, held.expires
	return upload, true
}

// take removes the batch id names from the slot, so no other call can use it,
// and returns it while it is unexpired, its session open and any grant live.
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
		return held, uploads.now().Before(held.expires) && (held.live == nil || held.live())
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
// from the login it was bound to, or the from mail approves for that login,
// with its files in the owner's order, each under the owner's name. It
// returns the bound login and session's lifetime.
func composeUpload(mail *bridge.Adapter, uploads *DraftUploads, message *forwardPreview, id string, from *string) (string, string, <-chan struct{}, string) {
	held, ok := uploads.take(id)
	if !ok {
		return "", "", nil, errNotFound
	}
	sender, code := draftSender(mail, held.login, from)
	if code != "" {
		return "", "", nil, code
	}
	message.From, message.Attachments, message.FileHeaders = sender, held.contents, held.fields
	wire := serializeForward(*message, time.Now())
	if len(wire) > bridge.MaxForwardMIMEBytes {
		return "", "", nil, errBoundsExceeded
	}
	return wire, held.login, held.closed, ""
}
