package mcpserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"image/png"
	"path"
	"strings"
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

// The largest PNG that verifiedPNG decodes, by either side and in pixels.
const (
	maxPNGSide   = 8192
	maxPNGPixels = 8_388_608
)

// DraftUploads holds, in memory only, at most one batch of one to ten files
// the owner uploaded together from the private page, or a paired Mac or a
// program on the serving host staged, for one HTTP create_draft. The batch
// is bound to the Bridge login and session that Sender returned when it was
// kept, never to an OAuth token, and a paired Mac's batch also to its
// upload grant. It leaves the slot when a call takes it, at expiry, or when
// that session closes, and a restart forgets it. A batch whose grant ended
// works for no call and gives up the slot to the next upload.
type DraftUploads struct {
	mail     *bridge.Adapter
	routes   []string // the configured ways to fill the slot, never changed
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
	live     func() bool // set for a paired Mac's batch: whether its grant still holds
	expires  time.Time
	done     chan struct{} // closed when it leaves the slot
}

// NewDraftUploads returns an empty slot whose uploads mail binds and that
// routes, the Authority's UploadRoutes, can fill.
func NewDraftUploads(mail *bridge.Adapter, routes []string) *DraftUploads {
	return &DraftUploads{mail: mail, routes: routes, now: time.Now}
}

// Reserve takes the slot while it is neither reserved nor holding a batch,
// after dropping a batch whose grant ended.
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

// Keep fills the reserved slot with one to ten exclusively owned nonempty
// files totaling at most owneroauth.MaxUploadBytes, under their filenames
// as image/png for a verifiedPNG and application/octet-stream for any other,
// bound to the current Bridge login and session and, when set, to live. It
// keeps all of them, unchanged, or none.
func (uploads *DraftUploads) Keep(ctx context.Context, filenames []string, contents [][]byte, live func() bool) (owneroauth.DraftUpload, bool) {
	if len(contents) == 0 || len(contents) > owneroauth.MaxUploadFiles || len(filenames) != len(contents) {
		return owneroauth.DraftUpload{}, false
	}
	upload := owneroauth.DraftUpload{Files: make([]owneroauth.DraftUploadFile, len(contents))}
	fields := make([]string, len(contents))
	total := 0
	for index, content := range contents {
		var ok bool
		fields[index], ok = fileHeaders(filenames[index], "application/octet-stream")
		if !ok || len(content) == 0 || len(content) > owneroauth.MaxUploadBytes-total {
			return owneroauth.DraftUpload{}, false
		}
		sum := sha256.Sum256(content)
		upload.Files[index] = owneroauth.DraftUploadFile{Filename: filenames[index], DecodedSize: len(content), SHA256: hex.EncodeToString(sum[:])}
		total += len(content)
	}
	// Only a batch within every limit is decoded, one file at a time.
	for index, content := range contents {
		if verifiedPNG(filenames[index], content) {
			fields[index], _ = fileHeaders(filenames[index], "image/png")
		}
	}
	login, closed, err := uploads.mail.Sender(ctx)
	if err != nil || !bridge.ValidForwardMailbox(login) {
		return owneroauth.DraftUpload{}, false
	}
	id := make([]byte, draftUploadIDBytes)
	_, _ = rand.Read(id)
	held := &draftUpload{
		id: base64.RawURLEncoding.EncodeToString(id), fields: fields, contents: contents, login: login, closed: closed, live: live, done: make(chan struct{}),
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

// verifiedPNG reports whether filename ends in .png, in any case, and content
// is one whole PNG within maxPNGSide and maxPNGPixels with nothing after it.
// The header's dimensions are checked before any pixel is decoded.
func verifiedPNG(filename string, content []byte) bool {
	if !strings.EqualFold(path.Ext(filename), ".png") {
		return false
	}
	config, err := png.DecodeConfig(bytes.NewReader(content))
	// Bounded sides cannot overflow their product.
	if err != nil || config.Width > maxPNGSide || config.Height > maxPNGSide || config.Width*config.Height > maxPNGPixels {
		return false
	}
	reader := bytes.NewReader(content)
	_, err = png.Decode(reader)
	return err == nil && reader.Len() == 0
}

// take checks the batch id names and its bound login's sender while holding
// the slot. A live batch with a refused sender stays in the slot. With an
// approved sender it is removed before serialization, so only one call can
// use it.
func (uploads *DraftUploads) take(id string, mail *bridge.Adapter, from *string) (*draftUpload, string, string) {
	uploads.mu.Lock()
	defer uploads.mu.Unlock()
	held := uploads.held
	if held == nil || subtle.ConstantTimeCompare([]byte(held.id), []byte(id)) != 1 {
		return nil, "", errNotFound
	}
	select {
	case <-held.closed:
		uploads.drop(held)
		return nil, "", errNotFound
	default:
	}
	if !uploads.now().Before(held.expires) || (held.live != nil && !held.live()) {
		uploads.drop(held)
		return nil, "", errNotFound
	}
	sender, code := draftSender(mail, held.login, from)
	if code != "" {
		return nil, "", code
	}
	uploads.drop(held)
	return held, sender, ""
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
	held, sender, code := uploads.take(id, mail, from)
	if code != "" {
		return "", "", nil, code
	}
	message.From, message.Attachments, message.FileHeaders = sender, held.contents, held.fields
	return serializeForward(*message, time.Now()), held.login, held.closed, ""
}
