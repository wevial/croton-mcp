package owneroauth

import (
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"regexp"
	"slices"
	"time"
)

// DraftUpload is the one file the owner shared from the private upload page,
// as that page shows it. It carries no bytes.
type DraftUpload struct {
	ID, Filename string
	DecodedSize  int
	SHA256       string
	Expires      time.Time
}

// DraftUploads keeps, in memory, the one file the owner may share with one
// draft. Reserve takes its one slot before any file byte is read, or reports
// false while another upload holds it. Keep then binds the file to the slot
// and returns its handle, and Release frees a reservation that Keep did not
// fill.
type DraftUploads interface {
	Reserve() bool
	Keep(ctx context.Context, filename string, content []byte) (DraftUpload, bool)
	Release()
}

// One file of up to 96 KiB fits a request of 104 KiB with its form framing.
const (
	maxUploadBytes        = 96 << 10
	maxUploadRequestBytes = 104 << 10
)

var uploadName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// routeUpload serves the draft upload page on the private listener. Each
// request must reach the private origin's Host over TLS from the owner's
// device, and a POST must carry exactly that Origin. Only with writes on
// does it take a file, and then only into a free slot.
func (a *Authority) routeUpload(w http.ResponseWriter, r *http.Request, uploads DraftUploads) {
	if uploads == nil || !a.settings.RemoteWrites || (r.Method != http.MethodGet && r.Method != http.MethodPost) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	origin := a.settings.Tailnet.Origin
	if r.TLS == nil || "https://"+r.Host != origin || (r.Method == http.MethodPost && !slices.Equal(r.Header.Values("Origin"), []string{origin})) ||
		!a.tailnetOwner(r.Context(), r.RemoteAddr) {
		renderPage(w, http.StatusForbidden, uploadRefusedPage, pageData{})
		return
	}
	if r.Method == http.MethodGet {
		renderPage(w, http.StatusOK, uploadPage, pageData{})
		return
	}

	if !uploads.Reserve() {
		renderPage(w, http.StatusConflict, uploadRefusedPage, pageData{})
		return
	}
	// Once kept, the file owns the slot, and only leaving it frees it.
	kept := false
	defer func() {
		if !kept {
			uploads.Release()
		}
	}()
	filename, content, status := readUpload(w, r)
	if status != 0 {
		renderPage(w, status, uploadRefusedPage, pageData{})
		return
	}
	upload, ok := uploads.Keep(r.Context(), filename, content)
	if !ok {
		renderPage(w, http.StatusServiceUnavailable, uploadRefusedPage, pageData{})
		return
	}
	kept = true
	renderPage(w, http.StatusOK, uploadedPage, pageData{Upload: upload})
}

// readUpload reads, within maxUploadRequestBytes for the whole body, a
// multipart form of exactly one part: the file field, named by a safe
// basename and holding 1 to maxUploadBytes bytes. It returns a refusal's HTTP status, or zero.
func readUpload(w http.ResponseWriter, r *http.Request) (string, []byte, int) {
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "multipart/form-data" || params["boundary"] == "" || r.URL.RawQuery != "" {
		return "", nil, http.StatusBadRequest
	}
	refused := func(err error) int {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusBadRequest
	}

	body := http.MaxBytesReader(w, r.Body, maxUploadRequestBytes)
	form := multipart.NewReader(body, params["boundary"])
	part, err := form.NextRawPart()
	if err != nil {
		return "", nil, refused(err)
	}
	kind, fields, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
	if err != nil || len(part.Header.Values("Content-Disposition")) != 1 || kind != "form-data" || fields["name"] != "file" || !uploadName.MatchString(fields["filename"]) {
		return "", nil, http.StatusBadRequest
	}
	content, err := io.ReadAll(io.LimitReader(part, maxUploadBytes+1))
	switch {
	case err != nil:
		return "", nil, refused(err)
	case len(content) > maxUploadBytes:
		return "", nil, http.StatusRequestEntityTooLarge
	case len(content) == 0:
		return "", nil, http.StatusBadRequest
	}
	if _, err := form.NextRawPart(); err != io.EOF {
		return "", nil, refused(err)
	}
	// The closing boundary ends the form, not the request: what follows it
	// still counts toward the limit.
	if _, err := io.Copy(io.Discard, body); err != nil {
		return "", nil, refused(err)
	}
	return fields["filename"], content, 0
}
