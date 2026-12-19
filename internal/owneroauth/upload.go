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

// DraftUpload is the batch of one to three files the owner shared together
// from the private upload page, as that page shows it: one ID and one expiry
// for the files in the order the owner picked them. It carries no bytes.
type DraftUpload struct {
	ID      string
	Files   []DraftUploadFile
	Expires time.Time
}

// DraftUploadFile is one file of a DraftUpload.
type DraftUploadFile struct {
	Filename    string
	DecodedSize int
	SHA256      string
}

// DraftUploads keeps, in memory, the one batch the owner may share with one
// draft. Reserve takes its one slot before any file byte is read, or reports
// false while another upload holds it. Keep then binds the files, in order,
// to the slot and returns their handle, and Release frees a reservation that
// Keep did not fill.
type DraftUploads interface {
	Reserve() bool
	Keep(ctx context.Context, filenames []string, contents [][]byte) (DraftUpload, bool)
	Release()
}

// One to three files of up to 96 KiB together fit a request of 104 KiB with
// their form framing.
const (
	maxUploadFiles        = 3
	maxUploadBytes        = 96 << 10
	maxUploadRequestBytes = 104 << 10
)

var uploadName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// routeUpload serves the draft upload page on the private listener. Each
// request must reach the private origin's Host over TLS from the owner's
// device, and a POST must carry exactly that Origin. Only with writes on
// does it take files, and then only into a free slot.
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
	// Once kept, the files own the slot, and only leaving it frees it.
	kept := false
	defer func() {
		if !kept {
			uploads.Release()
		}
	}()
	filenames, contents, status := readUpload(w, r)
	if status != 0 {
		renderPage(w, status, uploadRefusedPage, pageData{})
		return
	}
	upload, ok := uploads.Keep(r.Context(), filenames, contents)
	if !ok {
		renderPage(w, http.StatusServiceUnavailable, uploadRefusedPage, pageData{})
		return
	}
	kept = true
	renderPage(w, http.StatusOK, uploadedPage, pageData{Upload: upload})
}

// readUpload reads, within maxUploadRequestBytes for the whole body, a
// multipart form of one to maxUploadFiles parts, each the file field named by
// a safe basename and holding at least one byte, with at most maxUploadBytes
// together. It returns the files in form order only once the whole request
// passed, or a refusal's HTTP status.
func readUpload(w http.ResponseWriter, r *http.Request) ([]string, [][]byte, int) {
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "multipart/form-data" || params["boundary"] == "" || r.URL.RawQuery != "" {
		return nil, nil, http.StatusBadRequest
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
	var filenames []string
	var contents [][]byte
	total := 0
	for {
		part, err := form.NextRawPart()
		if err == io.EOF && len(filenames) > 0 {
			break
		}
		if err != nil {
			return nil, nil, refused(err)
		}
		kind, fields, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		if err != nil || len(filenames) == maxUploadFiles || len(part.Header.Values("Content-Disposition")) != 1 || kind != "form-data" || fields["name"] != "file" || !uploadName.MatchString(fields["filename"]) {
			return nil, nil, http.StatusBadRequest
		}
		content, err := io.ReadAll(io.LimitReader(part, int64(maxUploadBytes-total+1)))
		switch {
		case err != nil:
			return nil, nil, refused(err)
		case total+len(content) > maxUploadBytes:
			return nil, nil, http.StatusRequestEntityTooLarge
		case len(content) == 0:
			return nil, nil, http.StatusBadRequest
		}
		total += len(content)
		filenames, contents = append(filenames, fields["filename"]), append(contents, content)
	}
	// The closing boundary ends the form, not the request: what follows it
	// still counts toward the limit.
	if _, err := io.Copy(io.Discard, body); err != nil {
		return nil, nil, refused(err)
	}
	return filenames, contents, 0
}
