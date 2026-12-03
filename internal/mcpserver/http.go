package mcpserver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
	"github.com/wevial/croton-mcp/internal/owneroauth"
	"github.com/wevial/croton-mcp/internal/stdioframe"
	"github.com/wevial/croton-mcp/internal/strictjson"
)

type httpContextKey struct{}

// responseGrace keeps the response stream open after the Bridge deadline so
// an outcome assembled at that deadline, such as an unknown write, still
// reaches the client.
const responseGrace = 2 * time.Second

type httpDispatch struct {
	parent context.Context
	token  string
}

// NewHTTP mounts a scoped SDK server and the owner's OAuth endpoints on
// the exact configured origin. Only the Seen and Flagged writers, the
// ordinary-folder move_mail, archive_mail, trash_mail, restore_from_trash,
// mark_spam, unmark_spam, apply_label, remove_label, create_draft,
// edit_draft and discard_draft over a
// Bridge adapter, with forward SMTP settings, send_forward, send_mail,
// send_mail_with_attachments, reply_mail, reply_mail_with_attachments,
// forward_with_attachments, reply_all_mail and send_draft and, with an export
// directory, save_attachment can be registered over HTTP.
func NewHTTP(origin, basePath string, scopes []string, public bool, mail Mail, dispatchWrite func(scope, token string, send func()) bool, forward *bridge.ForwardConfig, exportDir string, audit *Auditor, timeout time.Duration, authorize func(string) (owneroauth.BearerAccess, bool), oauth http.Handler) (http.Handler, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || authorize == nil || oauth == nil || timeout <= 0 {
		return nil, errors.New("HTTP authorizer unavailable")
	}

	var limits *publicAdmission
	if public {
		limits = &publicAdmission{recent: make(map[string][]time.Time), inFlight: make(chan struct{}, 2)}
	}

	var seen SeenWriter
	var starrer Starrer
	var folders FolderMover
	var archiver Archiver
	var trasher Trasher
	var restorer Restorer
	var spammer Spammer
	var labeler Labeler
	var labelRemover LabelRemover
	var smtp *bridge.ForwardConfig
	var drafts *bridge.Adapter
	var attachments AttachmentReader
	if dispatchWrite != nil {
		var seenOK, starOK, moveOK, archiveOK, trashOK, restoreOK, spamOK, labelOK, unlabelOK bool
		seen, seenOK = mail.(SeenWriter)
		starrer, starOK = mail.(Starrer)
		folders, moveOK = mail.(FolderMover)
		archiver, archiveOK = mail.(Archiver)
		trasher, trashOK = mail.(Trasher)
		restorer, restoreOK = mail.(Restorer)
		spammer, spamOK = mail.(Spammer)
		labeler, labelOK = mail.(Labeler)
		labelRemover, unlabelOK = mail.(LabelRemover)
		adapter, adapterOK := mail.(*bridge.Adapter)
		if !seenOK || !starOK || !moveOK || !archiveOK || !trashOK || !restoreOK || !spamOK || !labelOK || !unlabelOK || forward != nil && !adapterOK {
			return nil, errors.New("HTTP mail writers unavailable")
		}
		smtp, drafts = forward, adapter
		if exportDir != "" {
			if attachments, _ = mail.(AttachmentReader); attachments == nil {
				return nil, errors.New("HTTP mail writers unavailable")
			}
		}
	}

	server := New(Options{Mail: mail, seen: seen, starrer: starrer, folders: folders, archiver: archiver, trasher: trasher, restorer: restorer, spammer: spammer, labeler: labeler, labelRemover: labelRemover, smtp: smtp, drafts: drafts, ExportDir: exportDir, attachments: attachments, Audit: audit})
	server.sdk.AddReceivingMiddleware(scopedTools(dispatchWrite, authorize, audit))
	// The SDK deliberately detaches legacy sessions from the POST context.
	// Restore its deadline and shutdown signal for Bridge operations on every version.
	server.sdk.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			dispatch, ok := ctx.Value(httpContextKey{}).(httpDispatch)
			if !ok {
				return nil, errServerUnavailable
			}
			parent := dispatch.parent
			deadline, _ := parent.Deadline()
			call, cancel := context.WithDeadline(ctx, deadline)
			defer cancel()
			// The call's own timer reports the shared deadline as timed out;
			// forward only a real cancellation, such as shutdown or disconnect.
			stop := context.AfterFunc(parent, func() {
				if !errors.Is(parent.Err(), context.DeadlineExceeded) {
					cancel()
				}
			})
			defer stop()
			if parent.Err() != nil {
				cancel()
			}
			return next(call, method, req)
		}
	})
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server.sdk }, &mcp.StreamableHTTPOptions{
		// Public Host and Origin are pinned before SDK dispatch.
		DisableLocalhostProtection:   public,
		Stateless:                    true,
		JSONResponse:                 true,
		MaxRequestBodyBytes:          stdioframe.MaxFrameBytes,
		PropagateRequestCancellation: true,
	})

	mcpPath := basePath + "/mcp"
	challenge := owneroauth.Challenge(origin, basePath, scopes)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origins := r.Header.Values("Origin")
		if r.Host != u.Host || len(origins) > 1 || (len(origins) == 1 && origins[0] != origin) {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		mcpRequest := r.URL.EscapedPath() == mcpPath
		var client, token string
		var valid bool
		if mcpRequest || public {
			var scheme string
			scheme, token, _ = strings.Cut(r.Header.Get("Authorization"), " ")
			if len(r.Header.Values("Authorization")) == 1 && strings.EqualFold(scheme, "Bearer") && token != "" {
				var access owneroauth.BearerAccess
				access, valid = authorize(token)
				if valid {
					client = access.Client
				}
			}
		}

		w.Header().Set("Cache-Control", "no-store")
		if public && !limits.allow(client) {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if !mcpRequest {
			oauth.ServeHTTP(w, r)
			return
		}
		if !valid || (public && client == "") {
			w.Header().Set("WWW-Authenticate", challenge)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		if public {
			select {
			case limits.inFlight <- struct{}{}:
				defer func() { <-limits.inFlight }()
			default:
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
		}

		// Bridge work ends at ctx's deadline; the stream outlives it by responseGrace.
		stream, cancelStream := context.WithTimeout(r.Context(), timeout+responseGrace)
		defer cancelStream()
		ctx, cancel := context.WithTimeout(stream, timeout)
		defer cancel()
		if r.Method == http.MethodPost || r.ContentLength != 0 {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, stdioframe.MaxFrameBytes))
			var limit *http.MaxBytesError
			if errors.As(err, &limit) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			if err != nil || (r.Method == http.MethodPost && !strictjson.ValidateObject(body, stdioframe.MaxFrameBytes)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}

		sdk.ServeHTTP(w, r.WithContext(context.WithValue(stream, httpContextKey{}, httpDispatch{parent: ctx, token: token})))
	}), nil
}

// writeScopes maps each HTTP writer to the one grant that admits it.
var writeScopes = map[string]string{
	markReadTool:           owneroauth.ScopeSeen,
	markUnreadTool:         owneroauth.ScopeSeen,
	starMailTool:           owneroauth.ScopeStar,
	unstarMailTool:         owneroauth.ScopeStar,
	moveMailTool:           owneroauth.ScopeMove,
	archiveMailTool:        owneroauth.ScopeArchive,
	trashMailTool:          owneroauth.ScopeTrash,
	restoreFromTrashTool:   owneroauth.ScopeRestore,
	markSpamTool:           owneroauth.ScopeSpam,
	unmarkSpamTool:         owneroauth.ScopeSpam,
	applyLabelTool:         owneroauth.ScopeLabelApply,
	removeLabelTool:        owneroauth.ScopeLabelRemove,
	sendForwardTool:        owneroauth.ScopeForward,
	sendMailTool:           owneroauth.ScopeSend,
	replyMailTool:          owneroauth.ScopeReply,
	replyAllMailTool:       owneroauth.ScopeReplyAll,
	createDraftTool:        owneroauth.ScopeDraft,
	sendDraftTool:          owneroauth.ScopeDraftSend,
	saveAttachmentTool:     owneroauth.ScopeExport,
	sendAttachmentsTool:    owneroauth.ScopeSendAttachments,
	replyAttachmentsTool:   owneroauth.ScopeReplyAttachments,
	forwardAttachmentsTool: owneroauth.ScopeForwardAttachments,
	editDraftTool:          owneroauth.ScopeDraftEdit,
	discardDraftTool:       owneroauth.ScopeDraftDiscard,
}

// All paired clients of this account share one write slot.
func scopedTools(dispatchWrite func(scope, token string, send func()) bool, authorize func(string) (owneroauth.BearerAccess, bool), audit *Auditor) mcp.Middleware {
	writeSlot := make(chan struct{}, 1)
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != "tools/list" && method != "tools/call" {
				return next(ctx, method, req)
			}

			// The bearer can expire, rotate or be revoked while HTTP reads the body.
			dispatch, ok := ctx.Value(httpContextKey{}).(httpDispatch)
			if !ok {
				return nil, errServerUnavailable
			}
			access, valid := authorize(dispatch.token)
			allowed := func(name string) bool {
				if scope, write := writeScopes[name]; write {
					return valid && access.Client != "" && dispatchWrite != nil && access.Scopes.Has(scope)
				}
				return valid && access.Scopes.Has(owneroauth.ScopeRead)
			}
			if method == "tools/list" {
				result, err := next(ctx, method, req)
				if err != nil {
					return result, err
				}

				list := result.(*mcp.ListToolsResult)
				list.CacheScope = "private"
				list.Tools = slices.DeleteFunc(list.Tools, func(tool *mcp.Tool) bool {
					return !allowed(tool.Name)
				})
				return list, nil
			}

			name := req.(*mcp.CallToolRequest).Params.Name
			if scope, write := writeScopes[name]; write {
				if !allowed(name) {
					audit.ToolCall(name, "error", errAccessDenied, false)
					return errorResult(errAccessDenied), nil
				}
				select {
				case writeSlot <- struct{}{}:
					defer func() { <-writeSlot }()
				default:
					audit.ToolCall(name, "error", errBusy, false)
					return errorResult(errBusy), nil
				}

				ctx = bridge.WithWriteDispatch(ctx, func(send func()) bool {
					return dispatchWrite(scope, dispatch.token, send)
				})
			} else if !allowed(name) {
				return errorResult(errAccessDenied), nil
			}

			return next(ctx, method, req)
		}
	}
}
