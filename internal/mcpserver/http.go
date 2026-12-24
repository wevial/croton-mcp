package mcpserver

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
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
	access owneroauth.BearerAccess // the caller admitted at HTTP, for its audit lines
	// filed is when the request's headers had been read. A call ends at work,
	// except that a public read waits up to queue from filed for its Bridge
	// session and then has run, both zero elsewhere.
	filed      time.Time
	work       time.Time
	queue, run time.Duration
}

// readCall reports whether a request is a public read's tools/call.
func (dispatch httpDispatch) readCall(method string, req mcp.Request) bool {
	if dispatch.queue == 0 || method != "tools/call" {
		return false
	}
	_, write := mailGroups[req.(*mcp.CallToolRequest).Params.Name]
	return !write
}

// NewHTTP mounts a scoped SDK server and the owner's OAuth endpoints on
// the exact configured origin, under settings.BasePath. Only the Seen and
// Flagged writers, the ordinary-folder move_mail, restore_from_trash,
// mark_spam, unmark_spam, apply_label, remove_label, create_mailbox,
// rename_mailbox, delete_mailbox, create_draft, create_forward_draft,
// edit_draft and discard_draft over a Bridge adapter, and with
// writes.exposeDraftSenders the read-only list_sender_addresses under the
// same grant, with explicitly enabled writes archive_mail and trash_mail,
// with forward SMTP settings, send_forward, send_mail,
// send_mail_with_attachments, reply_mail,
// reply_mail_with_attachments, forward_with_attachments, reply_all_mail,
// send_draft and unsubscribe and, with an export directory, save_attachment
// can be registered over HTTP, and over a Bridge adapter apply_cleanup, which
// also needs mail.read. A bearer's mail.draft grants create_draft and
// list_sender_addresses alone. With uploads, the owner's upload slot, that
// create_draft also takes an uploadId. A public listener queues reads as
// bounds sets out.
func NewHTTP(origin string, settings owneroauth.Settings, public bool, mail Mail, dispatchWrite func(scope, token string, send func()) bool, forward *bridge.ForwardConfig, exportDir string, uploads *DraftUploads, audit *Auditor, timeout time.Duration, bounds bridge.Bounds, authorize func(string) (owneroauth.BearerAccess, bool), oauth http.Handler) (http.Handler, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || authorize == nil || oauth == nil || timeout <= 0 {
		return nil, errors.New("HTTP authorizer unavailable")
	}

	var limits *publicAdmission
	var queue, run time.Duration
	if public {
		if bounds.ActiveReads < 1 || bounds.ReadSessions < 1 || bounds.WaitingReads < 0 || bounds.QueueTimeoutMs < 1 || bounds.ReadTimeoutMs < 1 {
			return nil, errors.New("HTTP read queue unavailable")
		}
		// Each request holds a place from before its body is read: one of
		// the active reads, which the adapter caps at its sessions, or one
		// of the waiting ones.
		limits = &publicAdmission{recent: make(map[string][]time.Time), inFlight: make(chan struct{}, min(bounds.ActiveReads, bounds.ReadSessions)+bounds.WaitingReads)}
		queue, run = time.Duration(bounds.QueueTimeoutMs)*time.Millisecond, time.Duration(bounds.ReadTimeoutMs)*time.Millisecond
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
	var mailboxes MailboxManager
	var smtp *bridge.ForwardConfig
	var drafts *bridge.Adapter
	var attachments AttachmentReader
	var plans *cleanupPlans
	if dispatchWrite != nil {
		var seenOK, starOK, moveOK, archiveOK, trashOK, restoreOK, spamOK, labelOK, unlabelOK, mailboxesOK bool
		seen, seenOK = mail.(SeenWriter)
		starrer, starOK = mail.(Starrer)
		folders, moveOK = mail.(FolderMover)
		archiver, archiveOK = mail.(Archiver)
		trasher, trashOK = mail.(Trasher)
		restorer, restoreOK = mail.(Restorer)
		spammer, spamOK = mail.(Spammer)
		labeler, labelOK = mail.(Labeler)
		labelRemover, unlabelOK = mail.(LabelRemover)
		mailboxes, mailboxesOK = mail.(MailboxManager)
		adapter, adapterOK := mail.(*bridge.Adapter)
		if !seenOK || !starOK || !moveOK || !archiveOK || !trashOK || !restoreOK || !spamOK || !labelOK || !unlabelOK || !mailboxesOK || forward != nil && !adapterOK {
			return nil, errors.New("HTTP mail writers unavailable")
		}
		if !settings.ExplicitWrites {
			archiver, trasher = nil, nil
		}
		smtp, drafts = forward, adapter
		if adapterOK {
			plans = newCleanupPlans(nil, true)
		}
		if exportDir != "" {
			if attachments, _ = mail.(AttachmentReader); attachments == nil {
				return nil, errors.New("HTTP mail writers unavailable")
			}
		}
	}

	server := New(Options{Mail: mail, seen: seen, starrer: starrer, folders: folders, archiver: archiver, trasher: trasher, restorer: restorer, spammer: spammer, labeler: labeler, labelRemover: labelRemover, mailboxes: mailboxes, smtp: smtp, drafts: drafts, ExportDir: exportDir, attachments: attachments, uploads: uploads, cleanupPlans: plans, Audit: audit})
	// offered reports whether New registered a writer, so a cached call to one
	// this configuration leaves out, such as archive_mail without the explicit
	// switch, is denied and audited like an ungranted one.
	offered := func(name string) bool {
		switch name {
		case archiveMailTool:
			return archiver != nil
		case trashMailTool:
			return trasher != nil
		case saveAttachmentTool:
			return attachments != nil
		case applyCleanupTool:
			return plans != nil
		case createDraftTool, createForwardDraftTool, editDraftTool, discardDraftTool:
			return drafts != nil
		case listSenderAddressesTool:
			return drafts != nil && drafts.ExposesDraftSenders()
		}
		return mailGroups[name] != bridge.WriteGroupSend || smtp != nil
	}
	server.sdk.AddReceivingMiddleware(scopedTools(dispatchWrite, offered, authorize, audit))
	// The SDK deliberately detaches legacy sessions from the POST context.
	// Restore its deadline and shutdown signal for Bridge operations on every version.
	server.sdk.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			dispatch, ok := ctx.Value(httpContextKey{}).(httpDispatch)
			if !ok {
				return nil, errServerUnavailable
			}
			parent := dispatch.parent
			deadline := dispatch.work
			if dispatch.readCall(method, req) {
				deadline, _ = parent.Deadline()
			}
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
		MaxRequestBodyBytes:          stdioframe.MaxLabelFrameBytes,
		PropagateRequestCancellation: true,
	})

	mcpPath := settings.BasePath + "/mcp"
	challenge := owneroauth.Challenge(origin, settings.BasePath)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origins := r.Header.Values("Origin")
		if r.Host != u.Host || len(origins) > 1 || (len(origins) == 1 && origins[0] != origin) {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		mcpRequest := r.URL.EscapedPath() == mcpPath
		var client, token string
		var access owneroauth.BearerAccess
		var valid bool
		if mcpRequest || public {
			var scheme string
			scheme, token, _ = strings.Cut(r.Header.Get("Authorization"), " ")
			if len(r.Header.Values("Authorization")) == 1 && strings.EqualFold(scheme, "Bearer") && token != "" {
				access, valid = authorize(token)
				if valid {
					client = access.Client
				}
			}
		}

		w.Header().Set("Cache-Control", "no-store")
		if public && !limits.allow(client) {
			if !mcpRequest {
				auditLimited(audit, settings.BasePath, r)
			}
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

		// The deadline counts the body read, as it did before batches; only
		// the allowance waits for the decoded body.
		started := time.Now()
		work := timeout
		if r.Method == http.MethodPost || r.ContentLength != 0 {
			// A body still arriving when the queue budget ends gives up its
			// place. A budget no shorter than the listener's ReadTimeout,
			// which counts from the request's first byte, leaves that earlier
			// deadline in place. Reaching the body's end clears the deadline.
			if server, _ := r.Context().Value(http.ServerContextKey).(*http.Server); public && (server == nil || server.ReadTimeout <= 0 || queue < server.ReadTimeout) {
				_ = http.NewResponseController(w).SetReadDeadline(started.Add(queue))
			}
			// Only an apply_label call with messageIds may pass MaxFrameBytes.
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, stdioframe.MaxLabelFrameBytes))
			var limit *http.MaxBytesError
			if errors.As(err, &limit) || err == nil && len(body) > stdioframe.MaxFrameBytes && !stdioframe.IsLabelBatchCall(body) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			if err != nil || (r.Method == http.MethodPost && !strictjson.ValidateObject(body, stdioframe.MaxLabelFrameBytes)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			if messages := labelBatchSize(body); messages > 0 {
				// A messageIds call gets its checks' per-message budgets, and
				// its response outlives the listener's write timeout to match.
				work = timeout * time.Duration(bridge.LabelBatchTimeouts(messages))
				_ = http.NewResponseController(w).SetWriteDeadline(started.Add(work + responseGrace))
			} else if drafts != nil && draftAllowanceCall(body) {
				// A draft save or submission takes its APPEND's or SMTP
				// transaction's allowance instead.
				work = drafts.DraftTimeout()
			}
		}

		// Bridge work ends at ctx's deadline; the stream outlives it by
		// responseGrace. A public read may take both of its budgets.
		end := started.Add(max(work, queue+run))
		stream, cancelStream := context.WithDeadline(r.Context(), end.Add(responseGrace))
		defer cancelStream()
		ctx, cancel := context.WithDeadline(stream, end)
		defer cancel()
		sdk.ServeHTTP(w, r.WithContext(context.WithValue(stream, httpContextKey{}, httpDispatch{parent: ctx, token: token, access: access, filed: started, work: started.Add(work), queue: queue, run: run})))
	}), nil
}

// labelBatchSize is the number of messageIds, up to MaxTriageUIDs, an
// apply_label call carries, or zero for any other request. The SDK matches
// the envelope's keys exactly, and runApplyLabel decodes the arguments, so
// both are matched here as they are at dispatch.
func labelBatchSize(body []byte) int {
	var call struct {
		Params struct {
			Arguments jsontext.Value `json:"arguments"`
		} `json:"params"`
	}
	var input applyLabelInput
	if !stdioframe.IsLabelBatchCall(body) || json.Unmarshal(body, &call) != nil ||
		!strictjson.DecodeObject(call.Params.Arguments, stdioframe.MaxLabelFrameBytes, &input) {
		return 0
	}
	return min(len(input.MessageIDs), bridge.MaxTriageUIDs)
}

// draftAllowanceCall reports whether body is a tools/call of a tool that
// saves a draft or submits mail. The SDK matches the envelope's keys
// exactly, so this does too.
func draftAllowanceCall(body []byte) bool {
	var call struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	return json.Unmarshal(body, &call) == nil && call.Method == "tools/call" &&
		(slices.Contains([]string{createDraftTool, createForwardDraftTool, editDraftTool}, call.Params.Name) || mailGroups[call.Params.Name] == bridge.WriteGroupSend)
}

// auditLimited records a registration, authorization or token request that
// the public rate limit refused. The limit reads nothing of the request, so
// the line names no client.
func auditLimited(audit *Auditor, base string, r *http.Request) {
	event := owneroauth.AuditEvent{Outcome: "rejected", Reason: "rate_limit"}
	switch r.Method + " " + r.URL.EscapedPath() {
	case "POST " + base + "/register":
		event.Event = "oauth_register"
	case "GET " + base + "/authorize":
		event.Event = "oauth_authorize"
	case "POST " + base + "/token":
		event = owneroauth.AuditEvent{Event: "oauth_token_refused", Reason: "rate_limit"}
	default:
		return
	}
	audit.OAuth(event)
}

// grantedScope returns the scope in access that grants a writer: the tool's
// mail group, or else mail.draft for the two tools that scope covers. It is
// empty when neither does.
func grantedScope(access owneroauth.BearerAccess, name string) string {
	if group := mailGroups[name]; access.Scopes.Has(group) {
		return group
	}
	if (name == createDraftTool || name == listSenderAddressesTool) && access.Scopes.Has(owneroauth.ScopeDraft) {
		return owneroauth.ScopeDraft
	}
	return ""
}

// All paired clients of this account share one write slot.
func scopedTools(dispatchWrite func(scope, token string, send func()) bool, offered func(string) bool, authorize func(string) (owneroauth.BearerAccess, bool), audit *Auditor) mcp.Middleware {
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
			allowedTo := func(access owneroauth.BearerAccess, valid bool) func(string) bool {
				return func(name string) bool {
					if _, write := mailGroups[name]; write {
						// Only a client that can preview may apply a plan.
						return valid && access.Client != "" && dispatchWrite != nil && offered(name) && grantedScope(access, name) != "" &&
							(name != applyCleanupTool || access.Scopes.Has(owneroauth.ScopeRead))
					}
					return valid && access.Scopes.Has(owneroauth.ScopeRead)
				}
			}
			allowed := allowedTo(authorize(dispatch.token))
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

			// The line names the caller admitted at HTTP even once its bearer lapses.
			ctx = context.WithValue(ctx, clientContextKey{}, dispatch.access)
			name := req.(*mcp.CallToolRequest).Params.Name
			if name == previewCleanupTool || name == applyCleanupTool {
				// A plan belongs to the client admitted at HTTP while its
				// bearer may apply one, never to another client.
				ctx = context.WithValue(ctx, cleanupClientKey{}, func() string {
					access, valid := authorize(dispatch.token)
					if !allowedTo(access, valid)(applyCleanupTool) || access.Client != dispatch.access.Client {
						return ""
					}
					return access.Client
				})
			}
			if _, write := mailGroups[name]; write {
				if !allowed(name) {
					audit.ToolCall(ctx, name, "error", errAccessDenied, false)
					return errorResult(errAccessDenied), nil
				}
				select {
				case writeSlot <- struct{}{}:
					defer func() { <-writeSlot }()
				default:
					audit.ToolCall(ctx, name, "error", errBusy, false)
					return errorResult(errBusy), nil
				}

				ctx = bridge.WithWriteDispatch(ctx, func(send func()) bool {
					access, valid := authorize(dispatch.token)
					return allowedTo(access, valid)(name) && dispatchWrite(grantedScope(access, name), dispatch.token, send)
				})
			} else if !allowed(name) {
				return errorResult(errAccessDenied), nil
			} else if name == serverStatusTool {
				// server_status reports what tools/list offers this caller,
				// with the bearer rechecked at each use. It reads no mail.
				ctx = context.WithValue(ctx, callerToolsKey{}, func() func(string) bool {
					return allowedTo(authorize(dispatch.token))
				})
			} else if dispatch.readCall(method, req) {
				// The bearer can also lapse while the read waits for a session.
				ctx = bridge.WithReadBudget(ctx, dispatch.filed, dispatch.queue, dispatch.run, func() bool {
					access, valid := authorize(dispatch.token)
					return valid && access.Client != "" && access.Scopes.Has(owneroauth.ScopeRead)
				})
			} else {
				// A private read rechecks its bearer as at dispatch once a
				// session admits it.
				ctx = bridge.WithReadAdmission(ctx, func() bool {
					return allowedTo(authorize(dispatch.token))(name)
				})
			}

			return next(ctx, method, req)
		}
	}
}
