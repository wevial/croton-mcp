package mcpserver

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/wevial/croton-mcp/bridge"
)

// version is stamped at release with
// -ldflags "-X github.com/wevial/croton-mcp/internal/mcpserver.version=<tag>".
var version = "dev"

var errServerUnavailable = errors.New("server unavailable")

// Mail is the read-only adapter surface consumed by Croton's MCP tools.
// *bridge.Adapter satisfies it; tests substitute deterministic fakes.
type Mail interface {
	ListFolders(ctx context.Context) ([]bridge.Folder, error)
	FolderCounts(ctx context.Context, mailbox string) (bridge.Folder, bridge.MailboxStatus, error)
	Status(ctx context.Context, mailbox string) (bridge.MailboxStatus, error)
	SearchMailPage(ctx context.Context, query bridge.SearchQuery) (bridge.SearchPage, error)
	GetMessageMetadata(ctx context.Context, identifier string) (bridge.MessageMetadata, error)
	GetMessage(ctx context.Context, identifier string) (bridge.NormalizedMessage, error)
	GetMessageHeaders(ctx context.Context, identifier string) (bridge.MessageHeaders, error)
	GetMessageAttachmentStructure(ctx context.Context, identifier string) (bridge.MessageAttachmentStructure, error)
	SearchThreadLinks(ctx context.Context, query bridge.ThreadLinkQuery) (bridge.ThreadLinks, error)
	SentMailbox(ctx context.Context, sameLoginAs string) (string, error)
}

// Options configures Croton's MCP server.
type Options struct {
	Mail Mail
	// Triage registers the mark_read, mark_unread, star_mail, unstar_mail,
	// move_mail, archive_mail, trash_mail, restore_from_trash, mark_spam,
	// unmark_spam, apply_label, remove_label, create_mailbox, rename_mailbox
	// and delete_mailbox tools when non-nil and Writes is set.
	Triage       Triage
	seen         SeenWriter
	starrer      Starrer
	folders      FolderMover
	archiver     Archiver
	trasher      Trasher
	restorer     Restorer
	spammer      Spammer
	labeler      Labeler
	labelRemover LabelRemover
	mailboxes    MailboxManager
	// Forward enables inline preview only in the local stdio session.
	Forward *ForwardPreviews
	// smtp registers the remote send_forward, send_mail,
	// send_mail_with_attachments, reply_mail, reply_mail_with_attachments,
	// forward_with_attachments, reply_all_mail, send_draft and unsubscribe.
	// Only NewHTTP sets it, and Mail then also reads and submits forwards,
	// composed mail, selected attachments, replies, drafts and unsubscribe
	// messages.
	smtp *bridge.ForwardConfig
	// oneClickDial opens unsubscribe's one-click connection. Only tests set
	// it; nil refuses every host that is not public.
	oneClickDial oneClickDialer
	// drafts registers the remote create_draft, create_forward_draft,
	// edit_draft and discard_draft, and list_sender_addresses when it
	// exposes draft senders. Only NewHTTP sets it.
	drafts *bridge.Adapter
	// uploads lets the remote create_draft take the owner's uploaded files
	// by uploadId. Only NewHTTP sets it.
	uploads *DraftUploads
	Audit   *Auditor
	// Writes is the owner's writes.enabled switch. Without it, neither Triage,
	// create_draft, create_forward_draft, edit_draft, discard_draft nor a
	// configured send_forward, send_mail, send_mail_with_attachments,
	// reply_mail, reply_mail_with_attachments, forward_with_attachments,
	// reply_all_mail, send_draft or unsubscribe is listed or callable.
	Writes bool
	// WriteGroups is the owner's writes.groups list, loaded at startup. It
	// narrows the stdio writers that Writes allows; nil allows all of them.
	WriteGroups *bridge.WriteGroups
	// ExportDir is the owner's attachments.exportDir. Stdio lists
	// save_attachment only when it is set and Writes and WriteGroups allow it.
	ExportDir string
	// attachments registers save_attachment. NewHTTP sets it with ExportDir.
	attachments AttachmentReader
	// threadFolderTimeout caps each folder get_thread searches with
	// includeSent. Only tests set it; zero uses
	// defaultThreadFolderTimeout.
	threadFolderTimeout time.Duration
	// messageReadTimeout caps each message get_messages reads. Only tests
	// set it; zero uses defaultMessageReadTimeout.
	messageReadTimeout time.Duration
	// messagesDeadline is a get_messages call's read deadline where the
	// transport sets none. Only tests set it; zero uses
	// defaultMessagesDeadline.
	messagesDeadline time.Duration
	// folderSearchTimeout caps each folder search_folders searches. Only
	// tests set it; zero uses defaultFolderSearchCap.
	folderSearchTimeout time.Duration
	// foldersDeadline is a search_folders call's read deadline where the
	// transport sets none. Only tests set it; zero uses
	// defaultFoldersDeadline.
	foldersDeadline time.Duration
	// cleanupPlans registers apply_cleanup and lets preview_cleanup issue
	// plan handles. New sets it for a stdio Triage over a Bridge adapter
	// that the owner's groups grant mail.organize, and NewHTTP over a Bridge
	// adapter with writes on.
	cleanupPlans *cleanupPlans
	// cleanupNow is the clock of cleanupPlans. Only tests set it; nil uses
	// time.Now.
	cleanupNow func() time.Time
}

// mailGroups maps each writer, and list_sender_addresses, which create_draft's
// group gates, to the mail group that grants it, on stdio by the owner's
// writes.groups and over HTTP by the bearer's scopes, which share the group
// identifiers. Over HTTP a bearer's mail.draft also grants create_draft and
// list_sender_addresses. Discovery and dispatch both follow it; a writer the
// configuration does not make available is never registered, so the SDK
// refuses a call by name before any handler runs.
var mailGroups = map[string]string{
	markReadTool:            bridge.WriteGroupOrganize,
	markUnreadTool:          bridge.WriteGroupOrganize,
	starMailTool:            bridge.WriteGroupOrganize,
	unstarMailTool:          bridge.WriteGroupOrganize,
	applyCleanupTool:        bridge.WriteGroupOrganize,
	moveMailTool:            bridge.WriteGroupOrganize,
	archiveMailTool:         bridge.WriteGroupOrganize,
	trashMailTool:           bridge.WriteGroupOrganize,
	restoreFromTrashTool:    bridge.WriteGroupOrganize,
	markSpamTool:            bridge.WriteGroupOrganize,
	unmarkSpamTool:          bridge.WriteGroupOrganize,
	applyLabelTool:          bridge.WriteGroupOrganize,
	removeLabelTool:         bridge.WriteGroupOrganize,
	createMailboxTool:       bridge.WriteGroupOrganize,
	renameMailboxTool:       bridge.WriteGroupOrganize,
	deleteMailboxTool:       bridge.WriteGroupOrganize,
	createDraftTool:         bridge.WriteGroupOrganize,
	createForwardDraftTool:  bridge.WriteGroupOrganize,
	editDraftTool:           bridge.WriteGroupOrganize,
	discardDraftTool:        bridge.WriteGroupOrganize,
	listSenderAddressesTool: bridge.WriteGroupOrganize,
	saveAttachmentTool:      bridge.WriteGroupOrganize,
	sendMailTool:            bridge.WriteGroupSend,
	replyMailTool:           bridge.WriteGroupSend,
	replyAllMailTool:        bridge.WriteGroupSend,
	sendForwardTool:         bridge.WriteGroupSend,
	sendDraftTool:           bridge.WriteGroupSend,
	sendAttachmentsTool:     bridge.WriteGroupSend,
	replyAttachmentsTool:    bridge.WriteGroupSend,
	forwardAttachmentsTool:  bridge.WriteGroupSend,
	unsubscribeTool:         bridge.WriteGroupSend,
}

// localWrite reports whether the launched configuration grants a stdio writer.
// It is policy for that configuration, not proof of the calling app.
func (options Options) localWrite(tool string) bool {
	return options.Writes && options.WriteGroups.Grants(mailGroups[tool])
}

// Server is Croton's configured SDK server.
type Server struct {
	sdk *mcp.Server
}

// New registers the shared read tools and the optional stdio capabilities.
func New(options Options) *Server {
	if !options.Writes {
		options.Triage = nil
	}
	if _, adapter := options.Mail.(*bridge.Adapter); adapter && options.Triage != nil && options.localWrite(applyCleanupTool) {
		options.cleanupPlans = newCleanupPlans(options.cleanupNow, false)
	}
	if options.Triage != nil {
		options.seen, options.starrer, options.restorer, options.spammer, options.labeler, options.labelRemover, options.mailboxes = options.Triage, options.Triage, options.Triage, options.Triage, options.Triage, options.Triage, options.Triage
	}
	if options.ExportDir != "" && options.localWrite(saveAttachmentTool) {
		options.attachments, _ = options.Mail.(AttachmentReader)
	}
	description := "Read-only MCP access to Proton Mail through Proton Mail Bridge"
	if options.seen != nil {
		description = "Scoped MCP access to Proton Mail through Proton Mail Bridge"
	}

	sdkServer := mcp.NewServer(&mcp.Implementation{
		Name:        "croton-mcp",
		Title:       "Croton MCP for Proton Mail",
		Description: description,
		Version:     version,
	}, &mcp.ServerOptions{
		// Avoid the SDK's deprecated default logging capability and declare
		// the fixed tool catalog without list-change notifications.
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})

	registerTools(sdkServer, options)
	// listed is the stdio catalog server_status reports; HTTP reports each
	// caller's grant instead.
	listed := map[string]bool{serverStatusTool: true}
	var stateDir string
	if options.Forward != nil {
		registerForward(sdkServer, options)
		if options.localWrite(createDraftTool) {
			registerCreateDraft(sdkServer, options, options.Forward.adapter)
			listed[createDraftTool] = true
		}
		if options.localWrite(createForwardDraftTool) {
			registerCreateForwardDraft(sdkServer, options, options.Forward.adapter)
		}
		if options.localWrite(listSenderAddressesTool) && options.Forward.adapter.ExposesDraftSenders() {
			registerListSenderAddresses(sdkServer, options, options.Forward.adapter)
		}
		if options.localWrite(editDraftTool) {
			registerEditDraft(sdkServer, options, options.Forward.adapter)
		}
		if options.localWrite(discardDraftTool) {
			registerDiscardDraft(sdkServer, options, options.Forward.adapter)
		}
		// Unlike stdio send_forward, the composed sends never stop startup
		// over their SMTP settings: preview-only configurations need not
		// complete them.
		if cfg := options.Forward.Submission; cfg.SMTPConfigured() && options.Forward.adapter.ValidateSubmission(cfg) == nil {
			if options.localWrite(sendMailTool) {
				registerSendMail(sdkServer, options, options.Forward.adapter, cfg)
			}
			if options.localWrite(sendAttachmentsTool) {
				registerSendAttachments(sdkServer, options, options.Forward.adapter, cfg)
			}
			if options.localWrite(replyMailTool) {
				registerReplyMail(sdkServer, options, options.Forward.adapter, cfg)
			}
			if options.localWrite(replyAttachmentsTool) {
				registerReplyAttachments(sdkServer, options, options.Forward.adapter, cfg)
			}
			if options.localWrite(forwardAttachmentsTool) {
				registerForwardAttachments(sdkServer, options, options.Forward.adapter, cfg)
			}
			if options.localWrite(replyAllMailTool) {
				registerReplyAllMail(sdkServer, options, options.Forward.adapter, cfg)
			}
			if options.localWrite(sendDraftTool) {
				registerSendDraft(sdkServer, options, options.Forward.adapter, cfg)
				listed[sendDraftTool], stateDir = true, cfg.StateDir
			}
			if options.localWrite(unsubscribeTool) {
				registerUnsubscribe(sdkServer, options, options.Forward.adapter, cfg)
			}
		}
	}
	if options.smtp != nil {
		registerRemoteForward(sdkServer, options)
		mail, _ := options.Mail.(*bridge.Adapter)
		registerSendMail(sdkServer, options, mail, *options.smtp)
		registerSendAttachments(sdkServer, options, mail, *options.smtp)
		registerReplyMail(sdkServer, options, mail, *options.smtp)
		registerReplyAttachments(sdkServer, options, mail, *options.smtp)
		registerForwardAttachments(sdkServer, options, mail, *options.smtp)
		registerReplyAllMail(sdkServer, options, mail, *options.smtp)
		registerSendDraft(sdkServer, options, mail, *options.smtp)
		registerUnsubscribe(sdkServer, options, mail, *options.smtp)
		stateDir = options.smtp.StateDir
	}
	if options.drafts != nil {
		registerCreateDraft(sdkServer, options, options.drafts)
		registerCreateForwardDraft(sdkServer, options, options.drafts)
		registerEditDraft(sdkServer, options, options.drafts)
		registerDiscardDraft(sdkServer, options, options.drafts)
		if options.drafts.ExposesDraftSenders() {
			registerListSenderAddresses(sdkServer, options, options.drafts)
		}
	}
	if options.attachments != nil {
		registerSaveAttachment(sdkServer, options)
	}
	registerServerStatus(sdkServer, options, func(name string) bool { return listed[name] }, stateDir)

	return &Server{sdk: sdkServer}
}

// Serve runs an already-constructed server over a persistent MCP transport.
func Serve(ctx context.Context, server *Server, transport mcp.Transport) error {
	err := server.sdk.Run(ctx, cancelingTransport{Transport: transport})

	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, mcp.ErrConnectionClosed) || errors.Is(err, context.Canceled) {
		return nil
	}

	return errServerUnavailable
}

// cancelingTransport closes its connection when the Serve context ends. The
// SDK's session Close waits for in-flight handlers; closing the connection
// instead makes the SDK cancel them, so a canceled server unwinds.
type cancelingTransport struct {
	mcp.Transport
}

func (transport cancelingTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	connection, err := transport.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}

	context.AfterFunc(ctx, func() { _ = connection.Close() })

	return connection, nil
}
