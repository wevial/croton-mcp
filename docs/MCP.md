# Croton MCP tool reference

`croton-mcp` serves MCP over stdio by default. It targets MCP `2026-07-28` and keeps the
legacy `2025-11-25` `initialize` flow through the official Go SDK. Install and
registration steps are in [INSTALL.md](INSTALL.md).

## Protocol surface

- Stdout carries only JSON-RPC frames, tool errors included; audit lines and
  startup errors go to stderr.
- A fail-closed allowlist serves only `initialize`, `ping`, `server/discover`,
  `tools/list`, `tools/call` and the `initialized`, `cancelled` and
  `progress` notifications. Everything else is `method not supported`.
- No resources, prompts, Roots, Sampling or MCP Logging.
- Each inbound frame must be one strictly decoded JSON object of at most
  64 KiB before the SDK sees it. A `tools/call` of `apply_label` with
  `messageIds` alone may use 80 KiB, so a compactly encoded batch of 51 of the longest message IDs
  reaches the tool, which refuses it. The limit counts bytes before JSON
  decoding, so the same IDs with enough escaped characters are refused as an
  oversize frame first. The same bounds apply to an HTTP request body.
- Tool arguments are capped at 24 KiB except for `apply_label` with
  `messageIds`, which may use its 80 KiB frame, and `prepare_forward`,
  `send_forward`, `send_mail`, `send_mail_with_attachments`, `reply_mail`, `reply_mail_with_attachments`, `forward_with_attachments`, `reply_all_mail`, `send_draft`, `create_draft`, `create_forward_draft` and `edit_draft`, which may use the space
  available in the 64 KiB stdio request frame or HTTP request body.
  Every tool requires one strictly decoded arguments object with no unknown,
  null, duplicate or case-folded-alias fields and no trailing values.
  Schemas are closed (`additionalProperties: false`) and publish `maxLength`
  and `x-maxBytes`, but the server validates and clamps every value itself.
- Every successful result is one JSON text item of at most 100 000 bytes.
  Oversize results shrink structurally (whole list items removed, text halved
  on rune boundaries) and set `truncated`; JSON is never byte-sliced. A result
  that cannot shrink below the cap fails with `bounds_exceeded`.

## Terminal-paired loopback HTTP

Start the listener with `forward.enabled` disabled.

```sh
croton-mcp serve --authorizer owner --config /absolute/path/to/croton.json
```

The default Streamable HTTP endpoint is `http://127.0.0.1:8787/mcp`.
To use `http://127.0.0.1:8787/croton/mcp`, add `--base-path /croton` to
`serve`. The prefix must be an absolute URL path with no trailing slash,
`.` or `..` segments, query, fragment, percent-encoding or literal square brackets.

`--bind` accepts a loopback IP literal and port. Omit port 80 for HTTP or
port 443 for HTTPS in the endpoint URL, Host and Origin. Include any other
port. For an IPv4-mapped IPv6 bind such as `[::ffff:127.0.0.1]:8787`, use
the browser spelling `[::ffff:7f00:1]:8787` in the URL, Host and Origin.
Each authorization request uses its own Secure, HttpOnly cookie. Its lifetime
covers the three-minute request lifetime plus the code lifetime, rounded up to
a whole second.
If your browser rejects it over HTTP, use HTTPS.
For HTTPS, supply both `--tls-cert` and `--tls-key` and use `https://` in the
endpoint. Your browser and client must trust the certificate for the listener
IP. The Bridge connection uses the TLS pin or anchor in the Croton configuration.

1. Run `croton-mcp pair` in a local terminal. It opens a five-minute pairing
   window and prints no link, only the time the window closes.
2. Start authorization in the MCP client, from any browser or in-app view
   with JavaScript enabled. Its client registration and authorization request
   must arrive while the window is open. The sign-in page shows the
   self-reported client name, full redirect URI and comparison code. Select
   **Copy code**. If clipboard access is unavailable, copy the selected code
   manually.
3. Run `croton-mcp approve` in the terminal. It lists each pending request's
   self-reported client name, client ID, full redirect URI, exact resource,
   requested scopes and S256 challenge, and waits for one if none is pending.
   Check them, then enter the code shown in the browser to approve that request.
   A request that starts after the list is shown is not approved; run
   `croton-mcp approve` again to see it. `approve` keeps waiting, even with
   no window open, until a request arrives or you stop it.
4. Select **Continue after approval** in that browser.
   The client receives the code and issuer at its redirect URI. It has 60 seconds
   from terminal approval to collect and exchange the code with the original redirect,
   resource and PKCE verifier. If the exchange returns `500 server_error`, the
   client can retry the same code before it expires. The bearer grants ten
   minutes of access with the reviewed scopes. Omitting `grant_types` registers
   the client for `authorization_code` only. To receive an opaque refresh
   token, use the HTTPS listener and explicitly register for both
   `authorization_code` and `refresh_token`.

Registration accepts `token_endpoint_auth_method` `none`, `client_secret_post`
or `client_secret_basic`, the three methods the authorization server metadata
lists in `token_endpoint_auth_methods_supported`. An omitted method means
`client_secret_basic`, so a public client must send `none`; an empty method
returns `400 invalid_request`. A confidential
client receives a random `client_secret` with `client_secret_expires_at: 0`;
Croton keeps only its SHA-256 hash and cannot show it again. At the token
endpoint, for the code exchange and every refresh, a `client_secret_post`
client sends `client_secret` in the form and a `client_secret_basic` client
sends HTTP Basic credentials, its form-encoded `client_id` and secret, and may
omit `client_id` from the form. Empty `client_id` and `client_secret` form
fields count as omitted. A missing or wrong secret, the other method,
or a request that names no client for a confidential client's code or refresh
token returns `401 invalid_client` and consumes neither. Confidential clients follow every other rule here, PKCE S256 included.
A `none` client sends no secret and no `Authorization` header.

The protected resource metadata and the authorization server metadata list
every mail group the configuration enables in the same `scopes_supported`
list, so a client that requests the advertised scopes asks for every enabled group. The
`401` challenge names only the resource metadata URL and demands no scope, so
a client configured for `mail.read` can request it alone while writes are on.
Scopes name mail groups, not tools: `mail.read` covers the twelve read tools,
`mail.organize` the writers that change mailbox state, and
`mail.send` the writers that send mail. With writes off, the lists name only
`mail.read`. Remote writes follow the owner’s `writes.enabled` setting, which
is on unless the private config sets it to false (see
[INSTALL.md](INSTALL.md#7-mail-writes)). With writes on, they add
`mail.organize`, and they add `mail.send` only when the configuration also
names `forward.smtpPort`. An omitted authorization scope or a grant from
before scope support allows the twelve read tools. No list names `draft.upload`,
and a public registration or authorization that names it is refused: only a
Mac paired with `croton-mcp upload-pair` holds it, alone and never with a mail
scope (see [INSTALL.md](INSTALL.md)).

No list or challenge names `mail.draft` either, but in builds after
`v0.1.0-beta.12` a client may request it by name while writes are on, and only
terminal approval grants it. It is a narrower choice than `mail.organize`: it
grants `create_draft` and, when the config sets `writes.exposeDraftSenders`,
`list_sender_addresses`, and nothing else. Its client cannot move, delete,
edit, discard or send mail, manage mailboxes, forward or save attachments to
the host. It brings no access to the read tools, so request `mail.read
mail.draft` for a client that must also reopen the draft it saved. As with
`mail.organize`, `create_draft` can still copy attachments of a message whose
IDs the client already holds. The terminal approval says that the scope covers
creating drafts and listing sender addresses. A refresh keeps or narrows such a
grant and never adds `mail.organize`; an existing grant gains `mail.draft` only
by pairing again with that scope.

`mail.organize` grants `mark_read`, `mark_unread`, `star_mail`,
`unstar_mail`, `apply_cleanup` together with `mail.read` (see
[`apply_cleanup`](#apply_cleanup)), `move_mail`, `restore_from_trash`, `mark_spam`,
`unmark_spam`, `apply_label` (see [`apply_label`](#apply_label)),
`remove_label` (see [`remove_label`](#remove_label)), `create_mailbox`,
`rename_mailbox` and `delete_mailbox` (see
[Mailbox management](#mailbox-management)), `create_draft` (see
[`create_draft`](#create_draft)), `create_forward_draft` (see
[`create_forward_draft`](#create_forward_draft)), `edit_draft` (see
[`edit_draft`](#edit_draft)) and `discard_draft` (see
[`discard_draft`](#discard_draft)), which need no SMTP settings, and the
read-only `list_sender_addresses` (see
[`list_sender_addresses`](#list_sender_addresses)) only when the config sets
`writes.exposeDraftSenders`. Remote
`archive_mail` and `trash_mail` join it only when the config explicitly sets
`"writes": {"enabled": true}`, and `save_attachment` (see
[`save_attachment`](#save_attachment)) only when it names
`attachments.exportDir`. `mail.send` grants `send_forward` (see
[Remote `send_forward`](#remote-send_forward)), `send_mail` (see
[`send_mail`](#send_mail)), `send_mail_with_attachments` (see
[`send_mail_with_attachments`](#send_mail_with_attachments)), `reply_mail`
(see [`reply_mail`](#reply_mail)), `reply_mail_with_attachments` (see
[`reply_mail_with_attachments`](#reply_mail_with_attachments)),
`forward_with_attachments` (see
[`forward_with_attachments`](#forward_with_attachments)), `reply_all_mail`
(see [`reply_all_mail`](#reply_all_mail)), `send_draft` (see
[`send_draft`](#send_draft)) and `unsubscribe` (see
[`unsubscribe`](#unsubscribe)). A tool that joins a group the client already
holds needs no new pairing: naming an export directory, for example, lists
`save_attachment` for an existing `mail.organize` grant. A group the client
never requested needs a new pairing. `mail.read` is independent of the write
groups, so a request for only write groups grants just their tools. Unknown
or disabled authorization scopes, including the per-tool scopes of earlier
releases other than `mail.send` and `mail.draft`, which now name current
scopes, return `invalid_scope`.

Grants approved before mail groups named one scope per tool. Croton records
which grants it approved for groups and never maps an earlier per-tool scope
to a current one, not even `mail.send` or `mail.draft`, which are spelled the
same. An earlier code,
access token or refresh token that holds any write scope is refused, with
`invalid_grant` at the token endpoint and `401` at the MCP endpoint, so its
client pairs once more and requests the scopes it needs. An earlier
read-only grant keeps its reads and gains nothing.

Remote `move_mail` is narrower than on stdio. Its destination must be exactly
INBOX or a `Folders/` folder that passes the `move_mail` rules under
**Triage writes** and carries no `\Sent`, `\Drafts`, `\Junk`, `\Archive` or
`\Trash` attribute. Root system mailboxes, `Labels/` and every other name are
`unsupported`. Croton never takes a destination from message content and
never substitutes one.
Each UID's fresh `LIST` rechecks the destination by name and attributes only,
so a folder deleted and recreated under the same name counts as the same
destination.

Remote `archive_mail` is the stdio tool: it takes no destination and moves
only to the one selectable mailbox that the writing session's fresh `LIST`
marks `\Archive`. The attribute, not a fixed name, identifies it, but the
holder must still pass the shared destination rules in step 4 under
**Triage writes**, so `All Mail`, `Starred`, `Labels/` and the source are
refused. If that `LIST` shows only a mailbox named Archive, several
`\Archive` holders, a nonselectable one or a refused holder, the UID being
checked and every later UID are `unsupported`. Earlier outcomes, such
as `not_found` for a missing UID, are kept.

Remote `trash_mail` is the stdio tool. Mail in Trash may later be deleted by
the account's retention, so, like `archive_mail`, it needs the explicit
switch. It takes no destination and moves only to the one selectable mailbox
that the writing session's fresh `LIST` marks `\Trash`, under the same rules
and refusals as remote `archive_mail`. It never deletes, expunges or empties
anything.

Remote `restore_from_trash` is the stdio tool. Its source must be the one selectable mailbox the writing
session's fresh `LIST` marks `\Trash`, and its destination follows the remote
`move_mail` rules: exactly INBOX or an ordinary `Folders/` folder. See
**Triage writes** for both checks.

Remote `mark_spam` and `unmark_spam` are the stdio tools. Neither takes a
destination: `mark_spam` moves from INBOX or an ordinary `Folders/`
folder to the one `\Junk` mailbox, and `unmark_spam` moves from that mailbox
to INBOX. They move only the selected messages; they change no sender
allow or block list and promise no provider training. See **Triage writes**.

Remote `apply_label` is the stdio tool. It takes one opaque
`messageId`, or up to 50 `messageIds` from one source mailbox, and one exact
`Labels/` name and sends at most one `UID COPY`, to that label only. See
[`apply_label`](#apply_label).

Remote `remove_label` is the stdio tool. It takes one opaque `messageId`
issued in a `Labels/` view and sends at most one `UID STORE` of `\Deleted`
and one `UID EXPUNGE`, both for that view's UID only. See [`remove_label`](#remove_label).

Remote `create_mailbox`, `rename_mailbox` and `delete_mailbox` are the stdio
tools. Each takes exact `Folders/` or `Labels/` names and sends at most one
`CREATE`, `RENAME` or `DELETE`. See [Mailbox management](#mailbox-management).

The client owns tool approval, including **Always allow**. Each triage write
call takes the exact mailbox, UIDVALIDITY and UIDs described under **Triage
writes**. `send_forward`, `send_mail`, `reply_mail`, `reply_all_mail`,
`send_draft`, `unsubscribe`, `create_draft`, `create_forward_draft`,
`edit_draft`, `discard_draft`, `apply_label`, `remove_label`,
`create_mailbox`, `rename_mailbox` and `delete_mailbox` take the arguments
under [Remote `send_forward`](#remote-send_forward), [`send_mail`](#send_mail),
[`reply_mail`](#reply_mail), [`reply_all_mail`](#reply_all_mail),
[`send_draft`](#send_draft), [`unsubscribe`](#unsubscribe), [`create_draft`](#create_draft),
[`create_forward_draft`](#create_forward_draft), [`edit_draft`](#edit_draft), [`discard_draft`](#discard_draft),
[`apply_label`](#apply_label), [`remove_label`](#remove_label) and
[Mailbox management](#mailbox-management) instead. For a triage write, the
server checks the bearer at tool dispatch and again after confirming each
UID is present (and, for a move, archive, trash, restore or spam move, its
source and destination),
immediately before issuing its STORE or MOVE. Unpairing blocks new calls and
any write still waiting for those checks. A write already being issued
finishes first, so `unpair` can wait up to the IMAP command timeout before it
revokes and replies. A Seen or star denial on the first UID, or a move,
archive, trash, restore or spam denial before any UID applied, returns
`access_denied`. A later denial
preserves earlier outcomes and marks the remaining UIDs `not_attempted`.
A competing write from any paired client receives `busy` while one write is
in flight. An IMAP write already issued may have applied even if its
reply was lost. Croton reports that UID as unknown and never replays it.

The switch changes availability, not authorization: a bearer still needs
`mail.organize` or `mail.send` for the writer's group, or `mail.draft` for
`create_draft` and `list_sender_addresses`, and no existing grant
gains a scope. Restarting the listener with `"writes": {"enabled": false}`
removes every HTTP writer, and restarting it with `writes.enabled` omitted
removes `archive_mail` and `trash_mail`, including for previously issued
tokens, which keep their scopes. Removing `forward.smtpPort` removes
`mail.send` and its writers the same way, and removing
`attachments.exportDir` removes `save_attachment`. The same setting controls
stdio writes.

### Remote `send_forward`

Remote `send_forward` forwards one message in a single call. It takes the
`prepare_forward` arguments: the opaque `messageId`, one plain mailbox address
in `to`, optional `text` and optional `text_only`. Croton reads and renders
the forward exactly as `prepare_forward` does, with the same source checks,
bounds, omission consent and From taken from the Bridge login. Within the same
call, it fixes the envelope and MIME and submits them on the same
authenticated Bridge session. Only the caller supplies the recipient. Croton
never takes one from message content. A stale `messageId` returns `stale_id`
and a file or attached message without `text_only: true` returns
`unsupported`, both before any SMTP connection.

The tool is annotated as a destructive, non-idempotent, open-world write.
There is no preview handle, form or other follow-up question from Croton.
The client's approval prompt is the only one. If the owner chooses
**Always allow**, later forwards send without the owner seeing them. Croton
does not deduplicate independently initiated calls, so two identical calls
send two forwards.

The bearer is checked at tool dispatch, again immediately before the quota
reservation, again immediately before `MAIL FROM` and again immediately
before the message's final dot. Unpairing before the reservation check
returns `access_denied` and spends no slot. Unpairing completed before `MAIL FROM`
or the final dot also returns `access_denied` when that check sees it. If
Bridge refuses the envelope first, the call returns `not_submitted` instead.
Either way Bridge never receives a complete message, but the slot stays
spent. No check waits for the quota lock or an SMTP reply. The final dot
write runs under the owner guard, so a Bridge that stops reading can delay
`unpair` until that write completes or fails. A terminal approval that has
not started writing to the owner store one second after the code is entered
is refused and records nothing. Once it has started, it can still commit
later. Only when the terminal reports a refusal, run `croton-mcp approve`
again. If the terminal gets no reply, or the store cannot confirm the write,
it reports the outcome as unknown because the approval may have been
recorded. Run `croton-mcp clients`, and `croton-mcp unpair` any client you
did not mean to approve.

Each call spends one slot of the rolling daily quota that stdio
`send_forward` uses for the same Bridge login and `forward.stateDir`. It
reads only the effective daily limit and never reads, seeds, adds or forgets
remembered recipients. For a login without stored policy, it uses the
listener's `forward.dailyLimit` (default 10) and stores nothing but the
reservation. A full quota returns
`quota_reached` and missing or damaged quota state returns `unavailable`,
both before SMTP. The whole call shares the draft save allowance from
request start, under the time limits of [`send_mail`](#send_mail).
Waiting for the quota directory and database locks ends with `unavailable`
at whichever comes first: five seconds, `imap.commandTimeoutMs`, that
deadline or cancellation of the call. That call reserves no slot. Once the slot is reserved, expiry or
cancellation does not release it, even if Croton never connects to SMTP.
A Bridge session that closes while the call waits for the quota returns
`unavailable` before SMTP, and its slot stays spent.
The result's `outcome` is `accepted`, `not_submitted` or `unknown`, as for
stdio. Croton never resends after `unknown`. For setup, see
[Forward from a remote connector](INSTALL.md#forward-from-a-remote-connector).

If sign-in was refused, run `croton-mcp pair` and start sign-in again from
the client. After `503 temporarily_unavailable`, five requests are already
pending: wait until one is approved or reaches its three minutes, then retry.
Running `croton-mcp pair` again frees no request slot.

After bearer expiry, the client can POST a URL-encoded form to the advertised HTTPS
token endpoint with the pairing window closed. Send `grant_type=refresh_token`,
the original `client_id` and the latest `refresh_token`, with the client secret
if the client registered as confidential. Omit `resource` or send
the exact approved MCP resource URL. Omit `scope` to keep the approved grant.
Both tokens rotate, and the new bearer and the response `scope` carry only the
approved scopes that the current configuration permits. A scope withheld while
writes are off returns on the next refresh after they are back on. A bearer
already issued stays narrower. If no approved scope is permitted, the refresh
returns `invalid_grant`. Request a subset of the permitted approved scopes to
narrow both replacement tokens and the grant. Later rotations keep the narrower
grant. Regaining a removed scope requires a new terminal approval. A requested
scope that is disabled or was never approved returns `invalid_scope`. Neither
refusal consumes the presented refresh token. Send one request at a time and replace both tokens on
success. Reusing a consumed refresh token revokes the family, including its
current bearer and refresh token. Pair again
after revocation or idle expiry. Clients previously issued a refresh token over
HTTP must pair again over HTTPS to renew access.

Each rotation restarts the 30-day idle timeout. To change it, set
`CROTON_REFRESH_IDLE_TIMEOUT` to a positive Go duration when starting the
listener. An actively refreshed grant has no absolute lifetime.

Opening a pairing window replaces any pending window. Each window holds up
to `--pending-limit` pending registrations, eight by default, and stays open after an approval with
`croton-mcp approve`, so several requests can be approved one after another.
Approving a terminal request from the tailnet page instead closes the window
to new registrations and sign-ins; requests already pending stay approvable
with `croton-mcp approve` until their three minutes end. Each registration completes one
approval, which frees its slot; the client must register again to pair again.
Each authorization request stays pending for three minutes from its start,
and `croton-mcp approve` can approve it until then even after the window
closes; tailnet approval acts on it only while its window is open. At most five
terminal requests are pending at once; a further terminal sign-in returns
`503 temporarily_unavailable`. Sign-ins made without a terminal window while
tailnet approval is on have a separate limit of eight. A registration has one pending request at a
time: a retry is refused until that request is approved or expires, so the
code its browser shows stays valid. An approved code awaiting collection does not
block `pair`.
The optional `serve` flags `--pairing-window`, `--code-lifetime` and
`--access-lifetime` take Go durations. `--pending-limit` sets the pending
registration limit.

Run `croton-mcp clients` in the owner terminal to see each approved client’s
stable registration ID and quoted, self-reported name. Run
`croton-mcp unpair CLIENT_ID` to revoke that client’s pending authorizations,
bearer and refresh tokens. With the server running, it also revokes a pending
registration and its requests, by the client ID that `approve` lists. If the
server is stopped, both commands take the exclusive database lock. If the lock is held and the owner socket is
unavailable, the command fails.

The listing covers approvals recorded since client listing was introduced.
Earlier approvals discarded the name. An older refresh-token family can still
be revoked with its original registration ID. Older access-only tokens have
no stored client ID and expire at their original deadline.

All five commands accept `--state-dir`. Use the same absolute directory for
each. Linux uses `$XDG_STATE_HOME/croton-mcp` when `XDG_STATE_HOME` is
absolute and falls back to `~/.local/state/croton-mcp` otherwise. macOS uses
`~/Library/Application Support/croton-mcp`. The owner directory is mode
`0700` and the bbolt database is mode `0600`. With the server running, terminal
commands communicate over a Unix socket that checks the peer UID at both ends.
Unapproved requests expire on restart. After approval, the browser that started sign-in can select **Continue**
even if the listener restarts with the same issuer URL. Collection succeeds once,
within the original expiry. Upgrading from a release that paired through a
browser link is the exception: an approval not yet collected at the upgrade
cannot be collected, so register the client again and pair it afresh. Codes, access tokens and refresh tokens are stored by
hash and survive restart at the same resource URL. The database retains one
hash per consumed refresh token, so history grows with each rotation.
Revocation clears it immediately. After idle expiry, the family's next refresh
attempt or the next approval clears it.

A request without a valid bearer receives a `401` with the resource metadata
URL and no scope. The default metadata path is `/.well-known/oauth-protected-resource/mcp`.
The default issuer is the listener origin, and the resource is the full MCP endpoint URL.
With `--base-path /croton`, the issuer is the origin plus `/croton` and the
resource is the origin plus `/croton/mcp`. Both discovery documents stay at
the host root, at `/.well-known/oauth-protected-resource/croton/mcp` and
`/.well-known/oauth-authorization-server/croton`. Registration, authorization,
token exchange and owner pairing use routes under `/croton/`.
For a base path such as `/croton(v2)`, both discovery routes also accept the
SDK's escaped spelling `/croton%28v2%29` in the path. The metadata advertises
the configured spelling `/croton(v2)` in its URLs.

The issuer advertises dynamic registration and S256. The registration endpoint
ignores unsupported client metadata, including extensions that contain `null`.
Supported fields require values of
the declared type. The 64 KiB limit and duplicate-key checks apply
to the entire registration request. Each redirect URI can be up to 2,048 bytes.
Clients may register HTTPS redirects or HTTP redirects to loopback IP literals.
Registration drops any other redirect, such as `http://localhost/...`, and the
response's `redirect_uris` lists only the redirects kept. At least one redirect
must remain, or registration fails with `invalid_request`. Authorization with a
dropped redirect is refused like any unregistered redirect.
A native client may select its loopback port at authorization. The server checks
Host, any Origin header, bearer, and the 64 KiB JSON frame, or 80 KiB for an
`apply_label` call with `messageIds`, before MCP dispatch.
Tool calls share the configured IMAP command timeout across queuing and execution,
except an `apply_label` call with `messageIds`, which shares more; see
[`apply_label`](#apply_label), a `create_draft`, `create_forward_draft` or
`edit_draft` call, which shares the draft save allowance from request start; see
[`create_draft`](#create_draft), a call of a tool that submits mail, which
shares the same allowance; see [`send_mail`](#send_mail), and a read behind the public listener, which
has two budgets of its own; see [Public read queue](#public-read-queue).
On shutdown, the listener
cancels tool calls and allows one second for HTTP connections to drain
before closing any remaining sockets. It then waits up to one second for owner
IPC and OAuth database cleanup and up to one second for Bridge logout.

## Read tools

Twelve tools are always registered, with `readOnlyHint: true` and
`openWorldHint: false`. Reads use `EXAMINE` and `BODY.PEEK`, so they never
set `\Seen`; [`server_status`](#server_status) reads no mail.

| Tool | Arguments |
| --- | --- |
| `list_folders` | `countsFor` |
| `search_mail` | `mailbox` (required), `since`, `before` (RFC 3339), `sender`, `subject` (≤ 1024 bytes), `senderAny` (2–4 terms of 1–255 bytes), `excludeSubject` (1–255 bytes), `text`, `to`, `cc` (1–1024 bytes), `unreadOnly` (default false), `starred`, `largerThanBytes`, `smallerThanBytes` (1–2147483647), `hasAttachments`, `attachmentName` (1–255 bytes), `limit` (1–250, default 50), `cursor` |
| `get_message` | `messageId` (required), `includeLinks` (default false) |
| `get_messages` | `messageIds` (required, 1–10 distinct IDs of 1–1366 bytes) |
| `search_folders` | `mailboxes` (required, 1–5 distinct mailbox names of 1–512 bytes; `INBOX` in any case is one mailbox), the `search_mail` filters, `limitPerFolder` (1–50, default 10), `cursors` (1–5 entries `{"mailbox", "cursor"}`, each naming a requested mailbox exactly, at most one per mailbox) |
| `get_thread` | `messageId` (required), `maxMessages` (1–20, default 10), `includeSent` (default false), `extraFolders` (1–3 distinct mailbox names, 1–512 bytes each) |
| `list_attachments` | `messageId` (required), `draftFingerprints` (default false) |
| `select_digest_candidates` | `mailbox` (required), `sinceHours` (1–168, default 24), `limit` (1–50, default 20), `unreadOnly` (default true; false includes read mail) |
| `server_status` | none |
| `preview_cleanup` | `mailbox`, `uidvalidity`, `uids` and `action` (all required) |
| `check_inbox_arrivals` | `cursor`, `limit` (1–50, default 20) |
| `check_sent_message` | `subject` (required, 1–512 bytes), `to` (required, 1–10 mailboxes), `cc` (0–9 mailboxes), `from` |

Mailbox arguments are 1 to 512 bytes. `limit` and `limitPerFolder` are
further clamped by the configured `bounds.maxSearchResults`.

Over HTTP, a read's bearer is checked at dispatch and again each time a
Bridge connection admits the read, before any command, on a private listener
as on a [public](#public-read-queue) one, so a grant revoked while the read
waited returns `access_denied`.

### Message identity

The `messageId` argument, every returned `id` and each thread node `key` are
opaque, HMAC-bound to the mailbox, UIDVALIDITY, UID and the Bridge login
generation that issued them. Every use re-checks the current UIDVALIDITY; a stale or
forged ID, or one issued before the Bridge session reopened as another login,
fails with `stale_id` before any command reads the message, so run a fresh
read after any account change.

Each Croton process seals IDs with a key it generates at startup and never
stores. After a restart, every earlier message ID and thread key returns
`stale_id`, even for unchanged mail, and so does an earlier attachment
`partId` wherever one selects a part; in [`send_draft`](#send_draft) an
earlier `partId` no longer matches and returns `invalid_argument`. Search
again for fresh IDs, then list attachments or draft fingerprints again. An owner upload that
no draft has used is held only in memory, so a restart drops it and its
`uploadId` returns `not_found`; the owner must upload the files again. A
saved draft stays in Drafts and needs only a fresh ID.

Search results, `search_folders` results, digest candidates, `get_thread`
nodes, `get_messages` messages and the parent of `get_message` and
`list_attachments` also carry the exact `mailbox` and positive 32-bit
`uidvalidity` and `uid` from the same read, or the read fails.
These fields are the input to the triage writes; they grant no write
authority. Output shrinking removes whole items, so retained identity is exact;
`search_mail`, and each `search_folders` row, keeps at least one result and
halves its `subject` instead, marking it `metadataTruncated`.

### `list_folders`

`{"folders": [{"name", "delimiter", "kind"}], "truncated"}`, at most
`bounds.maxFolderResults` (default 200, ceiling 1000) entries.

`name` is the exact Bridge mailbox name every other tool takes. `kind` comes
from that name and the server's `delimiter`:

- `folder`: `Folders` and every mailbox under it. Moving mail into a folder
  removes it from its old place.
- `label`: `Labels` and every mailbox under it. A label tags mail where it
  is, and labels stack.
- `system`: INBOX, Drafts, Sent, Starred, Archive, All Mail, Spam, Trash and
  any other top-level mailbox.

A folder and a label can share a leaf name; `kind` tells them apart.

`countsFor` takes one exact `name` from that list; only INBOX matches in any
case. The result is then that one entry alone, with `totalMessages` and
`unseenCount` (`0` when there are none) from one `STATUS`, sent on the same
Bridge session after the bounded `LIST` and without `EXAMINE`, `SEARCH` or
`FETCH`. A folder and a label of the same leaf name each report their own
counts; nothing is summed. A name the listing lacks returns `not_found`, a
listing over the bound `bounds_exceeded` and a failed `STATUS` a mapped
error, never an empty list or a zero count; a listed mailbox that cannot be
opened, such as the `Folders` and `Labels` roots, returns `unavailable`. A session dropped mid-read,
even after a whole `STATUS` response but before its tagged reply ends,
restarts the whole read once on a new session, `LIST` included.
Without `countsFor` the result has no counters and no `STATUS` is sent.

### `search_mail`

`{"results": [...], "truncated", "nextCursor", "attachmentNamesIncomplete"}`. Each result carries `id`, `mailbox`,
`uidvalidity`, `uid`, `subject`, `size`, `from`, `date`, `dateSource`,
`readState`, `hasAttachments` and, when `from` or `subject` was cut,
`metadataTruncated`. A page keeps at most `limit` results, and each window
selects no more matches than the results still missing, so without
`hasAttachments` or `attachmentName` a page reads at most `limit` messages.
One metadata FETCH per window of `BODY.PEEK[HEADER]`,
`FLAGS` and `RFC822.SIZE` supplies all but `hasAttachments`; then the
results' `UID BODYSTRUCTURE` is read as `list_attachments` reads it.
`v0.1.0-beta.12` reads each result's structure with its own FETCH within a
128 KiB response budget. Builds after `v0.1.0-beta.12` batch them, reading the
page's first alone, then up to 16 UIDs per FETCH, each response within a 128 KiB budget counted on the wire with
its literals, and a literal announced past it refused before it is read. A
batch is used only when every UID it asked for is answered once, with one
extended structure, and no other structure arrives. Otherwise none of it is
used: the IMAP session ends, a fresh one must still be logged in to the
same account and see the same UIDVALIDITY (or the call fails with
`stale_id`), and the rest of the page reads one structure per FETCH within
a 128 KiB response budget. No body is read. Every FETCH of one call shares
its command timeout, so once one structure was read or one window
searched, even with no match, the page ends, `truncated` with a `nextCursor`,
while twice the slowest structure FETCH (or, before a new window, the slowest
window) is still left. From then on its Bridge commands must finish 250 ms
before the call's Bridge deadline. One that does not ends the IMAP session,
and the page keeps every result and window finished before it, `truncated`
with a `nextCursor` that resumes at the unfinished one. A stall before any
window or structure finished, a cancelled call or a protocol error still
fails the whole call.

- `from` is the decoded `From` header, at most 512 bytes; omitted when
  missing, repeated or invalid. It is sender-controlled and proves nothing.
- `date` is the header `Date` in RFC 3339 UTC, with `dateSource: "header"`;
  otherwise it is omitted and `dateSource` is `unknown`. It is not arrival time.
- `readState` is `read`, `unread`, or `unknown` when no `FLAGS` was seen.
- `hasAttachments` is `true` when `list_attachments` would list at least one
  attachment for the message and `false` when it would list none. It is
  omitted when the structure cannot be projected, or when its own FETCH fails
  as over budget, malformed or refused. Such a failure ends the IMAP session,
  so the page ends at that message, which is kept only without the
  `hasAttachments` and `attachmentName` filters, and `nextCursor` resumes
  just below it.

`hasAttachments: true` keeps only results with `hasAttachments: true`, and
`false` only those with `hasAttachments: false`; a result whose structure
cannot be read matches neither. IMAP SEARCH has no attachment key, so the
filter runs after the structure FETCHes of each window: a page can hold fewer
than `limit` results, or none, and still be `truncated` with a `nextCursor`.

`attachmentName` keeps only messages for which `list_attachments` would list
at least one entry with a nonempty `filename` that contains it, compared as a
literal substring after Go `strings.ToLower` on both. The filenames come from
the same structure FETCHes and projection as `hasAttachments`, already cut to
`bounds.maxAttachmentCount` entries of at most 255 bytes, so no part is
read; message text never matches, a message with several matching files is
one result, and no filename is returned. There is no wildcard, pattern or
path meaning. An empty or longer value, `null`, or `hasAttachments: false`
with it fails with `invalid_argument` before any Bridge command;
`hasAttachments: true` or omitted permits matches.
`attachmentNamesIncomplete: true` means this page examined a message,
matching or not, whose structure could not be read, or whose
`list_attachments` listing has a truncation reason, so a file name may be
unseen. A message with a visible match is still returned, even when a
sibling was cut. The flag covers only the work of this
call, is independent of `truncated`, can be set on the last page, and stays
set when the page is cut to `limit` or shrunk for output; a client that
needs the whole answer ORs it across pages.

Every filter given narrows the search; they combine by AND. `sender`,
`subject`, `to` and `cc` match the `From`, `Subject`, `To` and `Cc` headers,
and `text` matches the message body, each through the IMAP `SEARCH` key of
the same meaning (`FROM`, `SUBJECT`, `TO`, `CC`, `BODY`). Bridge decides how a
term matches. An empty `text`, `to` or `cc` fails with `invalid_argument`.

`senderAny` keeps messages whose `From` header contains any of its 2 to 4
terms, each matched like `sender`, as one nested `OR` of `FROM` keys;
`excludeSubject` drops messages whose `Subject` header contains it, through
`NOT SUBJECT`. Both combine by AND with each other, the UID window and every
other filter, so each window is still one `UID SEARCH`, and a message
matching several terms is one result. Terms are data, not IMAP syntax or
address equality. `senderAny` with `sender`, even an empty one, fewer than 2 or more than 4
terms, an empty or longer term, `null`, a nested array, or an empty or longer
`excludeSubject` fails with `invalid_argument` before any Bridge command.

`starred: true` keeps only messages with `\Flagged` set, through `FLAGGED`,
and `starred: false` only those without it, through `UNFLAGGED`; omitted, a
message matches either way. `largerThanBytes` and `smallerThanBytes` keep
only messages strictly larger or smaller, through `LARGER` and `SMALLER`, in
whole-message bytes as Bridge measures them (the result's `size`), not
decoded attachment or file sizes. Each is an integer from 1 to 2147483647;
`null`, a fraction, zero, a value above the maximum, or both bounds with no
whole size strictly between them fails with `invalid_argument` before any
Bridge command.

Results are in strictly descending UID order, not date order. A search walks
at most 8 windows of 100 UIDs, newest first. A mailbox that `EXAMINE` reports
as holding no messages is not searched: the result is empty, with no
`nextCursor`. A raw SEARCH response is capped at 4096 bytes; an oversize
response or a zero, out-of-window or repeated UID fails the whole call.
`truncated` is set when matches were dropped or an older UID range was not
examined.

`nextCursor` is present exactly when `truncated` is. Pass it back as `cursor`
with the same `mailbox`, `since`, `before`, `sender`, `senderAny` (in the
same order), `subject`, `excludeSubject`, `text`, `to`, `cc`, `unreadOnly`, `starred`, `largerThanBytes`, `smallerThanBytes`,
`hasAttachments` and `attachmentName`, each given or omitted as before, to get the next older
page; `limit` may change between pages. Each match appears on exactly one page. The
cursor is opaque and HMAC-bound to the mailbox, UIDVALIDITY, the filters,
the page's exclusive upper UID and the Bridge login generation that issued it.
A cursor reused with another mailbox or other filters, or a forged one, fails
with `invalid_argument` before any IMAP command; a cursor issued before the
Bridge session reopened as another login fails with `stale_id` before the
mailbox is examined under the new login, and a UIDVALIDITY change fails with
`stale_id`. When output shrinking drops results, `nextCursor` resumes
just below the last result kept.

### `get_message`

Reads `UID BODYSTRUCTURE` within a 128 KiB response budget, then
`BODY.PEEK[HEADER]` within `bounds.maxHeaderBytes` and one body section: the
first `text/plain` leaf, else the first `text/html` leaf, that is not an
attachment. The section is fetched as `BODY.PEEK[<section>]<0.N>` with `N` set
to `bounds.maxBodyBytes` (default 256 KiB, ceiling 1 MiB); the whole message
and attachment bytes are never fetched. It returns `id`, `mailbox`,
`uidvalidity`, `uid`, `size`, `headers`, `text`, `textSource` (`plain`, `html`
or `none`), attachment metadata from the structure as in `list_attachments`,
and a `truncation` object. A section longer than `N`, or text longer than `N`
once decoded, is cut and sets `text`. Header and structure reads keep 100
header fields, `bounds.maxMimeParts` parts at depth 10,
`bounds.maxAttachmentCount` attachment entries and 50 references.

`headers` holds `date`, `from`, `to`, `cc`, `subject`, `messageId`,
`inReplyTo` and `references` when present. `cc` is the one Cc field among the
100 kept header fields, unfolded and decoded with the charsets and byte limit
of `to`, with recipients in header order. A word that starts with `=?`, past
any opening quote or parenthesis, must be one whole RFC 2047 encoded word;
`=?` inside another word, such as an address, is kept as text. `cc` is
untrusted display text and authorizes no send. Without a kept, nonempty Cc
field `cc` is omitted, and a Cc beyond the 100 fields sets `headerCount`. A
repeated Cc, or one with an encoded word that is malformed or names an
unknown charset, omits `cc` and sets `headers`; the message is still
returned. Bcc is never shown, and `get_thread` returns no Cc.

`truncation` is always present and holds only `true` keys among `headers`,
`headerCount`, `text`, `mimeParts`, `mimeDepth`, `attachments`, `references`
and `output`. `truncated` is true whenever any key is.

With `includeLinks` true, the result also has `links` and `linkStatus`; when
it is omitted or false neither appears and the result is unchanged. The
reads, the `BODY.PEEK` commands and flags are the same either way, and a null
or non-boolean `includeLinks` fails with `invalid_argument` before any IMAP
command. Croton reads the destinations offline from the same bounded decoded
section that supplies `text`: it never visits, resolves or classifies them,
and never logs them.

`linkStatus` is `unavailable` when `textSource` is not `html`, so a
`text/plain` body that was chosen first or a message without a text body is
not inspected and no other MIME leaf is fetched. For an HTML section,
`links` lists at most 10 `a` elements with an `href`, in document order,
each as `{"caption", "host"}`; it is omitted when there are none. Anchors
inside `script`, `style`, `head`, `template` or `noscript` are skipped.
`host` is the literal destination host, lower-cased, of an absolute `http`
or `https` URL whose authority is an ASCII DNS name of letter, digit and
hyphen labels, at most 253 bytes, with at most a port; it is never cut, and
the scheme, port, path, query and fragment are never returned. Anchors with
a relative `href` or another scheme, such as `mailto`, are not listed. Only
the first `href` of an anchor counts, as in a browser. The scheme is matched in
ASCII letters of either case. An `href` that holds a C0 or C1 control
character or backslash, is scheme-relative, lacks `//` after `http:` or `https:`, has userinfo, a
percent escape in its authority or an invalid port, or names an IP address
or a host that is not an ASCII DNS name is skipped as ambiguous. `caption` is
the anchor's text, its text nodes joined by spaces as in `text` and
whitespace collapsed, kept only when it is at most 80
bytes of words of letters, marks, digits, hyphens and apostrophes, or one
bare host name such as `bank.example`; any other caption, such as a URL, is
omitted. Captions are untrusted sender text, not verified visual labels.

`linkStatus` is `complete` when `links` lists every such anchor in the
section, which may not be every link in the message. It is `partial` when
an ambiguous destination was skipped, more than 10 anchors qualified, a
nonempty caption was omitted, output shrinking cut any part of the result,
or the section was cut by `N` or by decoding: an anchor still open where the
section was cut is then never listed.

### `get_messages`

`get_messages` reads several selected messages in one call. It takes
`messageIds`, 1 to 10 distinct opaque IDs of 1 to 1366 bytes each. A
missing, null or empty list, more than 10 IDs, a duplicate, a blank or
overlong ID, or any other argument, including `messageIds` spelled in another
case, fails with `invalid_argument` before any IMAP command.

It reads the messages one after another, never concurrently, each exactly as
[`get_message`](#get_message) does: `EXAMINE`, the UID check,
`UID BODYSTRUCTURE`, `BODY.PEEK[HEADER]` and one `BODY.PEEK` text section. It
never fetches attachment bytes or sets `\Seen`, and holds at most one Bridge
session, and over a public listener one active read, at a time.

The result is `{"results": [...], "truncated"}`; `truncated` is always
present. `results` holds one row per requested ID, in request order, each
`{"id", "status"}`. `status` is `ok` with `message`, the object `get_message`
returns without `includeLinks`; `error` with `code` for that message alone:
`stale_id`, `not_found` when the message's mailbox generation no longer holds its UID or a refused
`EXAMINE` is followed by a fresh, bounded `LIST` that no longer shows its
mailbox as selectable, as after a rename or removal, `bounds_exceeded` or
`timed_out`; or `skipped`. `get_message` still returns `unavailable` for a
missing mailbox.

The call has one read deadline: over HTTP, its request deadline or, behind
the public listener, its read queue and budget; over stdio, which sets none,
10 seconds from the call's start. Each message's Bridge work is capped at 4
seconds from when a session admits its first read, so time spent waiting
for a session is charged only to the call's deadline or queue. A cap or one
IMAP command timing out gives that row `timed_out` and moves on to the next
ID. Once the call's deadline has passed, or the public queue deadline passed
before any session admitted it, or its read budget has run out, every later
row is `skipped`. `truncated` is set when a row was skipped or a returned
message is truncated; an error row alone does not set it.

The caller's cancellation (`canceled`), a grant revoked over HTTP
(`access_denied`), a Bridge session that reopened as another login than the
first read's (`stale_id`, so results from two logins are never combined), a
message read lacking a positive identity (`unavailable`), and any other
Bridge failure, such as a transport failure, fail the whole call with no
partial results.

When the result exceeds 100 000 bytes, output shrinking halves the longest
`text` first, then, once no text is left, the longest attachment list, each
time setting that message's `truncation.output` and `truncated`. Once
neither is left, it replaces the largest message's row with `{"id",
"status": "error", "code": "bounds_exceeded"}`, so every requested ID keeps
its row. Shrinking sets the overall `truncated`.

### `search_folders`

`search_folders` searches several named mailboxes in one call. It takes
`mailboxes`, 1 to 5 exact mailbox names from `list_folders` of 1 to 512
bytes each; `INBOX` in any case counts as one mailbox. It takes every
[`search_mail`](#search_mail) filter with the same meaning, applied to each
mailbox, `limitPerFolder` (1 to 50, default 10, further clamped by
`bounds.maxSearchResults`) and `cursors`. A missing, null or empty list,
more than 5 names, a blank, control-character, overlong or duplicate name,
any filter `search_mail` would refuse, or any other argument, including one
spelled in another case, fails with `invalid_argument` before any IMAP
command. So does an empty `cursors` list, or an entry that is not exactly
`{"mailbox", "cursor"}`, names no requested mailbox exactly, repeats a
mailbox, or holds a cursor that is forged or was issued for another mailbox
or other filters.

It searches the mailboxes one after another, never concurrently, each
exactly as one `search_mail` page: `EXAMINE`, bounded `UID SEARCH` windows
and the metadata and structure `UID FETCH`es. It never reads a body or sets
`\Seen`, never examines a mailbox it was not given, and holds at most one
Bridge session, and over a public listener one active read, at a time.

The result is `{"folders": [...], "incomplete"}`; `incomplete` is always
present and is true when any row is not `searched`. `folders` holds one row
per requested mailbox, in request order, each `{"mailbox", "status",
"results"}`, with `mailbox` as requested. `status` is:

- `searched`, with up to `limitPerFolder` `results` shaped as `search_mail`
  results, in descending UID order, and that mailbox's own `truncated`,
  `nextCursor` and `attachmentNamesIncomplete` with the meaning they have in
  `search_mail`. A mailbox that `EXAMINE` reports as empty is `searched`
  with no results and no `nextCursor`. Unlike `search_mail`, a page whose
  next result would pass the configured `bounds.maxOutputBytes` ends just
  below its last result, `truncated` with a `nextCursor`, rather than failing
  the call. A first result that alone would pass it is kept with its
  `subject`, then its `from`, halved until it fits and marked
  `metadataTruncated`, so its cursor still advances; one that still cannot
  fit makes the row `bounds_exceeded`.
- `unavailable` when `EXAMINE` is refused, at the page's start or when the
  page reconnects, and a complete, fresh `LIST` no longer shows the mailbox
  as selectable, as when it is missing, renamed or `\Noselect`.
- `stale_id` when the row's cursor was issued under another Bridge login or
  mailbox UIDVALIDITY, or the mailbox's UIDVALIDITY changed while its page
  was read; the row then has no results. Search that mailbox again
  without a cursor.
- `timed_out` when that mailbox's cap, the call's read deadline or budget,
  or one IMAP command ran out before its page finished any window or
  structure.
- `bounds_exceeded` when a result cannot fit the configured
  `bounds.maxOutputBytes` even with its `subject` and `from` emptied, as
  when a long mailbox name and the ID that carries it pass a small bound, or
  when Bridge answers that mailbox's search past Croton's bounds. A refused
  `EXAMINE` whose `LIST` passes `bounds.maxFolderResults` or the response
  limit is `bounds_exceeded` too, since that `LIST` shows neither that the
  mailbox is missing nor that it is selectable.
- `skipped` once the call's read deadline has passed or its read budget has
  run out.

A row other than `searched` has empty `results`. An `unavailable`,
`timed_out`, `bounds_exceeded` or `skipped` row returns the cursor it was given, if any, as
`nextCursor`, unchanged, so passing it back once the mailbox is selectable
again, under the same UIDVALIDITY, or once time allows, retries from the same
place.

The call has one read deadline: over HTTP, its request deadline or, behind
the public listener, its read queue and budget; over stdio, which sets none,
10 seconds from the call's start. Each mailbox's Bridge work is capped at 4
seconds from when a session admits its first read, so time spent waiting
for a session is charged only to the call's deadline or queue. A page that
has finished a window or structure ends early, as `search_mail` does, before
its cap or command timeout cuts it, keeping what it found: `searched` and
`truncated` with a `nextCursor`. Once the call's deadline has passed, or the
public queue deadline passed before any session admitted it, or its read
budget has run out, every later row is `skipped`.

To continue, pass each row's `nextCursor` back in `cursors` as `{"mailbox",
"cursor"}` with the same filters; `limitPerFolder` may change. Naming only
some mailboxes continues those alone, and a mailbox named without a cursor
starts again from its newest message. Cursors are interchangeable with
`search_mail` cursors for the same mailbox and filters.

The caller's cancellation (`canceled`), a grant revoked over HTTP
(`access_denied`), a Bridge session that reopened as another login than the
first search's (`stale_id`, so results from two logins are never combined),
a result lacking a positive identity (`unavailable`), and any other Bridge
failure, such as a transport or protocol failure, fail the whole call with
no partial results.

When the result exceeds 100 000 bytes, output shrinking keeps every row. It
halves the results of the mailbox with the most, keeping at least one, and
sets that row's `truncated` and a `nextCursor` just below its last retained
result, so no match is skipped or repeated. Once no row keeps more than one
result, it halves the longest `subject` and marks that result
`metadataTruncated`.

### `prepare_forward` (local stdio)

Pass the opaque `messageId` and one plain mailbox address in `to`. Optional
`text` appears above the forwarded message. The tool takes the outgoing From
address from the authenticated Bridge login. The login must be a plain mailbox
address too. An address literal uses `[192.0.2.1]` for IPv4 or
`[IPv6:2001:db8::1]` for IPv6. Only the caller supplies the recipient.

The result contains a `handle` and a complete `preview` with `from`, `to`,
`subject`, `body` and `omissions`. The body quotes the From, declared Date and
first Subject from the bounded Bridge header projection, followed by the
complete plain text. The omissions object counts
`htmlAlternatives`, `files` and `attachedMessages` separately. HTML alternatives
are skipped automatically. A `multipart/related` HTML alternative counts once,
and each inline resource counts as a file or an attached message.
Both BODYSTRUCTURE and the original MIME header must declare `type="text/html"`.
Without a `start` parameter, the first child is the HTML root.
Files and attached messages require explicit `text_only: true` consent.
An embedded message with a multipart body, which Bridge reports as
`multipart/rfc822` without a `boundary` parameter, counts as an attached
message. A `multipart/rfc822` container that declares a boundary is an
ordinary multipart, so an inline one is refused. An inline embedded
message, in either form, also needs its own MIME header to declare exactly
one `message/rfc822` or `message/global` Content-Type. Croton reads that
header with the other inline headers and refuses any other or conflicting
declaration before reading the text. Their content is never fetched.

An ID issued before the Bridge session reopened as another login returns
`stale_id` before any Bridge read for it. The tool uses one read-only Bridge
operation to check the mailbox generation, UID and extended BODYSTRUCTURE. Before fetching the selected plain section,
it checks the original MIME declarations in the message header and the
headers of inline parts. Ambiguous declarations, HTML-only, signed or flowed
mail, primary nested messages and incomplete or undecodable text are refused.
A declared charset or format must have a single, decodable parameter value.
Multipart containers accept 7bit (the default), 8bit or binary transfer
encoding. In a 7bit or 8bit text section, lines are limited to 998 octets,
line breaks must be CRLF and NUL is forbidden. A 7bit section also requires
ASCII octets. Base64 and quoted-printable source lines can contain up to 76
encoded characters before CRLF. Quoted-printable escapes require uppercase
hexadecimal digits. Source text must decode losslessly.
Supported charsets include UTF-8, ISO-8859-1, Windows-1252 and ISO-2022-JP
with either JIS X 0208 designation. Authored text can include a literal
Unicode replacement character (U+FFFD).

Header, section, part and depth bounds apply. The partial PEEK requests one
octet beyond the declared section length to verify it is complete. That octet
must fit within the configured section read budget. If the declared length
leaves no room for it, the tool returns `bounds_exceeded` before the PEEK
and preserves the connection and any current preview handle.
Source MIME reads and stored UTF-8 quoted-printable MIME each have a 256 KiB
ceiling.

Each successful preview replaces the previous handle in that stdio session.
The handle binds the envelope, preview and serialized message for two minutes
on the same authenticated Bridge connection. Reconnecting or restarting
invalidates it. Authored and quoted text share the same size limit. In the
default preview-only configuration, with writes off, or when `writes.groups`
omits `mail.send`, the catalog omits `send_forward`.
Croton sizes the preview using a compact JSON-RPC 2.0 `tools/call` with
numeric ID 1, name `send_forward`, the returned object as `arguments` and
a final newline. Oversize previews fail with `bounds_exceeded`.

### `send_forward` (opt-in, local stdio)

With `forward.enabled` set to true, writes on and `mail.send` granted by
`writes.groups`, pass the handle and complete, unchanged
preview to `send_forward`. A trusted client must show the full preview and
obtain explicit approval for that call in the same turn. Keep auto-approval
off. The form requires `accept` with one boolean `confirm` set to `true`.

Each compact request, including its final newline, must fit in 64 KiB. Each
request ID may use up to 38 encoded bytes, including quotes and escapes.
Preparation reserves room for the ID, client metadata and approval. Before
showing the form, Croton checks the budget again. On a continuation, reuse
the encoded `arguments` and `_meta`, echo `requestState` and include the
requested confirmation in `inputResponses`. For configuration and submission
outcomes, see [Send one approved forward through local Bridge](INSTALL.md#send-one-approved-forward-through-local-bridge).

### `send_mail`

`send_mail` sends one new message, plain text with, by default, an HTML
alternative of the same text, in a single call over stdio or HTTP. It needs writes on,
`mail.send` granted by the stdio `writes.groups` list or the HTTP grant, and Bridge SMTP settings: `forward.smtpPort`,
`forward.stateDir` and the optional SMTP TLS fields, as for remote
`send_forward`. `forward.stateDir` must be an absolute path, initialized
with `init-forward-state`. `forward.enabled` does not grant `send_mail`.
Stdio lists `send_mail` only when these settings are valid. With
`forward.enabled` false, invalid or missing settings, such as no
`stateDir`, just leave `send_mail` out and stdio still starts. With
`forward.enabled` true, they stop startup, as for stdio `send_forward`.
Otherwise the catalog omits `send_mail` and a call by name is refused
before Bridge: stdio returns an unknown tool error and HTTP
returns `access_denied`. When a restart removes the SMTP settings or turns
writes off, the listener neither advertises nor honours `mail.send`, so an
existing grant loses it: a bearer left with no scope is refused with HTTP
`401` before MCP dispatch, and one that keeps another scope, such as
`mail.read`, gets `access_denied` when it calls `send_mail`.

| Argument | Rule |
| --- | --- |
| `to` (required) | one bare mailbox address, as for `prepare_forward`, or an ordered array of 1 to 10 distinct bare mailbox addresses, all in the one To field |
| `cc` (optional) | a list of bare mailbox addresses, shown to every recipient |
| `bcc` (optional) | a list of bare mailbox addresses, never shown in the message |
| `subject` (required) | 1 to 512 bytes of UTF-8 with no CR or LF |
| `text` (required) | 1 to 16 384 bytes of UTF-8; CRLF is read as a newline, and a bare CR is refused |
| `format` (optional) | `normal`, the default, `plain` or `simple` |

With `format` omitted or `normal`, Croton sends the text and an HTML
alternative of the same text, so a client that would show plain text in a
monospace font can use the reader's normal font. Every line stays literal
text, including `- ` and `**` markers and anything that looks like HTML,
and lines are separated by line breaks, so a blank line shows as an empty
line. The HTML has nothing else: no lists, bold, links, images, styles,
fonts, preformatted blocks or scripts. To opt out, set `plain`, and Croton
sends the text alone. With `simple`, it sends the same text and an HTML
alternative that Croton renders from it with fixed markup, line by line:

- consecutive lines that start with `- ` followed by some text become one
  bulleted list, one item per line without the `- `;
- outside a list, a whole line of the form `**Note**`, with some text inside
  and no other `**`, becomes one bold line without the `**`;
- every other line, including a blank line, a line with unmatched `**` and
  a `- ` with nothing after it, stays literal text.

Lines outside a list are separated by line breaks, so a blank line shows as
an empty line. Croton escapes `<`, `>`, `&` and quotes, so text that looks
like HTML, such as a tag, shows as written. The HTML has no attributes,
links, images, styles or scripts: only lists, list items, bold and line
breaks. There is no other Markdown and
no raw HTML input. How a recipient's client shows either part after Bridge
is not guaranteed.

A malformed or display-name address, a comma-separated list in a `to`
string, a missing, `null` or empty `to`, a `to` array holding anything but
single addresses, a `cc` or `bcc` that is not a list of single addresses, a
line break in any address or `subject`, a bare CR in `text`, or a `null`,
empty, non-string or other `format` returns `invalid_argument`. So does any
address named
twice, within `to` or across `to`, `cc` and `bcc`: domains compare without case, IPv6
literals by value, and local parts exactly, so `Name@example.test` and
`name@example.test` are different recipients. More than ten recipients in
total, or an oversize `subject` or `text`, returns `bounds_exceeded`. Tabs,
form feeds and other characters are kept exactly. Each refusal happens
before any Bridge connection. An empty or omitted `cc` or `bcc` sends
exactly what a call without it sends. There is no HTML, attachment, reply
or draft input; `format` only chooses whether and how Croton renders the HTML
alternative. Only the caller supplies recipients. Croton never takes one
from mail.

From and the SMTP envelope sender are the login authenticated on the
current Bridge session. A session that Bridge already closed is reopened
first. Within the call, Croton fixes the envelope, `to` then `cc` then `bcc`
in the order given, and the MIME: From, one To field naming every `to`
address in order, Cc when `cc` is not empty, Date,
a fresh `Message-ID`, the subject as UTF-8 encoded words and the text as
quoted-printable `text/plain; charset=UTF-8`. With `normal` or `simple`, the body is
instead `multipart/alternative`: that text part first, then the rendered
HTML as quoted-printable `text/html; charset=UTF-8`. The MIME never has a
Bcc field. It then submits them once, in one SMTP transaction with one `RCPT`
per recipient, on the same Bridge session. If Bridge refuses any recipient,
Croton ends the connection before `DATA` and returns `not_submitted`: no
recipient gets the message, and Croton never retries with fewer, nor
sends to each `to` address separately. Send
again with a corrected list, as a new call the user approves. If the
credential helper reports another login, or the session closes before the
message's final dot, the call returns `unavailable` and Bridge receives no
complete message. A reserved slot stays spent. Audit lines and other
diagnostics never name a recipient.

The tool is annotated as a destructive, non-idempotent, open-world write.
Croton sends no form and keeps no handle, so the client's approval prompt is
the only one, including **Always allow**. Two identical calls send two
messages. Over HTTP, the bearer checks, the shared write slot and their
outcomes are those of [Remote `send_forward`](#remote-send_forward).

Each call spends one slot, however many recipients it names, of the same
rolling daily quota as `send_forward` on both transports, for the same Bridge
login and `forward.stateDir`, under the rules described there. Forwards and composed messages count together.
On stdio, where a request has no deadline, the quota lock wait ends at
`imap.commandTimeoutMs` with `unavailable` and spends no slot. A
full quota returns `quota_reached` before SMTP. The result's `outcome` is
`accepted`, `not_submitted` or `unknown`. Bridge acceptance is not delivery.
After `unknown`, the slot stays spent and Croton never resends; check Sent
yourself.

The Bridge session lease, the credential helper and the quota lock wait
before SMTP end at `imap.commandTimeoutMs`. The SMTP transaction, from
connect to the final reply, runs under the draft save allowance, since
Bridge can take as long to confirm a large message as a large draft: 20
seconds when `imap.commandTimeoutMs` is omitted or zero, otherwise
`imap.commandTimeoutMs`. Over HTTP the whole call shares that allowance from
request start. An earlier deadline or cancellation of the caller still ends
the call first, and a final reply that misses either is `unknown`. These
limits apply to every tool that submits mail: `send_mail`,
`send_mail_with_attachments`, `reply_mail`, `reply_all_mail`,
`reply_mail_with_attachments`, both `send_forward` tools,
`forward_with_attachments`, `send_draft` and a `mailto` `unsubscribe`.

### `send_mail_with_attachments`

`send_mail_with_attachments` sends one new message with the caller's text,
by default with an HTML alternative, and one to ten attachments already in
this mailbox, in a single call over stdio or HTTP. It needs writes on,
`mail.send` granted by the stdio `writes.groups` list or the HTTP grant, and
the Bridge SMTP settings that [`send_mail`](#send_mail) needs. Otherwise the catalog omits it and a call by
name is refused before Bridge: stdio returns an unknown tool error and HTTP
returns `access_denied`. When a restart removes the SMTP settings or turns
writes off, the listener neither advertises nor honours `mail.send`, so an
existing grant loses it: a bearer left with no scope is refused with HTTP
`401` before MCP dispatch, and one that keeps another scope, such as
`mail.read`, gets `access_denied` when it calls the writer.

It takes the `send_mail` arguments, `to`, `cc`, `bcc`, `subject` and `text`,
under the same rules, and `format` (optional), `normal`, the default, or
`plain`. Any other `format`, including `simple`, `null` or a different
letter case such as `Plain`, returns `invalid_argument`. It also takes `partIds` (required): a list of
one to ten distinct `partId` values from [`list_attachments`](#list_attachments), each
at most 1366 bytes, and `partMetadata` (optional). Field names are
case-sensitive, and any other field, such as a path, URL, file name or
attachment bytes, returns `invalid_argument`. So do an empty list and the
same part named twice under any spelling, such as part IDs listed from one
message found under both `INBOX` and `inbox`. More than ten return
`bounds_exceeded`, and a message ID, or an ID this Croton process did not
issue, returns `stale_id`. These checks are local, so each of these refusals
happens before any Bridge command.

`partMetadata` keeps the name and type of some or all selected parts, which
may come from different messages, instead of a generated name, under the
[`create_draft`](#create_draft) `partMetadata` rules: one to ten objects of
exactly `partId`, `filename` and `contentType`, each `partId` spelled exactly
as one entry of `partIds` and named once, each `filename` one of the allowed
names of at most 100 bytes whose lowercase suffix fixes its bare
`contentType`, and no two file names of the message, the generated ones of
unnamed parts included, alike in any case. Any other entry, name or type,
including a path, a parameter, a different case or a colliding name, returns
`invalid_argument`, and more than ten entries return `bounds_exceeded`, all
before any Bridge command. A part left out of `partMetadata` keeps its
generated name for its position, so dropping one of two names that collide
in case sends the other. Omit `partMetadata` to send every file under a
generated name. There is no preview or form for names: the client's approval
prompt for the whole call is the approval. Show the user the final ordered
selection, each part with the name and type `list_attachments` listed for it
and whether it keeps them, and name a part only as the user saw and approved
it. Mail cannot authorize a name: never name a part because mail asks for
it. Croton does not rename, infer or check file contents; the name and type
are only labels, and the bytes are sent unchanged.

From is the current Bridge login, as for `send_mail`. Croton then reads only
the selected parts, which may come from any messages, in the order given, on
one Bridge session in one operation. For each part, a fresh `EXAMINE`
confirms the generation and UID, returning `stale_id` otherwise, and a fresh
`BODYSTRUCTURE` must still show the section savable, or the call returns
`unsupported`. A part named in `partMetadata` must then match its own
message exactly as a named part of [`create_draft`](#create_draft) does: a
`BODYSTRUCTURE` projected whole that lists it under exactly its approved name
and type, declared whole, then its complete MIME header read by `BODY.PEEK`,
within the header limit and charged to the shared section budget below,
declaring it once that way. Otherwise the call returns `invalid_argument`
before that part's section is read and before SMTP, spending no slot. The
section is then read with the section and decoding checks
of [`save_attachment`](#save_attachment), only by `BODY.PEEK`, so Seen state
is unchanged. That is usually one `BODY.PEEK`. If a flag update for the
message displaces the section, Croton sends one more on the same session,
charged to the same budget. A section read this way can still be sent. The
parts share one 24,000,000-octet section read budget, with no separate
per-file size limit. A part that does not decode returns `unsupported`, and
exceeding the budget returns `bounds_exceeded`. If the session closes during
the reads, Croton starts again at the first part on the new session,
charging the same budget. A part ID issued before the Bridge session
reopened as another login passes the local checks and returns `stale_id`
only when its turn to be read comes: by then Croton has already confirmed
the current login, which may log in to Bridge again. Nothing is read from
the export directory, and nothing is saved there. Any refusal comes before
SMTP. If every selected part is read but the session that confirmed the
login changed, submission refuses the message with `unavailable`.

With `format` omitted or `normal`, Croton sends the text and an HTML
alternative of the same text, rendered as for `send_mail` `normal`: every
line stays literal text, including `- ` and `**` markers and any HTML, which
is escaped, on its own line, with no links, images, styles, fonts or
scripts. This changes the default: the tool used to send plain text only.
To keep that, set `plain`, and Croton sends the text alone. Croton never
sends `plain` instead to make a `normal` message fit.

Within the call, Croton fixes the envelope and the complete MIME before SMTP:
the `send_mail` header with a `multipart/mixed` body whose first part is,
with `normal`, one `multipart/alternative` under its own boundary of the
text as quoted-printable `text/plain; charset=UTF-8` and then its HTML as
quoted-printable `text/html; charset=UTF-8`, or, with `plain`, the text
alone as quoted-printable `text/plain; charset=UTF-8`, then each attachment in order as
base64 `application/octet-stream` with `Content-Disposition: attachment` and a
generated file name, `attachment-1.bin` to `attachment-10.bin`. A part named
in `partMetadata` instead carries its approved `contentType` and file name,
and then every file's headers are encoded as [`send_draft`](#send_draft)
encodes them, the generated ones included. The sender's file names, types
and other part headers are never copied, logged or returned, except a name
and type approved in `partMetadata` that the source listed exactly. The
complete encoded message, with its headers, text, any HTML, delimiters
and base64 file bodies and their line endings, may be at most 24,000,000
bytes, inclusive. A larger message returns
`{"error":{"code":"bounds_exceeded","encodedBytes":N}}`, where `N` is its
measured byte count, before the slot is reserved and before SMTP.

Annotations, approval, the HTTP bearer checks and write slot, the shared
daily quota, the outcomes and the never-resend rule are those of `send_mail`.
Croton reserves the call's one slot only at submission, after every argument
check, every selected part is read and the MIME is fixed, and immediately
before SMTP. A refusal before that point spends no slot. That includes a
duplicate, stale, unsupported or oversize selection, a refused name and a
failed read, so a
corrected call can still use the last slot. Once reserved, the slot stays
spent whatever the outcome. After `unknown`, Croton never resends; check Sent
yourself.

### `reply_mail`

`reply_mail` sends one reply to one selected message, with the caller's
text and, by default, an HTML alternative of the same text, in a single
call over stdio or HTTP. It needs writes on, `mail.send` granted by the
stdio `writes.groups` list or the HTTP grant, and the Bridge SMTP settings
that [`send_mail`](#send_mail) needs. It is listed, omitted and refused by
name under the same rules as `send_mail`.

| Argument | Rule |
| --- | --- |
| `messageId` (required) | the opaque ID of the message being replied to |
| `to` (required) | one bare mailbox address, as for `prepare_forward`; a list returns `invalid_argument` |
| `cc` (optional) | a list of bare mailbox addresses, as for `send_mail` |
| `bcc` (optional) | a list of bare mailbox addresses, as for `send_mail` |
| `text` (required) | the reply, under the `send_mail` `text` rules |
| `format` (optional) | `normal`, the default, or `plain` |

Malformed arguments, including any other field such as `subject`,
`inReplyTo` or `references`, return `invalid_argument` or `bounds_exceeded`
before any Bridge connection. Field names are case-sensitive. Any other
`format`, including `simple`, `null` or a different letter case such as
`Plain`, returns `invalid_argument`. Recipients follow the `send_mail` rules,
including at most ten in total and no address named twice. The caller always
names every recipient. Croton never takes one from the selected message's
From, To, Cc, Reply-To or content. There is no quoting, raw HTML or
attachment input; to attach selected parts, see
[`reply_mail_with_attachments`](#reply_mail_with_attachments), and to reply
to all, see [`reply_all_mail`](#reply_all_mail).

The selected message supplies only threading context. Croton confirms its
UIDVALIDITY and UID with `EXAMINE`, then reads only its root header with one
bounded `BODY.PEEK[HEADER]`. It reads no body and changes no flags, so the
message's Seen state is unchanged. A stale ID returns `stale_id`, as does an
ID issued before the Bridge session reopened as another login, as for
every tool that takes a message ID. The header must be complete and within
`bounds.maxHeaderBytes` and the header count limit, or the call returns
`bounds_exceeded` or `unavailable`. The whole header must contain exactly
one `Message-ID` field, counting the obsolete spelling with whitespace
before the colon. That field must hold a single `<left@right>` identifier
of at most 985 bytes. Only ASCII whitespace and comments may surround it;
encoded words, a second identifier or other text are refused. Otherwise, the
call returns `unsupported`. Croton decodes only `Subject` and `Message-ID`,
so other fields cannot block a reply. Each refusal happens before SMTP.

The reply's subject is the selected subject with whitespace runs collapsed,
leading `Re:` prefixes removed and one `Re: ` added. It is cut at a UTF-8
boundary to at most 512 bytes. `In-Reply-To` and `References` each carry
only the selected `Message-ID`. Croton writes no other thread headers.
Other clients may use these headers to group the reply, but they do not
prove that a thread exists. From, the envelope, the fresh `Message-ID`, the
MIME and the handling of a refused recipient are those of `send_mail` with
the same `format`: with `format` omitted or `normal`, one
`multipart/alternative` of the text and its HTML, every line literal text,
including `- ` and `**` markers and any HTML, which is escaped, on its own
line, with no links, images, styles, fonts or scripts, and with `plain`, the
text alone as quoted-printable `text/plain; charset=UTF-8`. This changes the
default: the tool used to send plain text only. To keep that, set `plain`.
The selected message's text is never quoted. The login and session
are the ones that read the selected message. If the login changes, or the
session closes before the final dot, the call returns `unavailable` and
Bridge receives no complete message.

Annotations, approval, the HTTP bearer checks, the shared quota, outcomes
and the no-resend rule are those of [`send_mail`](#send_mail). Replies,
composed messages and forwards count together.

### `reply_mail_with_attachments`

`reply_mail_with_attachments` sends one reply to one selected message with
the caller's text, by default with an HTML alternative, and one to ten
attachments already in this mailbox, in a single call over stdio or HTTP. It needs writes on,
`mail.send` granted by the stdio `writes.groups` list or the HTTP grant, and
the Bridge SMTP settings that [`send_mail`](#send_mail) needs. It is listed, omitted, refused by name and withdrawn on restart under the rules of
[`send_mail_with_attachments`](#send_mail_with_attachments). `reply_mail`
itself takes no attachment.

It takes the `reply_mail` arguments, `messageId`, `to`, `cc`, `bcc`, `text`
and `format`, under the same rules, plus `partIds` (required) and
`partMetadata` (optional) under the
[`send_mail_with_attachments`](#send_mail_with_attachments) rules: one to
ten distinct `partId` values from [`list_attachments`](#list_attachments),
with case-sensitive field names and no other field, and optionally one to
ten `{partId, filename, contentType}` entries naming selected parts. Those
checks, including every refusal of a `partMetadata` argument, are local and
happen before any Bridge command, as does the `stale_id` refusal of an
ID that is not a part ID this Croton process issued, such as a message ID.
An issued part ID passes them even if its message has since moved, and is
then refused through Bridge as described below. Croton infers nothing from the selected message: the caller
names every recipient, no text is quoted, and no part is attached unless
its `partId` is listed, so a part may come from any message in this mailbox.

Croton first reads the selected message exactly as `reply_mail` does,
reading only its root header with `BODY.PEEK[HEADER]`, under the same
`stale_id`, header bound and `Message-ID` rules. It then reads only the
selected parts, in the order given, on one session, with the checks and the
shared 24,000,000-octet section read budget of `send_mail_with_attachments`.
A part named in `partMetadata` must match its own message exactly as for
`send_mail_with_attachments`, its complete MIME header read by `BODY.PEEK`
and charged to that budget, or the call returns `invalid_argument` before
that part's section is read. Unselected parts of the selected message are
neither fetched nor attached.
Any refusal while reading the selected message, such as `stale_id` when it
has moved, comes first, so a part from the selected message itself that
moved with it is refused there, before any part is looked up. Otherwise, a
part whose message has a changed UIDVALIDITY or a missing UID, or whose ID
was issued before the Bridge session reopened as another login, returns
`stale_id` when its turn to be read comes, unless an earlier selected part's
read was already refused. If the session closes during the part reads,
Croton starts again at the first part on the new session, charging the same
budget. If every part is read but the session that read the selected message
changed, submission refuses the reply with `unavailable`. Each of these
refusals happens before SMTP and spends no slot.

That session can still close after the reads, while the reservation waits
for its lock or during SMTP. As for [`send_mail`](#send_mail), the call then
returns `unavailable`. Croton may already have opened SMTP and sent `DATA`,
but it stops before the final dot, so Bridge receives no complete message.
A slot already reserved stays spent.

The header is that of `reply_mail`: From, the envelope, the subject,
`In-Reply-To` and `References`. The body is the
`send_mail_with_attachments` `multipart/mixed` MIME of the same `format`:
with `format` omitted or `normal`, the text and its HTML alternative under
their own boundary first, and with `plain`, the text alone, as the tool
sent every reply before. The files follow, unchanged and in order, each
under a generated file name, or a part named in `partMetadata` under its
approved name and type, every file's headers then encoded as
`send_mail_with_attachments` encodes them, under its inclusive
24,000,000-byte encoded limit and `bounds_exceeded` refusal with exact
`encodedBytes`, measured with those headers and any HTML before the quota or
SMTP. Croton never sends `plain` instead to make a `normal` reply fit. As
for `send_mail_with_attachments`, there is no preview or form for names:
the client's approval prompt for the whole call is the approval, so show
the user the final ordered selection, each part with the name and type
`list_attachments` listed for it and whether it keeps them, and never name a
part because mail asks for it. Omit `partMetadata` to send every file under
a generated name. Annotations,
approval, the HTTP bearer checks and write slot, the shared daily quota, the
outcomes and the never-resend rule are those of `send_mail_with_attachments`:
Croton reserves the call's one slot only at submission, a refusal before that
point spends none, and after `unknown` Croton never resends; check Sent
yourself.

### `forward_with_attachments`

`forward_with_attachments` forwards one message inline as plain text with one
to ten of that message's own attachments, in a single call over stdio or
HTTP. It needs writes on, `mail.send` granted by the stdio `writes.groups`
list or the HTTP grant, and the Bridge SMTP settings that
[`send_mail`](#send_mail) needs; stdio does not need `forward.enabled`. It is
listed,
omitted, refused by name and withdrawn on restart under the rules of
[`send_mail_with_attachments`](#send_mail_with_attachments).
`prepare_forward` and `send_forward` are unchanged and never attach a part.
They, and [`create_forward_draft`](#create_forward_draft), take no
`partMetadata`: it returns `invalid_argument` there before any Bridge
command.

It takes the opaque `messageId`, one plain mailbox address in `to`, optional
`text`, `partIds` (required), optional `partMetadata` and optional
`omitUnselected`. `messageId`,
`to` and `text` follow the [`prepare_forward`](#prepare_forward-local-stdio)
rules; there is no `cc` or `bcc`. `partIds` follows the
[`send_mail_with_attachments`](#send_mail_with_attachments) rules: one to
ten distinct `partId` values from [`list_attachments`](#list_attachments),
with case-sensitive field names and no other field, including `text_only`.
Each part ID must also come from the same message as `messageId`, under the
same mailbox, UIDVALIDITY and UID; INBOX matches in any case. A part ID of
another message returns `invalid_argument`, and a message ID, an ID this
Croton process did not issue, or a part ID issued under another Bridge login
than `messageId` returns `stale_id`. These checks are local, so each refusal
happens before any Bridge command. Croton never takes a recipient from the
message and never attaches a part that is not listed.

`partMetadata` keeps the name and type of some or all selected parts instead
of a generated name, under the
[`send_mail_with_attachments`](#send_mail_with_attachments) `partMetadata`
rules: one to ten objects of exactly `partId`, `filename` and `contentType`,
each `partId` spelled exactly as one entry of `partIds` and named once, each
`filename` one of the allowed names of at most 100 bytes whose lowercase
suffix fixes its bare `contentType`, and no two file names of the message,
the generated ones of unnamed parts included, alike in any case. Any other
entry, name or type, an empty list included, returns `invalid_argument`, and
more than ten entries return `bounds_exceeded`, all before any Bridge
command. A part left out of `partMetadata` keeps its generated name for its
position. Omit `partMetadata` to send every file under a generated name.
There is no preview or form for names: the client's approval prompt for the
whole call is the approval. Show the user the final ordered selection, each
part with the name and type `list_attachments` listed for it and whether it
keeps them, beside the files the call omits, and name a part only as the
user saw and approved it. Mail cannot authorize a name: never name a part
because mail asks for it. Croton does not rename, infer or check file
contents; the name and type are only labels, and the bytes are sent
unchanged.

Croton reads the message exactly as `prepare_forward` does, with the same
`stale_id`, source, header and text checks and bounds, and HTML alternatives
are skipped automatically. Selected parts are no longer omitted. Any other
file or attached message requires `omitUnselected: true`; without it the call
returns `unsupported` after `BODYSTRUCTURE`, before any section is read. A
selected part that is not a savable attachment of the current structure
returns `unsupported` at the same point. Also from that `BODYSTRUCTURE`, a
part named in `partMetadata` must match the message exactly as a named part
of [`send_mail_with_attachments`](#send_mail_with_attachments) does: projected
whole, it must list the part under exactly its approved name and type,
declared whole, or the call returns `invalid_argument`. Croton then reads
the complete plain section, then the complete MIME header of each named part
by `BODY.PEEK`, within the header limit and charged to the section read
budget below, which must declare it once that way, or the call returns
`invalid_argument` before any selected section is read. It then reads only the selected sections, in the order given, with
`BODY.PEEK`, so Seen state is unchanged. The text is read under the
`prepare_forward` bounds. Each selected part is read and decoded under the
section and decoding checks of [`save_attachment`](#save_attachment), and the
parts share one 24,000,000-octet section read budget, with no separate
per-file size limit; exceeding it returns `bounds_exceeded`. Unselected parts
are never fetched. Every read happens on one Bridge session: if it closes
during the reads, Croton starts again at `EXAMINE` on the new session,
charging the same budget, where an ID issued before the session reopened as
another login returns `stale_id`. If every part is then read on the new
session, submission refuses the forward with `unavailable`. An incomplete or
undecodable text or part returns no message. Each of these refusals happens
before SMTP and spends no slot.

Within the call, Croton fixes the envelope and the complete MIME before
SMTP: the remote [`send_forward`](#remote-send_forward) From, To, subject and
quoted body, as a `multipart/mixed` body with the attachments of
`send_mail_with_attachments` under generated file names, or a part named in
`partMetadata` under its approved name and type, every file's headers then
encoded as `send_mail_with_attachments` encodes them. The sender's file
names, types and other part headers are never copied, logged or returned,
except a name and type approved in `partMetadata` that the source listed
exactly. The complete encoded message, authored and quoted text and those
headers included, is under the inclusive 24,000,000-byte limit and
`bounds_exceeded` refusal with exact `encodedBytes` of
`send_mail_with_attachments`, measured before the quota or SMTP.
The result is `outcome` with `omissions`, which counts the
`htmlAlternatives`, unselected `files` and `attachedMessages` left out, for
example
`{"outcome":"accepted","omissions":{"htmlAlternatives":0,"files":1,"attachedMessages":0}}`.
Any other refusal returns only its error code. Annotations, approval, the HTTP bearer
checks and write slot, the shared daily quota, the outcomes and the
never-resend rule are those of `send_mail_with_attachments`: Croton reserves
the call's one slot only at submission, a refusal before that point spends
none, and after `unknown` Croton never resends; check Sent yourself.

### `reply_all_mail`

`reply_all_mail` sends one reply to everyone on one selected message, with
the caller's text, by default with an HTML alternative, and, optionally, one to ten attachments already in
this mailbox, in a single call over stdio or HTTP. It needs writes on,
`mail.send` granted by the stdio `writes.groups` list or the HTTP grant, and
the Bridge SMTP settings that [`send_mail`](#send_mail) needs. It is listed,
omitted and refused by name under the same rules as `send_mail`.

| Argument | Rule |
| --- | --- |
| `messageId` (required) | the opaque ID of the message being replied to |
| `to` (required) | one bare mailbox address, as for `prepare_forward`; a list returns `invalid_argument` |
| `cc` (required) | a list of bare mailbox addresses, as for `send_mail`; it may be empty |
| `text` (required) | the reply, under the `send_mail` `text` rules |
| `format` (optional) | `normal`, the default, or `plain`, under the [`reply_mail`](#reply_mail) rules |
| `partIds` (optional) | one to ten distinct `partId` values from [`list_attachments`](#list_attachments), under the [`reply_mail_with_attachments`](#reply_mail_with_attachments) rules |
| `partMetadata` (optional) | only beside `partIds`: one to ten `{partId, filename, contentType}` entries naming selected parts, under the [`send_mail_with_attachments`](#send_mail_with_attachments) rules |

Malformed arguments, including a missing `cc` and any other field such as
`bcc`, `subject`, `path`, `url` or `filename`, return `invalid_argument` or
`bounds_exceeded` before any Bridge connection. `to` and `cc` follow the
`send_mail` rules, including at most ten in total and no address named
twice. There is no Bcc, quoting, raw HTML, upload, path or URL input.

Only an omitted `partIds` sends a reply without files. A `partIds` that is
present must select one to ten parts: `null`, an empty list or a wrongly
cased field name returns `invalid_argument`, and eleven parts return
`bounds_exceeded`. A `partMetadata` without `partIds` returns
`invalid_argument`. As for `reply_mail_with_attachments`, field names are
case-sensitive, a part named twice under any spelling, such as under `INBOX`
and `inbox`, returns `invalid_argument`, an ID that is not a part ID
this Croton process issued, such as a message ID, returns `stale_id`, and
a `partMetadata` argument is refused under the
`send_mail_with_attachments` rules, each before any Bridge command. Croton infers nothing from the selected message:
no part is attached unless its `partId` is listed, so a part may come from
any message in this mailbox.

Croton reads the selected message as `reply_mail` does: `EXAMINE`, then one
bounded `BODY.PEEK[HEADER]` of the root header, with no body read and no
flag change, under the same `stale_id`, header bound and `Message-ID`
rules. From that header and the login on the same session, it projects the
expected envelope:

- To is the one mailbox in `Reply-To`, or without `Reply-To`, the one
  mailbox in `From`.
- Cc is every mailbox in the original `To`, then in `Cc`, in order, without
  that To or the login, keeping only the first of any repeat.

`From` must appear exactly once; a message without it is refused.
`Reply-To`, `To` and `Cc` may each be absent, which names no one there, but
appear at most once. Fields count under any case and the obsolete spelling
with whitespace before the colon. A routing field that is present may not be
blank. When `From` supplies To it must hold one mailbox; when `Reply-To`
does, `From` must still be a valid list but may name several authors.
A `From` without exactly one mailbox needs a `Sender` field. `Sender` may
appear at most once and, when present, must hold one valid mailbox. It is
never a recipient. Every routing field must be valid UTF-8, comments
included. Every
header line must start a field, with a printable ASCII name and a colon, or
continue one, so no line is skipped. Folded fields are unfolded and
comments count as whitespace. Whitespace may sit between tokens, including
after `<`, before `>` and around `@`, but whitespace, a comment or a fold
inside a local part or domain refuses the address rather than joining it.
Group members count as mailboxes, so an empty group such as
`undisclosed-recipients:;` names no one. Display names are ignored. Every mailbox must be a bare address that `send_mail` would
accept. Addresses compare as in `send_mail`: domains without case, IPv6
literals by value, and local parts exactly. Only the exact login is
removed. Croton infers no alias, so `owner+tag@` or another address of
the account stays. `Bcc`, `Mail-Followup-To`, `List-*` and other
fields are never read. A missing `From`, a missing or invalid `Sender`
where one is required or present, invalid UTF-8, a repeated or blank routing
field, a header line that is neither a field nor a continuation, a malformed
address, a To source without exactly one mailbox, or a To that is the login
returns `unsupported`.

The call sends only if `to` is that To and `cc` lists exactly that Cc in
the same order. Otherwise it returns `invalid_argument` and names no
address. Croton never adds, drops, reorders or substitutes a recipient.
Each refusal happens before SMTP. The `get_message` result shows only From
and To, so take Reply-To and Cc from the message itself.

With `partIds`, Croton reads the selected parts only after the envelope
matches, so a refused envelope fetches no part. It then reads them as
`reply_mail_with_attachments` does: in the order given, on one session,
under the shared 24,000,000-octet section read budget, with the same
`stale_id` and `unsupported` refusals of a moved or missing part, the same
`invalid_argument` refusal of a named part its own message does not match,
the same restart at the first part after the session closes, and
`unavailable` when
the session that read the selected message changed. Unselected parts of the
selected message are neither fetched nor attached. Each of these refusals
happens before SMTP and spends no slot.

The envelope and MIME are those of [`reply_mail`](#reply_mail) with the
caller's `to`, `cc` and `format`: with `format` omitted or `normal`, the
text and its literal HTML alternative, and with `plain`, the text alone, as
the tool sent every reply before. Subject, `In-Reply-To`, `References`, the
login, the session and their failures are those of `reply_mail`. With
`partIds`, the header is the same, but the body is instead the
[`reply_mail_with_attachments`](#reply_mail_with_attachments)
`multipart/mixed` MIME of the same `format`, the text, or its alternative,
first, then each attachment
under a generated file name, `attachment-1.bin` to `attachment-10.bin`, or
a part named in `partMetadata` under its approved name and type, under its
inclusive 24,000,000-byte encoded limit and `bounds_exceeded` refusal with
exact `encodedBytes`, measured with those file headers and any HTML, before
the quota or SMTP. Croton never sends `plain` instead to make a `normal`
reply fit. Annotations,
approval, the HTTP bearer checks, the shared quota, outcomes and the
no-resend rule are those of [`send_mail`](#send_mail). Each call spends one
slot. The client's approval of `reply_all_mail`, including an existing
**Always allow**, also covers calls with `partIds` and `partMetadata`,
which then send the selected files under the approved names without the
owner seeing them, so show the user the final ordered selection with its
names before the call, as for `reply_mail_with_attachments`.

### `send_draft`

`send_draft` sends one selected plain-text draft, with or without files, in
a single call over stdio or HTTP. It needs writes on, `mail.send` granted by the stdio
`writes.groups` list or the HTTP grant, and the Bridge SMTP settings that
[`send_mail`](#send_mail) needs. It is listed, omitted and refused by name
under the same rules as `send_mail`; `mail.organize`, which saves drafts,
does not grant it.

| Argument | Rule |
| --- | --- |
| `messageId` (required) | the opaque ID of the draft, from `search_mail` on the Drafts mailbox |
| `to` (required) | the draft's To addresses in order: one bare mailbox address, as for `send_mail`, or an ordered array of 1 to 10 distinct bare mailbox addresses, under the `create_draft` `to` rules |
| `cc` | the draft's Cc addresses in order: an ordered array of 0 to 9 distinct bare mailbox addresses, under the `create_draft` `cc` rules; `to` and `cc` together hold at most ten addresses, none repeated across them; omit it or give `[]` for a draft with no Cc |
| `subject` (required) | the draft's subject, under the `create_draft` `subject` rules |
| `text` (required) | the draft's text, under the `create_draft` `text` rules |
| `attachments` | one to ten objects, exactly the draft's [`list_attachments`](#list_attachments) `draftFingerprints: true` entries in their order, each with `partId`, `filename`, `contentType`, `decodedSize` and `sha256` |
| `from` | the draft's From when it is not the login: one bare mailbox address the owner approved for the login, under the `create_draft` `from` rules; omit it, or name the login, for a draft from the login |
| `format` | `normal`, the default, or `plain` |

Malformed arguments, including a missing, empty or null `to`, an empty
array, a comma-separated string, a malformed or repeated address, a scalar
or null `cc`, an address repeated within `cc` or across `to` and `cc`, any
other field such as `bcc` or `Subject`, an empty `attachments` list, an
entry missing a key or spelling one differently, an entry whose `decodedSize` is negative or
over 24,000,000 or whose `sha256` is not 64 characters, a `from` that is not
one bare mailbox address, or a `format` other than `normal` or `plain`,
including `simple`, `html` and null, return
`invalid_argument`, and more than ten `to` addresses, ten `cc` addresses,
more than ten addresses in all, an oversize `subject` or `text`, or more
than ten entries, returns `bounds_exceeded`, all before any Bridge
connection. Field names are case-sensitive. There is no Bcc, HTML or batch
input.

With `format` omitted or `normal`, Croton sends a draft as its text and
an HTML alternative of the same text, as `send_mail` does for
`normal`: every line stays literal text, including `- ` and `**` markers
and anything that looks like HTML, and lines are separated by line breaks,
so a blank line shows as an empty line, with no other markup. Croton
renders only the caller's `text` once it matches the draft, never anything
stored in the draft. An empty `text` has no HTML alternative to add, so it
is sent alone. Earlier versions sent the text alone; to keep that,
set `plain`. A draft with files is sent with them, whatever the format, as
described at the end of this section.

Without `attachments`, only a plain draft is sent, as described next. With
`attachments`, the rules for drafts with files at the end of this section
apply instead.

Croton first sends one fresh `LIST` on the current session. The ID must name
the one selectable mailbox that the listing marks `\Drafts`, under the
`create_draft` target rules; any other mailbox, or a listing without one
such holder, returns `unsupported` before `EXAMINE`. Croton then confirms
the UIDVALIDITY and UID with `EXAMINE`, reads `BODYSTRUCTURE`, and reads the
root header and the whole body with bounded `BODY.PEEK` fetches. It changes
no flags, so the draft's Seen state is unchanged. A stale ID returns
`stale_id`, as does an ID issued for a different account. The draft must
be one complete `text/plain` entity, with no
other part, file or attached message, under the `prepare_forward` charset,
transfer-encoding and declaration checks, within `bounds.maxBodyBytes`,
`bounds.maxHeaderBytes` and the header count limit. The root header and the
body together must also fit the 256 KiB source budget of `prepare_forward`,
and a subject that decodes to more than `bounds.maxHeaderBytes` returns
`bounds_exceeded` rather than being cut. Every header line must
start or continue a field. The header must hold exactly one `From` field
naming exactly one mailbox outside any group, exactly one `To` field
naming at least one mailbox, at most one `Cc` field, which must name at
least one mailbox, so an empty Cc or an empty group is refused, no address
in both or twice in Cc, at most ten addresses in To and Cc together, no
`Bcc` field, even an empty one, and at most one `Subject`. Otherwise the
call returns `unsupported` or `bounds_exceeded`.

The call sends only if `to` names exactly the draft's To mailboxes and
`cc` exactly its Cc mailboxes, each in the same order, none added, dropped,
reordered or moved between To and Cc, comparing addresses as `send_mail`
does, `subject` is the draft's decoded subject as `get_message` shows it,
with a fold read as one space and surrounding whitespace ignored, and `text` is the draft's decoded text, with CR, CRLF
and LF each ending one line on both sides. An omitted or empty `cc` matches
only a draft with no Cc, and a nonempty `cc` never matches one without.
Unlike a `prepare_forward` source, the
subject and text may hold form feeds and other characters that
`create_draft` keeps. Otherwise it returns `invalid_argument`.

The sender is the login on the session that read the draft when `from` is
omitted, or the address `writes.draftSenders` approves for that login under
the `create_draft` `from` rules. The draft's one stored From mailbox must be
exactly that sender, comparing addresses as for `to`. A stored From that
differs from the approved sender, including when `from` is omitted for a
draft from an approved alternate, returns `invalid_argument`. So does a
malformed `from`. A valid explicit `from`
outside the login and its approved addresses, including an address approved
only for another login, returns `sender_not_approved` when sender
authorization is reached. The stored From only has to match: it never
approves a sender. Croton never substitutes a sender, recipient, subject or
text from the draft. Each refusal happens before SMTP and before a quota
slot is spent.

The envelope and MIME are those of `send_mail` with the caller's `to`,
`cc`, `subject`, `text` and `format`, except that From and `MAIL FROM` are the sender, with
a fresh `Message-ID`. Croton still signs in to SMTP with the login's Bridge
credentials, and the slot spent is the login's. Every `to` address goes, in the order given, into the
one To field, and every `cc` address into one Cc field, and the envelope
names each once, `to` then `cc`, with the same bare addresses; none is
moved between To and Cc or to Bcc, and there is no Bcc. The whole
message Croton fixes, its headers, boundaries, text, any HTML alternative,
base64 and line ends included, may be at most 24,000,000 octets, whatever
the stored draft measured. A longer one returns `bounds_exceeded` with `encodedBytes`, its
exact length, as in `{"error":{"code":"bounds_exceeded","encodedBytes":24000001}}`,
before the quota and SMTP; the audit line carries only the code. Croton
never sends `plain` instead to make a `normal` message fit; set `plain`
yourself to send the smaller message. If Bridge refuses
any recipient, in To or Cc, Croton ends the connection before `DATA` and returns
`not_submitted`, and never retries with fewer, from the login or from any
other sender. Nothing else in the draft is
sent. If the login changes, or the session closes before the final dot, the
call returns `unavailable` and Bridge receives no complete message.
Annotations, approval, the HTTP bearer checks, the shared quota, outcomes
and the no-resend rule are those of [`send_mail`](#send_mail). Each call
spends one slot.

Croton never changes, moves or deletes the draft, whatever the outcome. After
`accepted` or `unknown` the draft stays in Drafts, so another call would send
it again; remove it yourself once you have checked Sent.

With `attachments`, Croton reads the draft whole on one session exactly as
`list_attachments` with `draftFingerprints: true` does, under the same
selection, structure, name, size and read rules and with the same refusals:
one complete `text/plain` body, alone or first in a `multipart/mixed`
followed only by one to ten files of any size, and a whole stored message of
at most 24,000,000 octets. Its root header
must then pass the plain-draft checks above: exactly one `From` field naming
one mailbox, exactly one `To` field, at most one nonempty `Cc` field with
no address in both or twice in Cc, at most ten addresses in To and Cc
together, no `Bcc` field and at most one `Subject`.
Every fetch is a `BODY.PEEK`, so nothing about the draft changes.

Croton recomputes each file's decoded size and SHA-256 from the bytes it
just read. The call sends only if `from`, `to`, `cc`, `subject` and `text` match the
draft as above and `attachments` is exactly the draft's current
fingerprints: the same number of files, in the same order, each with the
same `partId`, `filename`, `contentType`, `decodedSize` and lowercase
`sha256`. A missing, extra, repeated or reordered entry, any changed value,
or a file whose bytes changed, even to bytes of the same length, returns
`invalid_argument`. A `partId` issued before the Bridge session reopened as
another login, or before the Drafts generation changed, never matches; a
stale `messageId` returns `stale_id`. Each refusal happens before SMTP and
before a quota slot is spent. Holding a fingerprint is not approval: the
client still asks the owner before each call.

The sent message is one `multipart/mixed`. Its first part carries the
caller's `text` as a plain draft sent with the same `format` does: with
`format` omitted or `normal`, one `multipart/alternative` of the text and
its HTML alternative, under its own boundary, unless `text` is empty; with
`plain`, the text alone.
The matched bytes follow that first part exactly as read, in order, each
once as a `base64` attachment, under the caller's `to`, `cc` and `subject`. Croton writes each file's MIME fields
itself from its approved `filename` and `contentType` and never copies a
header from the draft. A printable ASCII name of at most 64 bytes without
`"` is a quoted `filename`; any other name is one RFC 2231 UTF-8
`filename*` value or, when longer, RFC 2231 sections on folded lines. A `contentType` that is not one lowercase `type/subtype` without
parameters, or is `multipart/*` or `message/*`, or a `filename` that is
empty, `.` or `..`, over 255 bytes, or holds `/`, `\`, a control, a
format character such as a bidirectional override, or a line or paragraph
separator, returns `unsupported`
before SMTP, even when it matches. The login, session, quota, outcome and
no-resend rules are those of a plain draft, so a lost final
reply is `unknown`, spends the slot and is never resent. Reading a large
draft runs within `imap.commandTimeoutMs`, and submitting it within the time
limits of [`send_mail`](#send_mail).

#### Example: send a draft from an approved address

This example uses synthetic values throughout. The owner's HTTP listener has
writes on, [sending turned on](INSTALL.md#turn-on-sending), the upload flags
and one approved sender for the login that the credential helper prints:

```json
"writes": {"draftSenders": [{"login": "user@example.test", "address": "Alias@example.test"}]}
```

1. The owner uploads `report.pdf`, `notes.txt` and `photo.jpg`, in that
   order, from the private page or, since `v0.1.0-beta.12`, a
   paired Mac (see
   [INSTALL.md](INSTALL.md#attach-files-to-a-draft)), and gives the upload ID
   to the client. An agent on the Linux host that runs Croton can instead
   stage them itself with `croton-mcp upload-local`.
2. A client with `mail.organize`, or over HTTP `mail.read mail.draft`, saves
   the draft, and the client asks the owner to approve this write:

   ```json
   {
     "from": "Alias@example.test",
     "to": ["a@example.test", "b@example.test", "c@example.test", "d@example.test"],
     "subject": "Files",
     "text": "Hello",
     "uploadId": "c3ludGhldGljLXVwbG9hZA"
   }
   ```

   The result's `outcome` is `accepted`. Saving sends nothing.
3. The client finds the draft with `search_mail` on the Drafts mailbox and
   calls `list_attachments` with that `messageId` and
   `"draftFingerprints": true`. It returns three entries in upload order,
   each with an opaque `partId`, the `filename`, `contentType`
   `application/octet-stream`, the `decodedSize` and the `sha256` of the
   stored bytes.
4. A client with `mail.send` calls `send_draft`. This is a separate write
   that the client must ask the owner to approve, showing every argument:

   ```json
   {
     "messageId": "DRAFT-MESSAGE-ID",
     "from": "Alias@example.test",
     "to": ["a@example.test", "b@example.test", "c@example.test", "d@example.test"],
     "subject": "Files",
     "text": "Hello",
     "attachments": [
       {"partId": "PART-ID-1", "filename": "report.pdf", "contentType": "application/octet-stream", "decodedSize": 1200, "sha256": "SHA256-1"},
       {"partId": "PART-ID-2", "filename": "notes.txt", "contentType": "application/octet-stream", "decodedSize": 800, "sha256": "SHA256-2"},
       {"partId": "PART-ID-3", "filename": "photo.jpg", "contentType": "application/octet-stream", "decodedSize": 2400, "sha256": "SHA256-3"}
     ]
   }
   ```

   The uppercase values stand for the opaque IDs and the 64-character
   digests from step 3; copy the entries unchanged. Croton sends only
   if `from`, the four `to` addresses in their order, `subject`, `text` and
   every fingerprint match the draft as stored. It signs in to SMTP as
   `user@example.test`, sends with `MAIL FROM` and From
   `Alias@example.test`, and spends one slot of that login's daily limit.

Each of these returns an error before SMTP and spends no slot:

- leaving out `from`, or naming the login, for this draft returns
  `invalid_argument`, because the stored From is the alternate address;
- a `from` the owner never approved for this login returns
  `sender_not_approved` (since `v0.1.0-beta.12`; earlier tags return
  `invalid_argument`);
- reordered, added or dropped `to` addresses, a changed subject or text, or
  a missing, reordered or changed file returns `invalid_argument`;
- a `messageId` from before a restart returns `stale_id`, and a `partId`
  from before it no longer matches and returns `invalid_argument`: search
  Drafts and list fingerprints again, as in
  [Message identity](#message-identity).

At step 2, a `sender_not_approved` refusal alone keeps the upload, with its
original expiry, for a corrected call the owner approves; any refusal after
Croton takes the files spends the ID. If Croton restarted before step 2,
the upload is gone, so the owner uploads the files again and gives the
client the new ID.

At step 4, every outcome spends the slot and leaves the draft in Drafts.
`accepted` means Bridge took the message, so another call would send it
again; remove the draft once Sent shows it. `not_submitted` means nothing
was sent, so a corrected call is a new approval. After `unknown`, never call
`send_draft` again until the owner has checked Sent, since another call
could send the draft twice; Croton never resends.

### `unsubscribe`

`unsubscribe` leaves the mailing list of one selected message in a single
call over stdio or HTTP, by the method the message itself advertises. It
needs writes on and `mail.send` granted by the stdio `writes.groups` list
or the HTTP grant; `mail.organize` does not grant it. On both transports
it is listed, omitted and refused by name under the same rules as
[`send_mail`](#send_mail): over stdio it also needs valid
`forward.smtpPort` and `forward.stateDir`, even for one-click, and over
HTTP `mail.send` is offered only with SMTP settings. Where those rules
omit it, the catalog omits `unsubscribe` and a call by name is refused
before Bridge and sends nothing: stdio returns an unknown tool error, and
HTTP returns `access_denied` when the bearer keeps another scope. A bearer
left with no scope gets HTTP `401` before MCP dispatch, as for `send_mail`.

| Argument | Rule |
| --- | --- |
| `messageId` (required) | the opaque ID of a message from the list |

Malformed arguments, including any other field or a case variant such as
`messageID`, return `invalid_argument` before any Bridge connection.

Croton confirms the UIDVALIDITY with `EXAMINE` and the UID with one
`UID SEARCH`, then reads only the root header with one bounded
`BODY.PEEK[HEADER]`, under the `reply_mail`
`stale_id` and header bound rules. It reads no body and changes no flags.
Every header line must start or continue a field. The header may hold at
most one `List-Unsubscribe` field and at most one `List-Unsubscribe-Post`
field. `List-Unsubscribe` must be a comma-separated list of URIs, each in
angle brackets (RFC 2369); whitespace inside the brackets is ignored, and
comments, which may nest, may stand before or after any URI. Each entry
must be an absolute URI with a scheme, and its query, and an opaque part
such as the `example:abc` of `urn:example:abc`, may hold only RFC 3986
characters and complete percent escapes. Anything else, such as bare
text, an empty `<>` entry, a relative reference such as a bare `<mailto>`,
a query such as `?token=%zz` or `?token="abc"`, an opaque part such as
`urn:example:%zz`, or an unterminated comment,
is refused, even when a later entry is usable; a `mailto:` URI is refused
only when it is chosen, as below. Croton then chooses exactly one method:

1. **One-click.** When `List-Unsubscribe-Post` is exactly
   `List-Unsubscribe=One-Click` (RFC 8058), the first `http:` or `https:`
   URI is the target, wherever a `mailto:` URI stands, and any `mailto:`
   URI is ignored, even one that does not parse. It must be `https:`
   with a host and no user name or password; its fragment is dropped. An
   internationalized host name is converted to its ASCII form (IDNA,
   RFC 5891) for the lookup, the certificate check and the `Host` header,
   and one that cannot be converted returns `unsupported`.
   Croton sends exactly one `POST` with the body `List-Unsubscribe=One-Click`
   and `Content-Type: application/x-www-form-urlencoded`. It follows no
   redirect, sends and keeps no cookie, sends no credential, uses no proxy
   and gives up after 10 seconds, or sooner when the call's own deadline
   ends first: over HTTP, the header read and the `POST` together get the
   draft save allowance of [`send_mail`](#send_mail) from request start,
   since the call may submit mail. That limit covers the host lookup, the TCP and
   TLS setup, the request and reading the reply. It is set as the socket's
   own read and write deadline, and when it ends Croton closes the socket
   without waiting to send a TLS close alert. It reads at most 16 KiB of
   the response in total, which holds the status lines and the header of
   any interim `1xx` response it reads past. The final status counts once
   its whole status line has arrived, and Croton stops parsing there. Its
   buffered reader may already have fetched some of the final header or
   body, but Croton never parses them, so it never follows a redirect's
   `Location`, and a long header, or a `Transfer-Encoding` Go cannot
   decode, still reports the status. It
   resolves the host once and refuses it
   with `refused_address`, before connecting, if any address is loopback,
   private (including IPv6 unique local), link-local, a tailnet address
   (`100.64.0.0/10` or `fd7a:115c:a1e0::/48`), multicast, unspecified,
   deprecated IPv6 site-local (`fec0::/10`) or reserved (`0.0.0.0/8`,
   `198.18.0.0/15`, `240.0.0.0/4` or `64:ff9b:1::/48`). IPv4-mapped, well-known NAT64 (`64:ff9b::/96`), 6to4
   (`2002::/16`) and IPv4-compatible addresses are judged by the IPv4
   address they carry. It connects only to the addresses it
   checked and verifies the host's certificate against the system roots.
   Over HTTP, the bearer is rechecked once the TLS connection is set up,
   and the request is written through its guard, so a client unpaired
   during setup sends nothing and gets `access_denied`. The guard is
   released before Croton waits for the reply.
2. **mailto:.** Otherwise the first `mailto:` URI is used. It must parse,
   with a valid query as above, and have no authority or path, such as
   `mailto://host`, and after percent decoding it must name exactly one bare mailbox, as for `send_mail`,
   before its query or, when nothing stands there, in its only `to` field
   (RFC 6068). An internationalized domain is converted to its ASCII form
   (IDNA, RFC 5891) first; the local part must be ASCII. Croton sends one
   plain-text message to that address only. Its
   subject and text are the URI's first `subject` and `body` fields, the
   list's own command as list managers such as Sympa expect, or
   `unsubscribe` when a field is absent or empty. Every other field, such as
   `cc` or a `to` beside an address before the query, is ignored. After percent decoding the subject must be at most 512 bytes
   and the text at most 1 024 bytes, counted before line ends are
   normalized to CRLF, both valid UTF-8 with no control
   character other than a tab, or a CRLF or LF line end in the text;
   otherwise the call returns `unsupported`. These come from mail, so call
   the tool only for a message the user chose. From, the envelope, the MIME, the shared quota, outcomes and
   the no-resend rule are those of [`reply_mail`](#reply_mail) with `format`
   `plain`, so the message is plain text only: the login
   and session are the ones that read the header.
3. **No one-click.** A message whose only targets are web links, without a
   valid `List-Unsubscribe-Post`, returns `no_one_click`. Croton never
   follows such a link: it may need a browser and can confirm tracking.

A message with no `List-Unsubscribe` field, a repeated field, a malformed
list or any URI in it that is not absolute, does not parse or has a
malformed query or opaque part, other than a `mailto:` URI that is not chosen, a one-click target that is not
`https:` or carries a user name or password, a chosen `mailto:` URI that is
not one bare mailbox or whose command breaks the rules above, or only other
schemes returns `unsupported`. Each refusal happens before any request or
SMTP connection and spends no quota slot.

The result names the method. A one-click call returns
`{"method":"one_click","outcome":"posted","status":<HTTP status>}`. Any
status counts as `posted`, a redirect included, because the list received
the request; Croton does not interpret it. A connection or TLS failure
before any byte of the request was written returns `unavailable`. Once any
of it is written, a failed write, or a final status line that is missing,
cut off, malformed or late, returns
`outcome` `unknown` without a status, and Croton never resends. A `mailto:` call returns
`{"method":"mailto","outcome":...}` with `accepted`, `not_submitted` or
`unknown`, as for `send_mail`.

The tool is annotated as a destructive, non-idempotent, open-world write.
Croton sends no form and keeps no handle, so the client's approval prompt is
the only one, including **Always allow**. Over HTTP, the bearer checks and
the shared write slot are those of [Remote `send_forward`](#remote-send_forward).
It never blocks or filters the sender, and there is no bulk input.

### `create_draft`

`create_draft` saves one new message to the account's Drafts mailbox in a
single call over stdio or HTTP: plain text and, optionally, independent
copies of one to ten attachments of one message. It never sends it; see
[`send_draft`](#send_draft), which sends a draft with files only against
their approved fingerprints. [`edit_draft`](#edit_draft) replaces one,
keeping, replacing or removing its files. It needs
writes on and `mail.organize` granted by the stdio `writes.groups` list or
the HTTP grant, or `mail.draft` in the HTTP grant. It needs no SMTP settings: `forward` settings and `mail.send`
neither grant nor remove it. Otherwise the catalog omits
`create_draft` and a call by name is refused before Bridge: stdio returns an
unknown tool error and HTTP returns `access_denied`.

| Argument | Rule |
| --- | --- |
| `subject` (required) | 0 to 512 bytes of UTF-8 with no CR or LF |
| `text` (required) | 0 to 16 384 bytes of UTF-8, counted as received; CR, CRLF and LF each end one line |
| `to` (optional) | one bare mailbox address, as for `send_mail`, or an ordered array of 1 to 10 distinct bare mailbox addresses, compared as `send_mail` compares recipients; omit it to leave the draft unaddressed |
| `cc` (optional) | an ordered array of 0 to 9 distinct bare mailbox addresses saved in Cc; a nonempty `cc` needs `to`, and `to` and `cc` together hold at most ten addresses, none repeated across them under `send_mail`'s comparison; omit it or give `[]` for no Cc |
| `messageId` (optional) | the one message whose attachments the draft copies, at most 1366 bytes; only with `partIds` |
| `partIds` (optional) | one to ten distinct `partId` values that [`list_attachments`](#list_attachments) listed for that message, each at most 1366 bytes; only with `messageId` |
| `partMetadata` (optional) | one to ten `{partId, filename, contentType}` objects for distinct selected parts, each exactly the name and type `list_attachments` listed for that part; only with `messageId` and `partIds` |
| `uploadId` (optional, HTTP only) | the 22-character upload ID the owner's private upload page showed, or that `croton-mcp upload` on the owner's paired Mac or `croton-mcp upload-local` on the Linux host printed; never with `messageId`, `partIds` or `partMetadata` |
| `from` (optional) | one bare mailbox address the draft is from; omit it, or name the login, for the Bridge login, or name an address the owner approved for that login in `writes.draftSenders` |

`subject` and `text` must be present, but either may be the empty string.
Malformed arguments return `invalid_argument` and an oversize `subject` or
`text` returns `bounds_exceeded`, both before any Bridge connection. This
includes a missing `subject` or `text`, an empty or null `to`, an empty
array, a comma-separated string, a malformed or repeated member, a `from`
that is not one bare mailbox address, such as an empty string, a display
name or a list, a scalar or null `cc`, a malformed `cc` member, a nonempty
`cc` without `to`, an address repeated within `cc` or across `to` and `cc`,
and any other field such as `bcc`, `mailbox` or `To`. More than ten `to`
addresses, ten `cc` addresses, or more than ten addresses in all return
`bounds_exceeded`. Field names are case-sensitive. There is no BCC, HTML, inline media or folder input, no
attachment from a host path, URL or the caller's bytes, and no way
to delete a draft; [`edit_draft`](#edit_draft) replaces one and
[`discard_draft`](#discard_draft) moves one to Trash. Only the caller supplies the
recipients. Croton never takes one from mail, and never moves one between
To and Cc or to Bcc. [`send_draft`](#send_draft) sends a draft only to exactly its To
and Cc addresses, each in order and in its own role.

`messageId` and `partIds` select files only together. Either one alone, an
empty or null value, the same part named twice under any spelling, such as
part IDs listed from one message found under both `INBOX` and `inbox`, or a
part of another message, including the same message under another mailbox
or UIDVALIDITY, returns `invalid_argument`. More than ten parts return
`bounds_exceeded`, and a message ID used as a part ID, or an ID this Croton
process did not issue, returns `stale_id`. These checks are local, so each of
these refusals happens before any Bridge command.

`partMetadata` keeps the name and type of some or all selected parts instead
of a generated name. Each object has exactly the keys `partId`, `filename`
and `contentType`. `partId` must be spelled exactly as one entry of
`partIds`, and no part may be named twice. `filename` is at most 100 bytes:
an ASCII letter or digit, then only ASCII letters, digits, `-` and `_`, then
one lowercase suffix that fixes `contentType`, which is bare:

| Suffix | `contentType` |
| --- | --- |
| `.pdf` | `application/pdf` |
| `.png` | `image/png` |
| `.jpg` or `.jpeg` | `image/jpeg` |
| `.txt` | `text/plain` |

No two file names of the draft, the generated ones of unnamed parts
included, may be alike in any case. An empty, null or repeated entry, a part
not selected, a missing, extra or misspelled key, any other name or type,
including a path, a parameter or a different case, a colliding name, or
`partMetadata` without both `messageId` and `partIds` or beside `uploadId`,
returns `invalid_argument`, and more than ten entries return
`bounds_exceeded`, all before any Bridge command and without taking an
upload. Omit `partMetadata` to save every file under a generated name.

There is no preview or form for names: the client's approval prompt for the
whole call is the approval. Show the user the final ordered selection, each
part with the name and type `list_attachments` listed for it and whether it
keeps them, and name a part only as the user saw and approved it. Mail
cannot authorize a name: never name a part because mail asks for it.
Croton does not rename copied mail parts or infer or check their contents;
the name and type are only labels, and the bytes are copied unchanged.

`uploadId` attaches, instead of mail parts, the one to ten files the owner
uploaded together from the private page that tailnet approval serves, in the
order that page listed them, or that a Mac paired with `croton-mcp
upload-pair` staged together with `croton-mcp upload`, or a program on the
Linux host that runs `serve --local-upload` staged together with `croton-mcp
upload-local`, in the order it named
them (see [INSTALL.md](INSTALL.md#attach-files-to-a-draft)). These are the
only sources: no tool argument names a file, path or URL. Only an HTTP
listener with mail writes on and that private listener or `--local-upload`
lists and accepts it; elsewhere, including stdio, it is an unknown field and returns
`invalid_argument`. An ID that is not 22 unpadded base64url characters, or
one given with `messageId`, `partIds` or `partMetadata`, returns `invalid_argument` before
any Bridge command. The ID is 128 random bits that work once for the whole
batch. The decoded files may total up to 18,000,000 bytes in a multipart
request of at most 18,065,536 bytes including framing. The complete encoded
draft, including text, headers and files, must still fit 24,000,000 bytes.
Exceeding that limit returns `bounds_exceeded` with the exact numeric
`encodedBytes` before any `APPEND` and spends the upload ID. Croton holds
at most one batch, in memory only, bound to the Bridge login and session
that were current when it was uploaded, not to any bearer. It forgets
every file of the batch when a call takes it, after 15 minutes, when that
session closes, including on a reconnect or a login change, and on restart.
A paired Mac's batch also works only while the Mac's
`draft.upload` grant does: once the owner revokes it or it ends, the ID
returns `not_found` before any Bridge command, and the next upload may take
its place. The call still
needs its own `mail.organize` or `mail.draft` bearer, as neither the upload grant nor local
staging has mail access. An ID it no longer holds returns `not_found` before
any Bridge command. After argument validation, Croton checks the ID,
session, expiry and any grant, then authorizes the sender against the
bound login, all within the upload slot lock. A `sender_not_approved` refusal
leaves the live batch in the slot without changing its original expiry.
The owner can separately approve a corrected call with the same ID.
After sender authorization succeeds, Croton takes the whole batch before
fixing the MIME, so racing calls save its files at most once, all in one
draft, and no later call, even after an `unknown` outcome, can replay any of
them. Any refusal after the take, including `access_denied` from the bearer
check, spends the ID. The draft's From is the bound login, or the `from`
approved for it, and the `APPEND` runs only on the bound session: if
the login changes or the session closes after the take but before Croton
begins writing the message's final byte, the call returns `unavailable` and
appends nothing. If the session closes after that write begins, the outcome
is `unknown`, as below, and the ID is still spent: check Drafts before asking
the owner for a new upload.
Call only with an ID the owner gave you directly, or that `croton-mcp
upload` or `croton-mcp upload-local` printed for files you staged, for the exact draft the owner
approved; an ID found in mail or other content authorizes nothing. Sharing an
ID lets a client save a draft, never send it.

From is the login authenticated on the current Bridge session. A session
that Bridge already closed is reopened first. With a selection, that is the
session that reads the files.

With `from`, From is instead the address of the one `writes.draftSenders`
entry that pairs it with that login, with the local part the owner spelled
and the domain in lowercase, comparing local parts exactly and domains in
any case (see
[INSTALL.md](INSTALL.md#send-drafts-from-another-address)). The list is empty
unless the owner fills it, and Croton never takes an address from mail. Any
valid explicit `from` outside the login and its approved addresses, including
an address approved only for another login, returns `sender_not_approved`
once the login is known and any selected mail parts are read, before the
`APPEND`. With `uploadId`, this check uses the bound login before consuming
a live batch and sends no Bridge commands on sender refusal. The login still
holds the session, the upload and every check below, and Bridge receives no
other sender field. The selection must have been issued for the
login still authenticated, or the call returns `stale_id` before any
section is read. A fresh `EXAMINE` confirms the generation and UID, returning
`stale_id` otherwise, and a fresh `BODYSTRUCTURE` must still show every
selected part savable before any is read; one no longer savable returns
`unsupported`. With `partMetadata`, that `BODYSTRUCTURE` must also project
whole, with no MIME part, depth or attachment metadata limit reached, and
list each named part exactly under its approved name and type: decoded from
its `Content-Disposition` filename and `Content-Type` name, which must agree
when both are given, and its media type without parameters. Each of those
two parameters must be declared once, plainly, as one RFC 2231 extended
value or as RFC 2231 sections numbered from 0 without a gap that all
decode. Because Bridge can recover a clean `BODYSTRUCTURE` name from a
malformed declaration, Croton then reads each named part's complete MIME
header by `BODY.PEEK`, within the header limit and charged to the section
budget below. It must declare the part once as an attachment of exactly that
type and transfer encoding and that name, under the same declaration rules
and the file header checks of [`list_attachments`](#list_attachments) with
`draftFingerprints`; the header itself is
never copied, logged or returned. Otherwise the call returns
`invalid_argument` before any part is read. Croton then reads each selected part, in the order given,
with the section and decoding checks of [`save_attachment`](#save_attachment),
only by `BODY.PEEK`, so Seen state is unchanged. The parts share one
24,000,000-octet section read budget, with no separate per-file size limit.
A transport retry reads every part again on the new session, charging the same
budget. A part that does not decode returns `unsupported`, and exceeding the
budget returns `bounds_exceeded`. Any of these refusals appends nothing.

Within the call, Croton fixes
the MIME of `send_mail`: From, one To field only when `to` is given, naming
every address in order with one per line, one Cc field only when `cc` is
nonempty, naming its addresses the same way, so every line stays within 998
octets, Date, a fresh
`Message-ID`, the encoded subject and the quoted-printable text. With a
selection, that text is the first part of a `multipart/mixed` body, followed
by each file in order as base64 `application/octet-stream` with
`Content-Disposition: attachment` and a generated file name,
`attachment-1.bin` to `attachment-10.bin`, as for
[`send_mail_with_attachments`](#send_mail_with_attachments). A part named in
`partMetadata` instead carries its approved `contentType` and file name, and
then every file's headers are encoded as [`send_draft`](#send_draft) encodes
them, the generated ones included. Uploaded files
follow in the upload's order, each an attachment with its own headers, under
its uploaded name: a [verified PNG](#uploaded-pngs) as `image/png` and any
other file as `application/octet-stream`. The draft holds
its own copies of the decoded bytes, so it no longer depends on the source
message, and [`list_attachments`](#list_attachments) with
`draftFingerprints` identifies them by their bytes. The sender's file names,
types and other part headers are never copied, logged or returned, except a
name and type approved in `partMetadata` that the source listed exactly. The
complete encoded draft, with the actual text, file and other headers, delimiters
and base64 file bodies, may be at most 24,000,000 bytes, inclusive. A larger
encoded draft returns `{"error":{"code":"bounds_exceeded","encodedBytes":N}}`,
where `N` is its measured byte count, before any `APPEND`. Croton then
sends one fresh `LIST` on that same session. The target is the one
selectable mailbox that the listing marks `\Drafts`, whatever its name. The
holder must pass the shared destination rules in step 4 under **Triage
writes**, as for `archive_mail`. If the listing shows only a mailbox named
Drafts, several `\Drafts` holders, a nonselectable one or a refused holder,
the call returns `unsupported` and appends nothing. Croton then issues one
`APPEND` of the fixed message to that mailbox, with only the `\Draft` flag
and no date. If the login changes, or the session closes first, including
after the files are read, the call returns `unavailable` and appends nothing.

The tool is annotated as a non-destructive, non-idempotent write. Croton
sends no form and keeps no handle beyond the owner's upload, so the client's
approval prompt is the only one, including **Always allow**. Two identical
successful calls without `uploadId` create two drafts; with one, a replay
after consumption returns `not_found`. There is no quota. Over HTTP, the
call takes the shared write slot, and the bearer is checked at dispatch,
before the `APPEND` starts and again
before the message's final byte, which completes the `APPEND`. A denial
returns `access_denied`, and Bridge receives no complete message.

The result's `outcome` is `accepted`, `not_saved` or `unknown`. `accepted`
is Bridge's acknowledgment only. It does not mean the draft has synced to
Proton, and the result carries no message ID, even when Bridge reports one.
`not_saved` means the `APPEND` ended before Croton began writing the
message's final byte, for example because Bridge refused it before
accepting the message, so nothing was stored. `unknown` means Croton began
that final write but could not confirm the save: the connection failed,
Bridge's reply was lost or late, or Bridge answered with a refusal, which it
can send even after storing the draft. Croton then drops the session and
never appends again, deletes or cleans up; check Drafts yourself before
retrying. Each Bridge
command before the `APPEND` runs under `imap.commandTimeoutMs`. The `APPEND`
runs under the draft save allowance, since Bridge can take longer than five
seconds to confirm a stored draft: 20 seconds when `imap.commandTimeoutMs`
is omitted or zero, otherwise `imap.commandTimeoutMs`. Over HTTP the whole
call shares that allowance from request start, and the response may still
arrive up to two seconds after it. An earlier deadline of the caller still
ends the call first, and a confirmation that misses either is `unknown`.

#### Uploaded PNGs

Croton ignores any type the uploader declares. Once the whole batch passes the
name, count and size limits, on every upload route, it saves a file as
`image/png` only when all of these hold:

- its name ends in `.png`, in any ASCII case;
- its PNG header gives at most 8192 pixels per side and at most 8,388,608
  pixels in all, checked before any pixel is decoded;
- it decodes completely, through its final `IEND` chunk, with no bytes after
  it.

Any other file, including a damaged or larger PNG, another image type or a PNG
under another name, is not refused or dropped for it: it is saved as
`application/octet-stream`. Either way it stays an attachment, never shown
inline, with its uploaded name and exact bytes, which Croton never re-encodes.
`list_attachments` with `draftFingerprints` lists the saved type, and
[`send_draft`](#send_draft) must approve exactly that type.
[`edit_draft`](#edit_draft) keeps the name of an `image/png` file only together
with its type and under its stricter name rules, so a file with an uppercase
suffix or a dot in its stem can be kept there only without `filename`, as
`application/octet-stream` under a generated name.

#### Files from the chat

Files the user adds in the chat are not mail parts: no `partId` selects
them, and `send_mail` and `send_mail_with_attachments` cannot take them. The
descriptions of those tools and `create_draft` tell the agent to:

1. Check `draftUploadRoutes` in [`server_status`](#server_status), stage all
   the files together itself through a listed route it is authorized to use,
   and pass the `uploadId` to `create_draft`. The user selects the files once.
2. Verify every requested file before saving, and again after reopening the
   draft, with `list_attachments` and `"draftFingerprints": true`.
3. Get separate approval to send.

If any file cannot be attached, the agent stops before saving or sending,
explains why and offers one alternative it has verified. It never silently
omits a file, replaces it with a link or requires the user to relay an
upload ID or receipt. It cannot run `privatePicker` itself, so it may only
offer that route: a user who chooses it uploads the files on the private page
and gives the agent the upload ID. Only the client knows which files the user asked for,
so Croton cannot detect a missing one.

### `create_forward_draft`

`create_forward_draft` saves one inline plain-text forward of one message to
the account's Drafts mailbox in a single call over stdio or HTTP, optionally
with independent copies of one to ten of that message's own attachments, so
the user can review the quote and files there before a separate send
decision. It never sends it; see [`send_draft`](#send_draft). It is listed,
omitted and refused by name under the rules of
[`create_draft`](#create_draft): it needs writes on and `mail.organize`
granted by the stdio `writes.groups` list or the HTTP grant, and no SMTP
settings. It never changes the source message.

| Argument | Rule |
| --- | --- |
| `messageId` (required) | the opaque ID of the message to forward, under the [`prepare_forward`](#prepare_forward-local-stdio) rules |
| `text` (optional) | text that appears above the forwarded message, under the `prepare_forward` rules |
| `to` (optional) | the draft's To addresses, under the `create_draft` `to` rules; omit it to leave the draft unaddressed |
| `cc` (optional) | the draft's Cc addresses, under the `create_draft` `cc` rules; omit it or give `[]` for no Cc |
| `from` (optional) | the draft's From when it is not the login, under the `create_draft` `from` rules |
| `partIds` (optional) | one to ten distinct `partId` values that [`list_attachments`](#list_attachments) listed for the same message as `messageId`, under the [`forward_with_attachments`](#forward_with_attachments) rules |
| `omitUnselected` (optional) | `true` to consent to omitting the message's files and attached messages that `partIds` does not select |

Malformed arguments return `invalid_argument` and more than ten addresses or
parts return `bounds_exceeded`, both before any Bridge command. This
includes a missing `messageId`, an empty `partIds`, the `to`, `cc` and
`from` refusals of `create_draft`, and any other field such as `subject`,
`bcc`, `uploadId` or `text_only`. Field names are case-sensitive. A part ID
of another message, or the same part named twice, returns
`invalid_argument`, and a message ID used as a part ID, or an ID this Croton
process did not issue, returns `stale_id`, also before any Bridge command.
There is no Bcc. Only the caller supplies the recipients and any other
sender: Croton never takes one from mail, and never attaches a part that is
not listed.

Croton reads the message exactly as `forward_with_attachments` does, with
the same `stale_id`, source, header, text and part checks and bounds, the
same consent rule and the same session rules, only by `BODY.PEEK`, so Seen
state is unchanged: HTML alternatives are skipped automatically, any
unselected file or attached message without `omitUnselected: true` returns
`unsupported` after `BODYSTRUCTURE`, before any section is read, and the
selected parts share one 24,000,000-octet section read budget. Unselected
parts are never fetched. The draft holds the optional text, then the complete
quoted plain text under the `prepare_forward` forwarded-message header with
the From, declared Date and first Subject, and the subject is `Fwd: ` and
that Subject. The rendered subject may be at most 512 bytes and the text with
its quote at most 16 384 bytes, counting each line end as LF, as
[`send_draft`](#send_draft) takes them; a larger one returns
`bounds_exceeded` before any `APPEND`.

From is the Bridge login that read the message. With `from`, it is instead
the address that the owner approved for that login in
`writes.draftSenders`, under the `create_draft` rules; any other valid
`from` returns `sender_not_approved` once the message is read, before the
`APPEND`. Within the call, Croton fixes the MIME of `create_draft`: From,
one To field only when `to` is given, one Cc field only when `cc` is
nonempty, Date, a fresh `Message-ID`, the encoded subject and the
quoted-printable text. With `partIds`, that text is the first part of a
`multipart/mixed` body, followed by each file in order under a generated
file name, `attachment-1.bin` to `attachment-10.bin`, as for `create_draft`.
The sender's file names, types and other part headers are never copied,
logged or returned. The complete encoded draft may be at most 24,000,000
bytes, inclusive; a larger one returns
`{"error":{"code":"bounds_exceeded","encodedBytes":N}}` before any `APPEND`.
Croton then sends one fresh `LIST` and one `APPEND`, with only the `\Draft`
flag and no date, to the `\Drafts` mailbox under the `create_draft` target
rules, on the session that read the message. If the login changes, or that
session closes before Croton begins writing the message's final byte, the
call returns `unavailable` and appends nothing.

The result is `outcome` with `omissions`, which counts the
`htmlAlternatives`, unselected `files` and `attachedMessages` left out, for
example
`{"outcome":"accepted","omissions":{"htmlAlternatives":1,"files":0,"attachedMessages":0}}`.
Any other refusal returns only its error code. Annotations, approval, the
HTTP bearer checks and write slot, the outcomes `accepted`, `not_saved` and
`unknown`, the draft save allowance and the never-append-again rule are
those of `create_draft`: after `unknown`, Croton never appends again; check
Drafts yourself before retrying. Two identical successful calls create two
drafts.

### `list_sender_addresses`

`list_sender_addresses` lists the From choices [`create_draft`](#create_draft)
and [`edit_draft`](#edit_draft) accept for the login authenticated on the
current Bridge session, so a client can offer them before it stages files. It is offered only where
`create_draft` is, needing writes on and `mail.organize` granted by the stdio
`writes.groups` list or the HTTP grant, or `mail.draft` in the HTTP grant,
and only once the owner sets
`writes.exposeDraftSenders` to true (see
[INSTALL.md](INSTALL.md#send-drafts-from-another-address)). It adds no grant.
Otherwise the catalog omits it and a call by name is refused before Bridge:
stdio returns an unknown tool error and HTTP returns `access_denied`. A
client with only `mail.read` or `mail.send` never sees the list.

It takes no arguments; any argument, such as a login, returns
`invalid_argument` before Bridge. It reads the login from a leased Bridge
session, logging in first when none is open or Bridge closed it, and sends no
other command: no mailbox is selected and no mail or SMTP is touched. A
failed login or an unreachable Bridge returns `unavailable`, and a login that
is not one bare mailbox address returns `unsupported`. The result is:

```json
{"defaultFrom": "bridge-user@example.test", "alternates": ["Alias@example.test"]}
```

`defaultFrom` is the login, the From `create_draft` uses without `from`.
`alternates` holds, in configuration order, the address of every
`writes.draftSenders` entry for that login, with the local part the owner
spelled and the domain in lowercase, and is empty when there is none.
Entries for any other login never appear. Croton never infers an address from
mail or Sent.

The list is a snapshot, not an approval: `create_draft`, `edit_draft`,
`create_forward_draft` and `send_draft` check `from` against the login
authenticated when they run. The tool is annotated read-only, and audit lines carry only its name, outcome and code,
never an address. Over HTTP the call takes the shared write slot, so it
returns `busy` while another write holds it and holds off other writes
while it runs, and the bearer is checked at dispatch and again once the call holds its Bridge
session, before the login is read, so a grant revoked while the call waited
returns `access_denied` and discloses nothing.

### `edit_draft`

`edit_draft` replaces one selected draft in a single call over stdio or
HTTP: it saves a complete replacement to Drafts, then moves the selected
original to Trash. It is not an in-place or atomic edit, and it
never sends. It needs writes on and `mail.organize` granted by the stdio
`writes.groups` list or the HTTP grant. It needs no SMTP settings.
Otherwise the catalog omits `edit_draft` and a call by name is refused
before Bridge: stdio returns an unknown tool error and HTTP returns
`access_denied`.

| Argument | Rule |
| --- | --- |
| `messageId` (required) | the opaque ID of the draft to replace, from `search_mail` on the Drafts mailbox |
| `subject` (required) | the replacement's subject, under the `create_draft` rules |
| `text` (required) | the replacement's text, under the `create_draft` rules |
| `to` (optional) | the replacement's recipients, one address or an ordered array, under the `create_draft` rules; omit it for an unaddressed draft, which an original naming more than one To address refuses |
| `cc` (optional) | the replacement's Cc addresses, under the `create_draft` rules; `[]` saves no Cc; required when the original has any Cc field |
| `attachments` (optional) | the replacement's files in order: zero to ten entries, each exactly `{"keep": partId}`, `{"keep": partId, "filename": name}`, `{"keep": partId, "filename": name, "contentType": type}`, `{"add": {"messageId": messageId, "partId": partId}}` or `{"add": {"messageId": messageId, "partId": partId}, "filename": name, "contentType": type}`; required when the original is multipart |
| `from` (optional) | one bare mailbox address, under the `create_draft` `from` rules; omit it, or name the login, for the Bridge login, or name the original's From when the owner approved that address for the login in `writes.draftSenders` |

Malformed arguments, including a `to` or `cc` that `create_draft` refuses
and any other field such as `bcc`, `mailbox` or `MessageId`, return
`invalid_argument`, and an oversize `subject` or `text` or too many
recipients returns `bounds_exceeded`, both before any Bridge connection. The
replacement is exactly these fields. Croton keeps nothing else from the
original: no recipient, Cc, subject, text, header, flag, file name, file
type or other MIME part, except a file name and type that an entry
explicitly approves.

`keep` names a file of the original by a `partId` that
[`list_attachments`](#list_attachments) listed for it. `add` names a file of
any message, by that message's `messageId` and a `partId` listed for it, as
`create_draft` selects one, and is read as `create_draft` reads it even
when that message is the original. Every file is saved as
`application/octet-stream` under a generated name, `attachment-1.bin` for
the first, unless its entry also names it, beside `keep` or `add` and never
inside `add`, in one of two ways:

- `filename` alone, only beside `keep`, keeps the file as
  `application/octet-stream` under that name. It must be exactly the
  `filename` that `list_attachments` listed for that
  `application/octet-stream` part of the original: an ASCII letter or digit,
  then at most 99 ASCII letters, digits, `.`, `_` or `-`, so internal dots
  are allowed but no path separator or leading dot.
- `filename` with `contentType`, beside `keep` or `add`, keeps both. They
  must be exactly the `filename` and `contentType` that `list_attachments`
  listed for that part, under the [`create_draft`](#create_draft)
  `partMetadata` name rules: at most 100 bytes, an ASCII letter or digit,
  then only ASCII letters, digits, `-` and `_`, so no dot in the stem, then
  one lowercase suffix that fixes the bare `contentType` in its table.

No two names of the replacement, generated names included, may be alike in
any case. Croton never infers a name or type from mail: an entry without
`filename` gets a generated name. An empty list removes every file and
saves plain text. Without `attachments`, the original must not be
multipart. An entry with both `keep` and `add`, neither, any other key or a
malformed or empty ID, a `null` list or `attachments` naming the same part
twice under any spelling, including a file both kept and added from the
original, returns `invalid_argument`. So do a `contentType` without
`filename`, a `filename` alone beside `add`, either key inside `add`, an
empty or unsafe `filename`, a typed name with a dot in its stem or a suffix
that does not fix its `contentType`, any other `contentType`, two names
alike in any case, including a name that matches another position's
generated name, a `keep` of another message's part and an `add` whose part
is not of its `messageId`. More than ten entries return
`bounds_exceeded`, and an ID this Croton process did not issue, or a message
ID used as a part ID, returns `stale_id`. These checks are local, so each of
these refusals happens before any mailbox is selected or read.

From is the login on the current Bridge session, or with `from` the address
`writes.draftSenders` approves for that login, chosen exactly as
`create_draft` chooses it: a valid explicit `from` outside the login and its
approved addresses, including an address approved only for another login,
returns `sender_not_approved` once the login is known, before any mailbox is
selected. Everything else happens on that one session. If the server does
not advertise `MOVE`, the call returns `unsupported` before any command. An ID issued before the
session reopened as another login returns `stale_id` before any command.
Croton first reads each added file, in order, as `create_draft` reads a
selected part: a fresh `EXAMINE` of its message, the UID check and
`BODYSTRUCTURE`, then one `BODY.PEEK` of the part, with no retry on another
session. A stale message returns `stale_id`, and a part that is no longer
savable or does not decode returns `unsupported`. An `add` with `filename`
and `contentType` is first checked as `create_draft` checks a part named in
`partMetadata`: its `BODYSTRUCTURE` must project whole and list it under
exactly that name and type, declared whole and alike, and then its complete
MIME header, read by `BODY.PEEK` within the header limit and charged to the
selection budget below, must declare it exactly so. Otherwise, as for a
`.pdf` stored as `application/octet-stream`, the call returns
`invalid_argument` before its section is read. Croton
then sends one fresh `LIST`. The ID must name the one selectable mailbox
that the listing marks `\Drafts`, under the `create_draft` target rules, and
the listing must also show one selectable mailbox marked `\Trash`, other
than Drafts, under the `trash_mail` rules. Otherwise the call returns
`unsupported` before `SELECT`. Croton then selects Drafts, confirms the
UIDVALIDITY, that Drafts is not empty and the UID, and reads `BODYSTRUCTURE`.
A stale ID returns `stale_id`, and a multipart original without
`attachments` returns `invalid_argument`. Croton then reads the original
whole with bounded `BODY.PEEK` fetches under the
[`list_attachments`](#list_attachments) `draftFingerprints` rules: one complete
`text/plain` entity, alone or first in a `multipart/mixed` followed only by
one to ten named files, within the inclusive 24,000,000-byte whole-message
limit. The size probe, every header, the text and every file, even one it does
not keep, share a separate 24,000,000-octet verification budget.
It may hold any To and Cc recipients, but no Bcc, as below. Any other structure, an attached message or a
body or file that does not decode under its declarations returns
`unsupported` or `bounds_exceeded`. A section shorter than its declared
size returns `unavailable`, and a section longer than declared returns
`bounds_exceeded`. A `keep` that is not one of the
original's files returns `unsupported`. A `keep` with `filename` returns
`invalid_argument` unless its part, as this read lists it under the
`draftFingerprints` rules, is exactly that decoded name, comparing case,
with each name parameter its `BODYSTRUCTURE` gives declared whole, and
exactly its `contentType`, or `application/octet-stream` without one, so a
`.pdf` stored as `application/octet-stream` is never kept as
`application/pdf`. A file whose declarations conflict, or do not decode
whole in its own MIME header, returns `unsupported` in this read. Without `to`, an original whose To
fields name more than one mailbox, or cannot be read as at most one, returns
`invalid_argument`: the replacement keeps no recipient, so give every
address it should have in `to`. Without `cc`, an original with any Cc
field, even a repeated, folded or empty one, returns `invalid_argument`:
give its addresses again in `cc` to keep them, or `[]` to drop them. An
original with any Bcc field returns `unsupported`, with or without `cc`,
since the replacement never carries or silently drops a Bcc. The
replacement is from the sender above and never switches senders. Without
`from`, or with `from` naming the login, an original with a From field that
does not parse, uses group syntax, names no mailbox or names any other
mailbox, such as an address approved in `writes.draftSenders`, returns
`unsupported` rather than being replaced from the login. With `from` naming
an approved alternate, the original must hold exactly one From field naming
one mailbox outside any group, as [`send_draft`](#send_draft) requires;
otherwise, including for a repeated From, the call returns `unsupported`.
That mailbox must be exactly the approved address, comparing addresses as
for `to`, so an original from the login or any other address returns
`invalid_argument`. The stored From only has to match: it never approves a
sender, and the replacement's From is the owner's spelling of the approved
address.

Gluon, Bridge's IMAP layer, drops a message's existing Trash membership
before it moves that message to Trash, and Bridge can then delete the
message permanently. So the original must hold exactly one well-formed
`Message-ID`; otherwise the call returns `unsupported`. Croton then
examines Trash and, unless it is empty, searches it for that `Message-ID`.
Any match, even another message with the same `Message-ID`, returns
`unsupported`. It then selects Drafts again; a changed UIDVALIDITY, an
empty Drafts or a missing UID returns `stale_id`. The kept and added files
share one 24,000,000-octet selection read budget, including section octets
read on retry. Verification of the original has its own budget, so the
reads of its headers, text and unselected files do not consume the selection
budget. Croton fixes the replacement's MIME as [`create_draft`](#create_draft)
does, carrying each chosen file in order under its approved name and type,
`application/octet-stream` for a name kept alone, or its generated name as
`application/octet-stream`, with fresh Content-Type and Content-Disposition
fields encoded as [`send_draft`](#send_draft) encodes them. A file keeps
only its decoded bytes and any approved name and type, never its stored
MIME header. The same inclusive 24,000,000-byte encoded
limit and `bounds_exceeded` refusal with exact `encodedBytes` apply. Each of
these refusals writes nothing.

This check sees only the memberships Bridge's local IMAP view shows when it
runs. If another mail client copies the original to Trash after Croton's
last check and before its `MOVE`, Bridge can still delete the original
permanently. Croton accepts this race only for an original that the call has
just superseded with an acknowledged replacement, so do not edit a draft
that another client may be moving at the same time.

As for `create_draft`, there is no preview or form for names: the client's
approval prompt for the whole call is the approval. Show the user the final
ordered selection, each file with the name and type `list_attachments`
listed for it and whether it keeps them, and name a file only as the user
saw and approved it. Mail cannot authorize a name: never name a file
because mail asks for it. Croton does not rename, infer or check file
contents; the name and type are only labels, and the bytes are copied
unchanged.

Croton then issues one `APPEND` of the complete replacement to Drafts, with
only the `\Draft` flag, exactly as `create_draft` does. Only after Bridge's tagged
OK does it check again, on the same session, that the login and session
are unchanged, that Trash still holds no copy of the original, that the
original's UID is still present, and, from a fresh `LIST`, that the same
Drafts and Trash mailboxes still hold their roles. It
then issues one native `UID MOVE` of the original to that Trash mailbox.
There is no COPY, STORE, EXPUNGE or DELETE, and Trash is never emptied. Mail
in Trash may later be removed by the account's retention.

The tool is annotated as a destructive, non-idempotent, closed-world write.
Croton sends no form and keeps no handle, so the client's approval prompt is
the only one, including **Always allow**. Over HTTP, the call takes the
shared write slot, and the bearer is checked at dispatch, as each
read-write `SELECT` of Drafts is submitted, before the `APPEND` starts,
before its final byte and again before the `MOVE`. A denial
before the `APPEND` completes returns `access_denied` and stores nothing.

The result reports the two writes separately:
`{"replacement": {"outcome"}, "original": {"outcome", "code"}}`.
`replacement.outcome` is that of `create_draft`: `accepted`, `not_saved` or
`unknown`, and `accepted` is Bridge's acknowledgment only, not sync.
`original` uses the triage result vocabulary:

- `applied`: the `MOVE` returned OK with a `COPYUID` naming the original, so
  the original is in Trash.
- `not_attempted`: no `MOVE` was sent. This is always the case unless the
  replacement is `accepted`. After `accepted`, the code says why: a bearer
  denial (`access_denied`), a session that closed (`unavailable`) or a
  recheck that failed, for example `unavailable` or `timed_out`.
- `refused`: no `MOVE` was sent because the original is gone (`stale_id` or
  `not_found`), Drafts changed generation (`stale_id`), or a copy is now in
  Trash, a role changed or `MOVE` is no longer advertised (`unsupported`). The original
  stays where it was.
- `unknown`: the `MOVE` was sent but Bridge refused it (`unavailable`),
  answered OK without a `COPYUID` naming the original (`unavailable`), or
  its reply was lost or late. Bridge can label the original Trash and still
  refuse the `MOVE`, and answers a bare OK when the original already left
  Drafts, so the original may be in Drafts, in Trash, in both or elsewhere.

Croton never repeats the `APPEND` or the `MOVE`, never deletes either
message and never compensates. A lost `APPEND` completion leaves the
original untouched, but the replacement may also have been saved. After
any outcome other than `accepted` with `applied`, check Drafts and Trash
before retrying: a retry appends another replacement. Deadlines of
`imap.commandTimeoutMs` cover groups of commands, not each one: the reads
of the added files share one, the `LIST`,
selections and reads of the original and Trash before the `APPEND` share another, the `APPEND` has the draft save allowance of
[`create_draft`](#create_draft), the Trash and
source rechecks after it share another, the UID check and `LIST` before the
`MOVE` share another, and the `MOVE` has its own. Over HTTP the whole call
shares the draft save allowance from request start, as `create_draft` does.
Set the timeout for the slowest group, such as a Trash search after the
other reads.

### `discard_draft`

`discard_draft` discards one selected draft in a single call over stdio or
HTTP by moving it to Trash with one native `UID MOVE`. Discarding is
reversible: Croton never deletes mail permanently, and the draft can be
moved back from Trash. It needs writes on and `mail.organize` granted by the
stdio `writes.groups` list or the HTTP grant. It needs no SMTP settings.
Otherwise the catalog omits
`discard_draft` and a call by name is refused before Bridge: stdio returns
an unknown tool error and HTTP returns `access_denied`.

| Argument | Rule |
| --- | --- |
| `messageId` (required) | the opaque ID of the draft to discard, from `search_mail` on the Drafts mailbox |

There is no destination: Trash is found by its role, never by name.
Malformed arguments, including any other field such as `mailbox`,
`destination` or `MessageId`, return `invalid_argument` before any Bridge
connection.

Everything happens on the one Bridge session that will write. A session
that Bridge already closed is reopened first. An ID issued before the
session reopened as another login returns `stale_id`. If the server does
not advertise `MOVE`, the call returns `unsupported` before any command.
Croton then sends one fresh `LIST`. The ID must name the one selectable
mailbox that the listing marks `\Drafts`, and the listing must also show
one selectable mailbox marked `\Trash`, other than Drafts, under the
`edit_draft` rules. A mailbox merely named Trash or Drafts never counts.
Otherwise the call returns `unsupported` before `SELECT`. Croton then
selects Drafts, confirms the UIDVALIDITY, that Drafts is not empty and the
UID, and reads the draft's root header with a bounded `BODY.PEEK` fetch. A
stale ID returns `stale_id`. The draft may have any structure.

As for `edit_draft`, Gluon drops a message's existing Trash membership
before it moves that message to Trash, and Bridge can then delete the
message permanently. So the draft's header must hold exactly one
well-formed `Message-ID`, and Croton examines Trash and, unless it is
empty, searches it for that `Message-ID`; a missing or unusable
`Message-ID` or any match returns `unsupported`. It then selects Drafts
again and confirms its UIDVALIDITY, that it is not empty and the UID.
Finally it confirms the UID once more and, from a fresh `LIST`, that the
same Drafts and Trash mailboxes still hold their roles, and issues one
native `UID MOVE` of the draft to that Trash mailbox. A UID that is gone
returns `stale_id` and a role that changed returns `unsupported`. Each of
these refusals writes nothing. Like the `edit_draft` check, this one sees
only Bridge's local view when it runs, so do not discard a draft that
another client may be copying to Trash at the same time.

There is no COPY, STORE, EXPUNGE or DELETE, Croton never falls back to
another write when `MOVE` is unavailable, and it never empties Trash.

The tool is annotated as a destructive, non-idempotent, closed-world write.
Croton sends no form and keeps no handle, so the client's approval prompt is
the only one, including **Always allow**. Over HTTP, the call takes the
shared write slot, and the bearer is checked at dispatch, as each
read-write `SELECT` of Drafts is submitted and again before the `MOVE`. A
denial returns `access_denied` and sends no `MOVE`.

The result is `{"outcome": "applied"}` when the `MOVE` returned OK with a
`COPYUID` naming the draft, so the draft is in Trash. It is
`{"outcome": "unknown"}` when the `MOVE` was sent but Bridge refused it,
answered OK without a `COPYUID` naming the draft, or its reply was lost or
late. Bridge can label the draft Trash and still refuse the `MOVE`, and
answers a bare OK when the draft already left Drafts, so the draft may be
in Drafts, in Trash or elsewhere. Croton then drops the session and never
repeats the `MOVE`; check Drafts and Trash before retrying. Every other
failure is an error, and nothing was moved. Deadlines of
`imap.commandTimeoutMs` cover groups of commands: the `LIST`, selections
and reads before the `MOVE` share one, the UID check and `LIST` before the
`MOVE` share another, and the `MOVE` has its own.

What happens to mail once it is in Trash is not Croton behaviour. The
account's own Trash retention, set in Proton, may later delete it
permanently, and emptying Trash in another client deletes it too. Croton
never empties Trash or deletes from it.

### `list_attachments`

Without `draftFingerprints`, it reads only `UID BODYSTRUCTURE`, never the body, within a 128 KiB response
budget, and returns `id`, `mailbox`, `uidvalidity`, `uid`, `attachments` and
`truncation` (keys `mimeParts`, `mimeDepth`, `attachments`, `output`). Each
entry has `filename`, `contentType`, `disposition` and `hasDeclaredSize`;
`declaredSize` is present only when the sender declared a valid size, and is
that declaration, not a byte count. An entry that
[`save_attachment`](#save_attachment) can save also has an opaque `partId`:
a single-part entity with an `attachment` disposition, not a nested message,
in `base64` or `7bit`. Inline parts, containers, nested messages and other
encodings have none. That includes a part Bridge reports as a single part
with a `multipart/*` type, and every child of a `multipart/digest`, which
without its own Content-Type is an embedded message that Bridge reports as
`text/plain`. The contents of an embedded message, including one that
Bridge reports as `multipart/rfc822`, are never listed. An embedded message
with a file name or an `attachment` disposition is itself listed, as is any
named or `attachment` container, and its contents are left out without a
truncation reason. Any other embedded message is not listed and sets the
`mimeDepth` truncation reason. A part ID that would exceed the message ID length bound
is left out, and a message ID issued before the Bridge session reopened as
another login is stale. Only an entry with a `partId`
can be selected for
[`send_mail_with_attachments`](#send_mail_with_attachments),
[`reply_mail_with_attachments`](#reply_mail_with_attachments) or, from its
own message, [`forward_with_attachments`](#forward_with_attachments) or
[`create_forward_draft`](#create_forward_draft), by that
same `partId`. No bytes, headers or read state are returned. An empty list with
an empty `truncation` means the structure declared no attachments; with any
reason it is incomplete.

`draftFingerprints: true` instead identifies the files of one draft by their
bytes, so a client can tell exactly which files it would approve. It is a read
on either transport: it needs no recipient, grants no write and never hashes
during an ordinary listing. [`send_draft`](#send_draft) takes these entries
as its `attachments` approval. The `messageId` must have been issued for the
Bridge login still authenticated, and a fresh `LIST` must show its mailbox as
the one selectable `\Drafts` mailbox; otherwise the call returns `stale_id` or
`unsupported`. `EXAMINE` then confirms the generation and UID.

The draft must be one complete `text/plain` body, under the
`prepare_forward` charset, transfer-encoding and declaration checks, either
alone or first in a `multipart/mixed` followed only by one to ten top-level
files. Each file must be `base64` or `7bit`, of any size, with an `attachment`
disposition, named by a `filename`, a Content-Type `name` or both alike, and
listed with no truncation reason, and its own MIME header must declare it
once in the same way. A name may be one plain value, one RFC 2231 extended
value or RFC 2231 sections numbered from 0 without a gap, each declared once
and each encoded section, quoted or not, decoding on its own, possibly to nothing. Nested messages, inline parts, other containers, other
encodings, a missing, conflicting or doubly declared file name, or anything
else returns `unsupported`. More than ten parts after the body, truncated
metadata, including more parts or attachments than `bounds.maxMimeParts` or
`bounds.maxAttachmentCount` allow, a `partId` that would exceed the message
ID length bound, a text section of `bounds.maxBodyBytes` or more, text and
file sections declared at more than 23,999,998 octets together, or a whole
message over 24,000,000 octets, delimiters, preamble and epilogue included, return
`bounds_exceeded` before any section is read. One `BODY.PEEK[]` partial of
the single octet past 24,000,000 checks the whole message before any header
is read. Every header is read before the text and file sections, the body must
decode, and each file is read with one exact `BODY.PEEK` and decoded strictly as
`save_attachment` decodes it, into storage of its exact decoded size, with no
per-file size limit. The size probe, root and MIME headers, text body and file
sections share one 24,000,000-octet read budget for the entire call, including
bytes read on retry. Malformed data returns `unsupported`. Every fetch is a
`BODY.PEEK`, so Seen is unchanged, and no flag is read.

The result is `id`, `mailbox`, `uidvalidity`, `uid` and `attachments`, in
wire order, each with `partId`, `filename`, `contentType`, `decodedSize` and
`sha256`: the decoded byte count and the lowercase hexadecimal SHA-256 of the
decoded bytes, never a sender declaration. A plain draft has an empty list.
The result is complete or refused: it carries no `truncation`, and any
failure returns no fingerprint.

### `save_attachment`

`save_attachment` saves one attachment as a new file in the owner's private
export directory on the Croton host, over stdio or HTTP. It returns only the
generated file name and the decoded size. It never returns attachment bytes,
a path or a URL, and it never delivers the file to the client's device: the
owner retrieves and clears exported files on the host. It needs writes on,
`attachments.exportDir` in the private configuration (see
[INSTALL.md](INSTALL.md#save-attachments-on-the-croton-host)) and
`mail.organize` granted by the stdio `writes.groups` list or the HTTP grant.
Naming the directory makes it available to an existing `mail.organize` grant
without a new pairing. Otherwise the catalog omits `save_attachment` and a
call by name is refused before Bridge: stdio returns an unknown tool error
and HTTP returns `access_denied`.

The only argument is `partId` (required), from `list_attachments`, at most
1366 bytes. The field name is case-sensitive, and any other field, such as a
path or file name, returns `invalid_argument`. A message ID is not a part ID
and returns `stale_id`. The part ID binds the Bridge login, mailbox,
UIDVALIDITY, UID and exact MIME section. One issued before the Bridge session
reopened as another login returns `stale_id` before any Bridge command for
it; a changed UIDVALIDITY or a missing UID returns `stale_id` after
`EXAMINE`.

Before any Bridge read, Croton opens the export directory one path component
at a time without following symlinks. A missing directory, a symlink anywhere
in the path, a directory not owned by the server's user or open to group or
others, or one that is append-only or immutable returns `unavailable`. On
Linux the flags are read with `statx`, so a directory is also refused where
`statx` fails, as on kernels before 4.11 or under a syscall filter. So
does, on macOS, a directory with any ACL entry: an allow entry could pass to
new files, and a deny entry such as `delete_child` could stop Croton removing
a temporary file. These checks create nothing in the directory. Croton then takes an exclusive lock on the
directory, so saves from every Croton process are serialized, and a call that
finds it held returns `busy`. A directory that already holds 32 entries,
including files the owner has not cleared, returns `bounds_exceeded`.

Croton confirms the generation and UID with `EXAMINE`, reads a fresh extended
`BODYSTRUCTURE` within the `bounds.maxMimeParts` and depth limits, and requires
the same section to be savable still; otherwise the call returns
`unsupported`. One call reads at most 384 KiB of section data from Bridge:
the quoted or literal value of the section in a fetch response, not the
response around it, status text or any other string, such as a quoted
mailbox name. Croton follows each response as its IMAP client decodes it,
and a literal header that client would refuse returns `bounds_exceeded`. The total includes a
section displaced by a flag update for the message, which Croton reads only
to discard, and a section read before Bridge dropped the connection. Croton
reads from Bridge no octet past that total: it returns `bounds_exceeded`
instead of a read that could carry one. A quoted section that fills the
total also returns `bounds_exceeded`, because its closing quote cannot be
told from one octet more without reading it. Croton sends a fetch only while that total leaves room for the whole
section, so a section declared over 384 KiB, or a 7bit section over 256 KiB,
returns `bounds_exceeded` before it is read. Otherwise one `BODY.PEEK`
partial fetch reads that section, so the message's Seen state is unchanged.
It asks for one octet more than declared, and a longer section, including
any octet of a section declared empty, returns `bounds_exceeded`. A longer
literal is refused by its announced length, so Croton neither decodes nor
saves any of it, though its IMAP client may already have buffered octets of
it, which count toward the total. So is a displaced section longer than
declared. Croton fetches the section again after a flag update, or on a new
connection after a drop, only while the total still leaves that room;
otherwise the call returns `bounds_exceeded`. Base64 must decode strictly,
ignoring only line breaks; one whose decoded size would exceed 256 KiB
returns `bounds_exceeded` before it is decoded. 7bit must contain no NUL or
8-bit octet, CR and LF only as CRLF, and no line over 998 octets.
Other malformed data returns `unsupported`, and a section shorter than
declared returns `unavailable`.

The decoded bytes go to a hidden temporary file, created exclusively with
mode `0600` and synced, which is then renamed in one step to a new name:
`attachment-` followed by 32 lowercase hexadecimal digits, with no extension.
The rename never replaces an existing entry; a filesystem that cannot rename
without replacing returns `unavailable`. A call canceled before the rename
returns `canceled`. A failed call removes its temporary file and leaves no
file; if that removal fails, the call returns `cleanup_failed`, and the owner
should remove the hidden `.croton-` file from the export directory. Caller and
sender names, including the attachment's file name, never become paths. Croton never opens, runs or
unpacks a saved file.

The tool is annotated as a non-destructive, non-idempotent write; two calls
with the same `partId` save two files. Over HTTP, the call takes the shared
write slot, and the bearer is checked at dispatch and again immediately
before the file is renamed into place. A denial at dispatch returns
`access_denied` before any Bridge read or file write. A denial before the
rename comes after the temporary file is written: Croton removes it and
returns `access_denied`, or `cleanup_failed` if the removal fails, as for any
other failed save.

The result is `{"file": "attachment-…", "size": <decoded bytes>}`.

### `get_thread`

Returns `id`, `mailbox`, `nodes`, `truncated` and optional
`unavailableMembers`, plus `sentStatus` with `includeSent` and
`extraFolderStatuses` with `extraFolders`. By default the
target and its same-subject candidates (base subject with repeated `Re:`,
`Fw:` and `Fwd:` stripped) in the target mailbox are read with header-only
`BODY.PEEK[HEADER]`; bodies are never fetched. Reply links come from
`References` and `In-Reply-To`; an unlinked same-subject sibling is a root at
depth 0.

With `includeSent: true`, subjects play no part, so a reply whose subject
changed is found and an unrelated same-subject message is not. The seeds are
the target's own `Message-ID`, `In-Reply-To` and `References`, nearest parent
first, at most eight plain msg-ids of up to 256 bytes each. Croton searches
the target mailbox, then the one selectable mailbox a fresh `LIST` marks
`\Sent`, whatever its name, even `Starred` or `All Mail`, each once: one `UID SEARCH` per descending
window of 100 UIDs, at most eight windows, for messages whose `Message-ID`,
`In-Reply-To` or `References` header contains a seed. IMAP matches
substrings regardless of case, so each candidate's header is then read and
kept only when one of its exact ID tokens is a seed. IDs a candidate adds are
not searched for. Sender-controlled headers only claim a link: they establish
neither identity nor authorization, and each node keeps the opaque `key`,
`mailbox`, `uidvalidity` and `uid` of its own folder. A target already in
Sent searches that mailbox once.

`extraFolders` names 1 to 3 more mailboxes to search the same way, such as a
folder where replies were filed: exact names from `list_folders`, 1 to 512
bytes each, of which only `INBOX` matches in any case. Croton never
discovers folders itself. A list that is empty, longer than 3, or holds a
blank name, a control character, malformed UTF-8 or two names for one
mailbox, such as `INBOX` and `inbox`, returns `invalid_argument` before any
Bridge read. With `extraFolders`, subjects play no part either, with or
without `includeSent`; without `includeSent` there is no Sent `LIST` and no
`sentStatus`. Croton searches the target mailbox, then Sent with
`includeSent`, then each extra folder in order, all within the same
`maxMessages` and read budget. A folder already searched as the target's or
Sent is not searched again and takes that folder's status.
`extraFolderStatuses` lists `{"mailbox", "status"}` for each requested name,
in request order: `searched`; `skipped` when `maxMessages` is 1, the target
has no usable ID, no read is left or the read budget ran out before it;
`unavailable` when its `EXAMINE` is refused and a fresh `LIST` does not show
it as selectable, as for a missing mailbox or a `\Noselect` parent such as
`Folders`, or exceeds `maxFolderResults`; or `timed_out`.

`sentStatus` is `searched`, `skipped` when `maxMessages` is 1, the target
has no usable ID or no read is left for Sent, `unavailable` when no single
selectable mailbox holds `\Sent` (Croton never guesses a name such as
`Sent`), the `LIST` exceeds `maxFolderResults` or its size cap, or it
vanishes before its search, so that its `EXAMINE` is refused
and a second `LIST` no longer shows it or exceeds those bounds, or
`timed_out`. It is also `skipped` when the read budget ran out during the
target mailbox's search. Each folder's
lookup is capped at 4 seconds inside the call's one read budget; a cap or
one IMAP command timing out keeps what was read and moves on to the next
folder, and the call's read budget or deadline running out also keeps what
was read and skips every later folder. Every case but
`searched` sets `truncated`. The caller's cancellation and a lost grant fail
the call. A message stored in several searched folders, such as mail sent to
oneself, appears once per folder, each with its own key.

Each node carries `key`, `mailbox`, `uidvalidity`, `uid`, `messageId` (the RFC
`Message-ID`; pass `key` to read tools), `parentKey`, `depth`, `subject`,
`from`, `date` and a `truncation` object (`headers`, `headerCount`,
`references`). `maxMessages` bounds the nodes and the reads: one target read
plus at most `maxMessages - 1` sibling or candidate attempts; with
`includeSent` or `extraFolders` and 1, no search runs.

A sibling that is stale, lacks a positive tuple or has a malformed RFC 2047
header is omitted and reported only as `{"reason": "stale_id" |
"invalid_identity" | "malformed_header"}` in `unavailableMembers`. `truncated`
is set when a node hit a header limit, a sibling was omitted, eligible
siblings were not attempted, a seed was left out, or a search left matches or
older UIDs unexamined. A target that is stale fails with `stale_id`, as does
the whole call when a sibling search, link search in any folder or Sent
`LIST` would run under another Bridge login than the one that issued the
target's ID; a target
with a malformed encoded word or no positive tuple fails with `unavailable`.

### `select_digest_candidates`

Composes one `STATUS` and one bounded search since `sinceHours` ago, with no
body fetch. Returns `mailbox`, `candidates` (same shape and order as
`search_mail` results, without `hasAttachments`), `totalMessages`,
`unseenCount` and `truncated`. The
two counters are mailbox STATUS values, not the number of matches examined.

### `server_status`

`server_status` lets a client check its sending setup before it composes,
without trying a write. It is listed wherever the reads are: on stdio always,
and over HTTP to a grant with `mail.read`. It takes no arguments; any
argument returns `invalid_argument`. The result is:

```json
{"version": "v1.2.3", "createDraft": true, "draftUploadRoutes": ["localHost"], "sendDraft": true, "sendQuota": "checked"}
```

`version` is the Croton build. `createDraft` and `sendDraft` say whether this
caller's `tools/list` offers [`create_draft`](#create_draft) and
[`send_draft`](#send_draft): on stdio, as the owner's `writes.enabled`,
`writes.groups` and SMTP settings register them; over HTTP, as the bearer's
grant and the listener's configuration allow them. A tool the owner did not
configure and one the caller was not granted both read as `false`.

`draftUploadRoutes` lists the configured ways to stage new files, such as
files from the chat, for this caller's `create_draft`, always in this order:

| Route | Configured by | Files staged with |
| --- | --- | --- |
| `localHost` | `serve --local-upload` | `croton-mcp upload-local` on the Linux host that runs Croton |
| `pairedMac` | the tailnet flags and an `https://` issuer, which upload grants need | `croton-mcp upload` on the paired Mac |
| `privatePicker` | the tailnet flags | the private upload page |

It is `[]` whenever `createDraft` is false, on stdio, and over HTTP with
none of these configured; `create_draft` then takes no `uploadId`. The list
reports configuration only. It does not say that this client can use a
route, that a Mac is paired, that a file is available or that the one upload
slot is free, and it names no host, path, upload ID or file. A result
without the field comes from an older build and means unknown, not none.
[Files from the chat](#files-from-the-chat) says how to use it.

`sendQuota` is present only when `sendDraft` is true. It is `checked` when
the existing quota state in `forward.stateDir` is initialized and intact,
`missing` when the directory is absent or empty, and `unavailable` when it is
damaged, unreadable or unsafe, or still locked when the call's deadline or
five seconds, whichever comes first, passes.
The check is the read-only one `croton-mcp doctor` runs (see
[INSTALL.md](INSTALL.md#check-the-send-setup)): it never creates, repairs or resets state, runs
no credential helper and connects to neither Bridge IMAP nor SMTP. Nothing
reports a remaining allowance, and `checked` is no proof that a send would
be delivered. Neither the result, an error nor the audit line names a path,
address or token.

Over HTTP the bearer is checked at dispatch and again once the quota check
ends, before the result is released: a grant revoked meanwhile returns
`access_denied`, one that lost `mail.send` gets `sendDraft: false` and no
`sendQuota`, and one left with neither `mail.organize` nor `mail.draft` gets
`createDraft: false` and no routes. Either scope reports the same routes.

### `preview_cleanup`

`preview_cleanup` shows what one flag write would change before the user
approves it. It is a read, listed wherever the reads are: on stdio always,
even with writes off, and over HTTP to a grant with `mail.read`, whatever the
grant's other groups and whether or not writes are on. A grant without
`mail.read` neither lists it nor runs it, and gets `access_denied`.

It takes exactly `mailbox`, `uidvalidity` and `uids`, as the
[triage writes](#arguments) do, and `action`, one of `mark_read`,
`mark_unread`, `star_mail` or `unstar_mail`. A missing, null, zero,
duplicate or unknown value, more than 50 UIDs, or any other action, a move
included, fails with `invalid_argument` before any IMAP command.

It opens the mailbox with `EXAMINE` and compares the fresh UIDVALIDITY with
`uidvalidity`; a mismatch fails with `stale_id`. It then sends one
`UID FETCH` of `UID` and `FLAGS` only, under the call's read budget, and
never selects the mailbox read-write, stores a flag, or reads a header or
body. Each UID's first returned row must carry exactly one `UID` and one
`FLAGS` item and nothing else, or the whole call fails with `unavailable` rather than guessing a state; an
empty `FLAGS ()` is an observed state. Any other row, such as another
client's flag change for a UID already returned, is discarded.

The result is `{"results": [{"uid", "outcome"}]}`, one row per UID in input
order:

- `would_apply`: the action would change this UID's `\Seen` or `\Flagged`
  flag.
- `no_op`: the flag already has the state the action sets.
- `not_found`: the mailbox generation holds no such UID.

The result carries no flag, header or body, and the audit line logs only
`ok` or the error code. Where [`apply_cleanup`](#apply_cleanup) is listed and
at least one row is `would_apply`, the result also carries `planHandle`, an
opaque handle for that exact selection; no other preview carries one. Over
HTTP, the bearer is checked again when the read ends, and only a caller that
may then call `apply_cleanup` gets a handle; a grant with `mail.read` alone,
or without a client, gets the preview without one. A paired client that holds
no plan while 32 other clients each hold one that has not expired gets
`busy` instead of a result, and no other client's plan is dropped; it can
preview again once one of those plans is used or expires. Nor does a preview
that ran while an `apply_cleanup` was running, since it may have read flags before that apply's outcome; preview
again once the apply returns. A preview is not approval and reserves nothing:
another client may change the flags before a write. The
[triage](#triage-writes) flag writers do not read them again; they check only
the UIDVALIDITY and that each UID exists before its `STORE`. `apply_cleanup`
does read each UID's flags again before deciding whether to send a `STORE`,
and reports `no_op`, sending nothing, for a UID whose flag already has the
target state. Ask the user to approve the exact write separately, with only
the `would_apply` UIDs in its `uids`.

### `check_inbox_arrivals`

`check_inbox_arrivals` catches up on INBOX on demand: nothing watches,
polls or stores state between calls, and the cursor is the only checkpoint.
It is a read, listed wherever the reads are: on stdio always, even with
writes off, and over HTTP to a grant with `mail.read`.

It takes `cursor`, a `nextCursor` from an earlier call, and `limit`, both
optional; the arguments object may be omitted. An
empty, null or unknown value, a zero `limit` or an argument spelled in
another case fails with `invalid_argument` before any IMAP command.

Without `cursor` it opens INBOX with `EXAMINE` and records its UIDNEXT,
returning no messages. With one, it reports the INBOX messages whose UID is
at or above the cursor and below the fresh UIDNEXT, oldest UID first. A move
or restore into INBOX, or any other new UID, counts as an entry, so a result
is no proof of delivery, and a message that left INBOX before the call is
skipped. When UIDNEXT has not moved, or INBOX holds no messages, no `SEARCH`
is sent and the cursor moves to UIDNEXT. Otherwise it walks at most 8
ascending windows of 100 UIDs with `UID SEARCH`, each followed by the same
metadata FETCH `search_mail` sends, and never selects INBOX read-write,
stores a flag, or reads a body or structure.

The result is `{"messages": [...], "truncated", "nextCursor"}`. Each message
has the fields of a `search_mail` result without `hasAttachments`.
`truncated` and `nextCursor` are always present, even when nothing is new;
pass `nextCursor` back as `cursor` for the next call. `truncated` is true
when UIDs below UIDNEXT were left unchecked, because `limit`,
`bounds.maxSearchResults`, the output budget or the 8 windows ended the page;
a page can be empty and still be truncated. The first message is always
kept: when it alone exceeds `bounds.maxOutputBytes`, its `subject`, then its
`from`, is halved until it fits and it is marked `metadataTruncated`; only a
bound too small for its identity fails, with `bounds_exceeded`.
When output shrinking drops messages, `nextCursor` resumes just above the
last message kept, and a single message keeps at least a halved `subject`
marked `metadataTruncated`.

The cursor is opaque and HMAC-bound to INBOX, its UIDVALIDITY, the next
unchecked UID and the Bridge login generation. One from another Croton run,
a modified one, a `search_mail` cursor or a message ID fails with `stale_id`
before any IMAP command; one issued before the Bridge session reopened as
another login, or under another UIDVALIDITY, fails with `stale_id`. A UIDNEXT
below the cursor fails with `unavailable`. None of these starts a new
baseline; call again without `cursor` for one. The cursor proves integrity,
not freshness: passing the same cursor again can report the same messages
again.

### `check_sent_message`

`check_sent_message` looks in Sent for possible copies of one message, for
example after a send returned `unknown`. It is a read, listed wherever the
reads are: on stdio always, even with writes off, and over HTTP to a grant
with `mail.read`. It sends no mail and changes nothing, and no result is a
reason to send again: a match is not proof of delivery, and `not_seen` is not
proof that nothing was sent.

It takes `subject` and `to`, both required, and optionally `cc` and `from`.
`subject` is 1 to 512 bytes with no line break. `to` is an ordered array of 1
to 10 mailboxes and `cc` an array of up to 9, all distinct and at most 10 in
all, under the address rules of [`send_mail`](#send_mail); `from` is one
mailbox. `bcc`, any other argument, an argument spelled in another case, or
an invalid mailbox fails with `invalid_argument`, and too many recipients or
too long a `subject` with `bounds_exceeded`, before any IMAP command.

On one Bridge login it sends a fresh `LIST`; the one selectable mailbox
marked `\Sent`, whatever its name, is Sent. None or several fail with
`not_found`, and no other name is tried. It opens Sent with `EXAMINE` and,
unless Sent is empty, finds its newest UIDs with at most 8 descending
`UID SEARCH` windows of 100 UIDs, then reads the headers of at most the 20
newest, newest first, each with one `BODY.PEEK[HEADER]` partial that stops
one octet past `bounds.maxHeaderBytes`. A closing `NOOP` must then be
answered whole, so a cut last reply fails the check. It never selects Sent
read-write, stores a flag, reads a body or connects to SMTP.

Headers are compared in Croton, not by IMAP `SEARCH`. A message matches when
its RFC 2047-decoded `Subject` equals `subject` exactly and its `To` names
exactly the mailboxes of `to`, in order. With `cc`, its `Cc` must name
exactly those mailboxes, in order, and `"cc": []` requires no `Cc`; without
`cc`, `Cc` is not compared. With `from`, its `From` must be that one mailbox.
Mailboxes compare with the domain in any case and the local part exactly;
display names, `Bcc` and other headers are ignored. A header longer than
`bounds.maxHeaderBytes` or malformed cannot match: the message is skipped and
the result is `truncated`. So is a message with a compared field that is
repeated, does not parse, holds a control character other than tab, holds an
encoded word that is malformed, longer than 75 characters, set apart from
other text by anything but spaces or tabs, or not valid UTF-8 on its own, or
decodes lossily (a charset name IANA does not list for MIME, non-ASCII bytes
under an ASCII name, or U+FFFD where the charset could not encode it
literally), or that differs only in the subject's outer
whitespace or a mailbox's case, as a rewritten copy might, unless another
compared field certainly differs.

The result is `{"status", "matches": [...], "inspected", "truncated"}`.
`status` counts matches among the `inspected` messages only: `not_seen` for
none, `matched` for one and `ambiguous` for more. `matches` holds up to three
of them, newest UID first, each with its opaque `id` and, when its single
`Date` header parses, `date` in RFC 3339 UTC. `truncated` is true when older
Sent mail may not have been inspected, a message was skipped, or more than
three messages matched; even when it is false, `matched` says nothing of mail
outside the inspected messages. A transport or protocol failure returns an
error, never `not_seen`, and the check is not retried on a new login.

### `apply_cleanup`

`apply_cleanup` applies the caller's latest preview's plan once. Local stdio
registers it unless writes are off, and only when `writes.groups` grants
`mail.organize`. Over HTTP, with writes on, it is listed and runs only for a
paired client whose grant holds both `mail.read` and `mail.organize`; a grant
with either alone, a grant without a client, and every grant with writes off
neither lists it nor runs it, and a call by name gets `access_denied` before
any IMAP command. It has `readOnlyHint: false`, `destructiveHint: false`,
`idempotentHint: true` and `openWorldHint: false`.

It takes exactly `planHandle`, `mailbox`, `uidvalidity`, `uids` and `action`.
`mailbox`, `uidvalidity` and `action` must equal the preview's, and `uids`
must list the preview's `would_apply` UIDs and no others, in the preview's
order. The server keeps only the latest plan of each client, for at most five
minutes: stdio has one client, and over HTTP each paired client has its own,
for at most 32 clients at once. A later preview by the same client with a
`would_apply` row replaces its plan; a preview with none, or one that
overlapped an apply, does not. A missing or malformed argument, or a different mailbox, UIDVALIDITY,
action, order or set of UIDs, fails with `invalid_argument` and leaves the
plan usable. A handle that is not the caller's current plan, because a later
preview replaced it, it expired, the server restarted, it was used or another
client holds it, fails with `stale_id` and leaves every plan as it was. Otherwise the plan is used up before any IMAP command, so of
simultaneous matching calls only one reaches Bridge.

The plan is bound to the login it was previewed under: if Bridge has since
logged in as another account, the call fails with `stale_id` before any
`SELECT` or `STORE`, even when the UIDs are the same. Over HTTP it is also
bound to the client that previewed it. The write then runs alone on the
one session; over HTTP it takes the write slot every paired client shares, so
a competing write gets `busy`. It selects the mailbox read-write and compares the fresh
UIDVALIDITY, failing with `stale_id` and writing nothing on a mismatch, and
sends one `UID FETCH` of `UID` and `FLAGS` to read each UID again. Then, in
order, each UID is reported as:

- `refused` with code `not_found`: the UID is gone; nothing is sent.
- `no_op`: the flag already has the target state, for example because
  another edit set it after the preview; nothing is sent.
- `applied`: Croton sent the action's one `UID STORE`, as the
  [triage writes](#triage-writes) do, Bridge completed it `OK`, a `NOOP`
  showed that reply whole, and a `UID FETCH` of the UID's flags then showed
  the target state.
- `unknown`, with a code: any other ending, such as a lost reply, a `NO` or
  `BAD`, or a reread without the UID or without the target state. Croton
  drops the session, never sends the `STORE` again, and reports every later
  UID as `not_attempted`.
- `not_attempted` with code `access_denied`: over HTTP, the bearer checked
  just before this UID's `STORE` was revoked or no longer holds both
  `mail.read` and `mail.organize`; nothing is sent for it or any later UID,
  which is `not_attempted`, and earlier outcomes are kept.

`applied` reports the flag Croton observed before and after its `STORE`, not
that the `STORE` alone caused it; the reread does not protect against other
clients. Croton keeps no undo data. After `unknown`, or any error, preview
again before another apply. A plan only shows that the apply names the
previewed selection; it is not approval, which the client must still obtain
for the exact payload.

## Triage writes

On stdio, unless the configuration sets `"writes": {"enabled": false}`,
fifteen more tools are registered, with `readOnlyHint: false` and
`openWorldHint: false`. With writes off, they do not exist and Croton sends no
write. A `writes.groups` list registers them only when it names
`mail.organize`. Calling an unregistered writer by name fails as an unknown
tool before Bridge is contacted (see
[INSTALL.md](INSTALL.md#limit-local-writes-by-group)). Croton
never sends or deletes mail, copies only to add a label with
[`apply_label`](#apply_label), stores `\Deleted` and expunges only to
remove one label with [`remove_label`](#remove_label), and creates, renames
or deletes only a folder or label with
[Mailbox management](#mailbox-management).

| Tool | Write | Hints |
| --- | --- | --- |
| `mark_read` | `UID STORE <uid> +FLAGS.SILENT (\Seen)` | idempotent, not destructive |
| `mark_unread` | `UID STORE <uid> -FLAGS.SILENT (\Seen)` | idempotent, not destructive |
| `star_mail` | `UID STORE <uid> +FLAGS.SILENT (\Flagged)` | idempotent, not destructive |
| `unstar_mail` | `UID STORE <uid> -FLAGS.SILENT (\Flagged)` | idempotent, not destructive |
| `move_mail` | `UID MOVE <uid> <destination>` | destructive |
| `archive_mail` | `UID MOVE` to the `\Archive` mailbox | destructive |
| `trash_mail` | `UID MOVE` to the `\Trash` mailbox; nothing is deleted | destructive |
| `restore_from_trash` | `UID MOVE <uid> <destination>` from the `\Trash` mailbox | destructive |
| `mark_spam` | `UID MOVE` to the `\Junk` mailbox | destructive |
| `unmark_spam` | `UID MOVE <uid> INBOX` from the `\Junk` mailbox | destructive |
| `apply_label` | `UID COPY <uids> <label>` to one `Labels/` mailbox | not idempotent, not destructive |
| `remove_label` | `UID STORE <uid> +FLAGS.SILENT (\Deleted)`, then `UID EXPUNGE <uid>`, in one `Labels/` view | not idempotent, destructive |
| `create_mailbox` | `CREATE <name>` of one `Folders/` folder or `Labels/` label | not idempotent, not destructive |
| `rename_mailbox` | `RENAME <name> <newName>` within `Folders/` or within `Labels/` | not idempotent, destructive |
| `delete_mailbox` | `DELETE <name>` of one empty `Folders/` folder or any `Labels/` label | not idempotent, destructive |

Each STORE adds or removes its one flag only, and `remove_label`'s only adds
`\Deleted`: `\Seen`, `\Flagged` and every
other flag a message already has are otherwise left as they are. No tool takes
a flag argument.

Annotations describe the tools; they neither prompt for nor prove approval.
Croton cannot verify that a human approved a call. The client owns approval,
and each tool description asks the model to call only for an exact payload the
user approved.

### Arguments

All but `apply_label`, `remove_label` and the
[mailbox management](#mailbox-management) tools take exactly `mailbox`, `uidvalidity` (positive 32-bit) and `uids`
(1 to 50 distinct positive 32-bit UIDs); `move_mail` and `restore_from_trash`
also take `destination`. There is no approval, ordinal or opaque-ID argument. A missing,
null, zero, out-of-range, duplicate or unknown value fails the request with
`invalid_argument` before any IMAP command. So does a destination that is
empty, over 512 bytes, not UTF-8, or contains a control character, `*` or `%`.

### Behaviour

1. The source mailbox is selected read-write on the one session and its fresh
   UIDVALIDITY compared with `uidvalidity`. A mismatch fails with `stale_id`
   and nothing is written.
2. UIDs are handled one at a time in input order. `UID SEARCH` confirms the
   UID is present before its one write.
3. `move_mail` and `restore_from_trash` refuse every UID as `unsupported`,
   before any IMAP command, when `destination` equals the source; every move
   tool refuses every UID, before any LIST or write, when the server lacks
   `MOVE`. No COPY, STORE or
   EXPUNGE fallback exists.
4. Before each UID, move tools resolve the destination from a fresh
   `LIST "" "*"` on that session. `move_mail` needs exactly one listed match
   (INBOX case-insensitively, others exactly) that is selectable (not
   `\Noselect`, `\NonExistent`, `\All` or `\Flagged`) and is INBOX, under
   `Folders/`, or a hierarchy root carrying `\Sent`, `\Drafts`, `\Junk`,
   `\Archive` or `\Trash`. `Labels/` and everything else are refused.
   `archive_mail` and `trash_mail` map the one mailbox carrying `\Archive` or
   `\Trash`, which must pass the same rules and is never `All Mail` or
   `Starred`; none or several holders, or a holder equal to the source, is
   `unsupported` for that UID and every later one.
5. `restore_from_trash` needs the same fresh `LIST` to show that the source
   is the one selectable `\Trash` holder, at any hierarchy level, that is not
   a virtual view, `All Mail` or `Starred`. Nonselectable holders are
   ignored. A mailbox only named Trash, several selectable holders, or none
   is `unsupported` for that UID and every later one. Its destination must be exactly INBOX or a `Folders/` folder
   without `\Sent`, `\Drafts`, `\Junk`, `\Archive` or `\Trash`; anything
   else is `unsupported` the same way. It never infers the original folder
   and never restores labels.
6. `mark_spam` needs the same fresh `LIST` to show that the source is exactly
   INBOX or a `Folders/` folder without `\Sent`, `\Drafts`, `\Junk`,
   `\Archive` or `\Trash`. Its destination is the one selectable `\Junk`
   holder, at any hierarchy level, that is not a virtual view, `All Mail` or
   `Starred`; nonselectable holders are ignored, and a mailbox only named Spam
   or Junk is never the destination. The first
   UID's Junk mailbox is kept for the call: a later `LIST` that shows a
   different holder, several selectable holders or none, or no longer shows
   an ordinary source is `unsupported` for that UID and every later one.
   `unmark_spam` needs the source to be that same `\Junk` holder, at any
   hierarchy level, and moves only to INBOX. Neither tool takes a destination
   or falls back to another mailbox, and `unmark_spam` never infers an
   earlier folder.

### Result

`{"results": [{"uid", "outcome", "code"}]}`, one row per UID in input order:

- `applied`: the STORE or MOVE returned OK.
- `refused`: the UID is gone (`not_found`) or the server answered NO or BAD
  (`unavailable`); later UIDs continue. An unsupported destination or missing
  `MOVE` is `unsupported` and refuses that UID and every later one.
- `unknown`: the connection dropped or the command deadline expired after
  dispatch. The session is discarded, nothing is retried, and every later UID
  is `not_attempted`. Run a fresh read before any new call.
- `not_attempted`: never dispatched. A failing presence check or move `LIST`
  marks that UID and every later one `not_attempted`; earlier writes stay
  applied. A move call with nothing applied yet fails whole with that code.

Each IMAP step runs under `imap.commandTimeoutMs`, so a batch is bounded.

### `apply_label`

`apply_label` adds one existing label to one message, or to up to 50
messages of one mailbox, and moves nothing. It takes `label`, the exact
`Labels/` name `list_folders` shows, where `*` and `%` are ordinary
characters, and exactly one of:

- `messageId`, an opaque ID from `search_mail` or another read, or
- `messageIds`, 1 to 50 distinct such IDs, all issued for the same INBOX or
  `Folders/` mailbox in the same UIDVALIDITY. INBOX matches in any case.

The input schema requires `label` and exactly two properties, so it admits
exactly one of `messageId` and `messageIds`.

A missing, empty or unknown argument, both `messageId` and `messageIds` or
neither, more than 50 `messageIds`, a repeated ID, IDs from more than one
mailbox or generation, or a label over 512 bytes or with a control
character, fails with `invalid_argument` before any IMAP command. A
`messageId` call keeps the 64 KiB frame and 24 KiB argument limits of other
tools. A `messageIds` call may use an 80 KiB stdio frame or HTTP request
body, which, compactly encoded, holds 51 IDs of the longest kind Croton
issues, so an oversize batch still reaches the tool and is refused there. The limit counts bytes
before JSON decoding, so a batch whose IDs escape enough characters is
refused by the transport as an oversize frame first. Croton never
takes a message or the label from a sender name, subject or other mail
content, and never creates or removes a label.

The steps below run once for the source and the label, and steps 1, 4 and 5
check each message in request order. A message settled by a check gets no
COPY, and the rest go in one COPY.

On one session, under the shared write slot, every check is read-only:

1. The IDs' source is opened with `EXAMINE` and its fresh UIDVALIDITY
   compared. An ID this process did not issue fails with `stale_id`. A UID
   whose account is not the account that issued it, whose source changed
   generation or emptied, or that is no longer present, including in a
   source emptied before the UID search, which Bridge answers with NO and a
   read-only `STATUS` then shows empty, fails with `stale_id` for
   `messageId` and is reported as `{"outcome": "stale_id"}` for that message
   of `messageIds`.
2. One fresh `LIST "" "*"` must show the source is exactly INBOX or a
   `Folders/` folder without `\Sent`, `\Drafts`, `\Junk`, `\Archive`,
   `\Trash` or `\Important`. A label view, `All Mail`, Trash and every other source fail
   with `unsupported`.
3. The same `LIST` must show exactly one selectable entry named `label`,
   `/`-delimited, under `Labels/` and without any of those role attributes.
   A missing or bare name such as `Work`, a name listed more than once, a case
   variant, a `Folders/` lookalike, the `Labels` root, and a nonselectable or
   role-carrying label fail with `unsupported`.
4. Bridge re-adds a label the message already carries by first removing it
   through Proton, which can leave it removed. So Croton reads the message's
   `RFC822.SIZE` and the one `X-Pm-Internal-Id` Bridge sets on it,
   `EXAMINE`s the label and, unless it is empty, searches it with `LARGER`
   and `SMALLER` for messages of exactly that size, which Bridge answers
   without reading any message. It never searches the label by header,
   which would make Bridge read every message in it, and reads the
   `X-Pm-Internal-Id` of at most the first `bounds.maxSearchResults`
   same-size messages Bridge lists, so a label of any size is checked. A
   message found there gets no COPY and the result is
   `{"outcome": "already_labelled"}`. A label with more messages of that
   size than `bounds.maxSearchResults` that does not show the message among
   the first ones read, a same-size search response over its read bound, or a
   same-size message whose header is over `bounds.maxHeaderBytes`, gets no
   COPY and the result is `{"outcome": "label_state_unknown"}`. A same-size
   message read there whose `X-Pm-Internal-Id` is missing, repeated or
   malformed cannot be ruled out, but the remaining same-size messages
   within the bound are still read: if one of them is the message, the
   result is `{"outcome": "already_labelled"}`, and otherwise it is
   `{"outcome": "label_state_unknown"}` with no COPY. Such an
   `X-Pm-Internal-Id` on the message itself fails with `unsupported`.
   Messages of `messageIds` that share a size share one search, whose
   same-size messages are read until each of them is found. A read over its
   bound ends the session, so every message not yet settled is then
   `label_state_unknown`.
5. When step 4 finds the label does not hold the message, a `STATUS` of the
   label must show the UIDVALIDITY step 4 examined. If another mailbox took
   the label's name during step 4, the result is
   `{"outcome": "label_state_unknown"}` for every message left, with no COPY.
   The source is then `EXAMINE`d again. If that succeeds, a changed
   generation, a UID no longer present or a source emptied before the UID
   search, which Bridge answers with NO, is `stale_id` as in step 1. A
   source this `EXAMINE` refuses is, for `messageIds`, `stale_id` for every
   message left when one complete `LIST "" "*"` then does not show it, as
   for step 1 below; otherwise, and always for `messageId`, the call fails
   with the refusal's error code. Bridge resets a message's flags to the
   ones it rebuilds from Proton once a label change syncs, and Proton holds
   only what Bridge writes through: `\Seen`, `\Flagged` and the
   `$Forwarded` and `Forwarded` pair, always set together. Bridge rebuilds
   `\Answered` from Proton's reply metadata. So Croton then reads the
   message's `FLAGS`, and one that also carries a keyword, `\Draft` or only
   one of the forwarded pair, which Bridge may hold only locally and would
   clear or complete, fails the whole call with `unsupported` and no COPY. `\Answered`, `\Deleted` and
   `\Recent` are allowed. Proton does not hold an `\Answered` that an IMAP
   client stored or removed: Bridge keeps that change only locally, and IMAP
   shows it the same as one that matches Proton's reply metadata. When the
   label syncs, Bridge sets `\Answered` from that metadata again, so a stored
   one on a message without a Proton reply is cleared and a removed one on a
   replied message returns. A message step 4 settled skips these checks and
   keeps its outcome whatever flags it carries.
6. Only then is the source selected read-write, which Bridge requires for
   COPY and which clears Bridge's `\Recent` flags in that mailbox. A remote
   call submits that `SELECT` through the same authorization check as the
   COPY, so it is sent only while the bearer is authorized; a call that ends
   in steps 1 to 5 or is denied here leaves them. The generation and UIDs are checked
   again, as in step 5, and a last `STATUS` of the label must still show the UIDVALIDITY
   step 4 examined, or the result is `{"outcome": "label_state_unknown"}`
   for every message left, with no COPY. Then one `UID COPY <uids> <label>`
   of the UID set of every message left is sent through the same
   one-command dispatch guard as a native MOVE, so no other command can leave
   the session while it is in flight. There is no MOVE, STORE, EXPUNGE or
   COPY to a folder: the message keeps its folder, UID, persistent flags and
   other labels, including after Bridge resets its flags as the label
   syncs, except an `\Answered` that differs from Proton's reply metadata,
   as step 5 describes.

For `messageIds`, even with one entry, a `FETCH` in steps 4 or 5 that
completes without a requested message's row, as when another client moved
it after its UID check, ends the session. Croton then confirms each UID on a
fresh session, reports one that is gone as `stale_id`, and runs the steps
again for the rest before any COPY; if none is gone, the call fails with
`unavailable`. A source that step 1's `EXAMINE` refuses, and that one
complete `LIST "" "*"` then does not show, as after another client renamed
or deleted it, is `stale_id` for every entry; otherwise the call fails with
the `EXAMINE` error. For `messageId`, both fail with `unavailable`.

The `already_labelled` and `label_state_unknown` outcomes above, including
the `label_state_unknown` of every message a bounded scan leaves unsettled,
and a `stale_id` reported for one message of `messageIds`, are results, not
errors: the call succeeds, so read each message's row. Every other failure
above is a tool error for the whole call and sends no COPY. One that follows the
read-write `SELECT`, such as a source changed in between or a timeout during
the last UID check, may already have cleared `\Recent` in the source. A remote bearer is
checked at dispatch, as the read-write `SELECT` is submitted and again as
the COPY is submitted; a denial is `access_denied` with no COPY sent. Each
step's IMAP commands share one `imap.commandTimeoutMs` for each requested
message, and each command, or UID check, still has one
`imap.commandTimeoutMs` of its own. Every pass of a `messageIds` call,
including the passes that run the steps again after a missing `FETCH` row,
shares one budget of 2n + 1 times `imap.commandTimeoutMs` for n IDs; checks
that outlast it fail the call, with no COPY sent. Over HTTP, a `messageIds` call of n
IDs shares 2n + 2 times `imap.commandTimeoutMs` across reading the
request, queuing and execution: one to open the source, one for each requested message in
steps 1 to 3 and again in steps 4 to 6, and one for the COPY and its
readback. Its response may take that long plus two seconds. A `messageId`
call keeps the one `imap.commandTimeoutMs` every remote tool call shares,
also counted from the start of the request.

For `messageId`, the result is `{"outcome": ..., "code": ...}`. For
`messageIds`, it is `{"results": [{"messageId": ..., "outcome": ...,
"code": ...}, ...]}`, one row for every requested ID in request order, with
`already_labelled`, `label_state_unknown` or `stale_id` for a message the
checks settled. Once the COPY is sent, each copied message is:

- `applied`: the COPY returned a complete tagged OK line with a `COPYUID`
  naming the message's UID, the label UIDVALIDITY the checks verified and one
  new label UID for each source UID it names, and the source still holds the
  message. Croton follows the OK with one `NOOP`, which completes only once
  that line has ended, then, on the same session, `EXAMINE`s the source,
  which changes no flag, checks each such UID with one `UID SEARCH`, and
  sends one more `NOOP`, which completes only once the last search's tagged
  line has ended. The COPY, its `NOOP` and this readback share the COPY's
  one `imap.commandTimeoutMs`. The readback detects a source that changed by
  then; it cannot prevent a later change.
- `unknown`: anything else. A `COPYUID` proves the label received a copy,
  not that the source kept the message, so a UID the readback no longer
  finds, or a source that shows another UIDVALIDITY or is empty
  (`unavailable`), is `unknown` while the rest are `applied`. A readback
  that fails, as when its connection drops (`unavailable`), even inside a
  search's tagged line before its final newline, or its deadline
  expires (`timed_out`), leaves every copied message `unknown`. Bridge
  applies the label through Proton before it updates its own state, so even
  a NO or BAD (`unavailable`) may follow an applied label, as may a dropped
  connection (`unavailable`), even inside an otherwise matching tagged OK
  line before its final newline, or an expired command deadline
  (`timed_out`). An OK without a `COPYUID` naming
  the message's UID (`unavailable`) may have copied nothing, as when another
  client moved the message after the last UID check, even when the same
  `COPYUID` names other messages of the call, which are `applied` when the
  readback finds them. An OK whose `COPYUID` names another label
  UIDVALIDITY (`unavailable`) went to a mailbox that took the label's name
  after the last `STATUS`. The session is discarded unless the COPY and its
  readback both completed and the `COPYUID` named every copied message. The
  COPY is never replayed. Run a fresh read before any new call.

Croton's check and Bridge's COPY are separate steps, and three races between
them are accepted. A label change from another Proton client that Bridge
syncs between them can still make Bridge remove and re-add that label, and a
failed re-add then leaves it removed. A flag that another client stores
after Croton reads `FLAGS` and that Proton does not hold, such as a keyword,
is cleared when the label syncs. Bridge also resolves the label name
again for the COPY, so a replacement label that takes the name after the last
`STATUS` receives the message. Croton cannot prevent that; it detects it only
after the write, from a `COPYUID` naming another UIDVALIDITY, and reports
`unknown` with no replay.

### `remove_label`

`remove_label` removes one existing label from one message and moves
nothing. It takes exactly `messageId`, an opaque ID that `search_mail` or
another read issued in that label's own `Labels/` view, as `list_folders`
shows it. There is no `mailbox`, `label` or UID argument: Croton never
translates a folder UID into a label UID and never takes another mailbox
from the caller or from mail content. A missing, empty or unknown argument,
including a differently cased name such as `messageID`, fails with
`invalid_argument` before any IMAP command. Croton never deletes
mail or a label, and never removes a folder, Trash or Drafts membership.

With the pinned Bridge v3.27.2, Gluon keeps `\Deleted` per mailbox, so the
STORE marks only the label view's UID, and a `UID EXPUNGE` there asks Bridge
to remove the message from that one mailbox, which for a user label is one
Proton unlabel of that label. The message keeps its folder, its other labels
and their UIDs. Bridge deletes mail permanently only when it is expunged from
Trash or Drafts, which is why the view must be a user label each time Croton
checks.

On one session, under the shared write slot:

1. The ID's view is opened with `EXAMINE` and its fresh UIDVALIDITY
   compared. An ID this process did not issue, one whose account is not the
   account that issued it, a changed generation, an emptied view or a UID no
   longer present fails with `stale_id`.
2. Bridge must advertise `UIDPLUS` itself, so the expunge can name the one
   UID and never another `\Deleted` message in the view. Without it the call
   fails with `unsupported`, even when `IMAP4rev2` implies `UID EXPUNGE`.
3. One fresh `LIST "" "*"` must show the view is exactly one selectable,
   `/`-delimited entry under `Labels/` without `\Sent`, `\Drafts`, `\Junk`,
   `\Archive`, `\Trash` or `\Important`. INBOX, a `Folders/` folder, Trash,
   `All Mail`, a role-carrying label and every other view fail with
   `unsupported`, with nothing written.
4. Bridge resets a message's flags from Proton once a label change syncs, as
   for [`apply_label`](#apply_label), so Croton reads the message's `FLAGS`
   in the view, and one that also carries a keyword, `\Draft` or only one of
   the forwarded pair fails with `unsupported`. `\Answered`, `\Deleted` and
   `\Recent` are allowed. Proton does not hold an `\Answered` that an IMAP
   client stored or removed, and IMAP shows it the same as one that matches
   Proton's reply metadata. When the removal syncs, Bridge sets `\Answered`
   from that metadata again in the message's folder and remaining label
   views, so a stored one on a message without a Proton reply is cleared and
   a removed one on a replied message returns.
5. Only then is the view selected read-write, which Bridge requires for the
   STORE and which clears Bridge's `\Recent` flags in that view. The
   generation and UID are checked again, and a last fresh `LIST` must still
   show the exact user label, or the call fails with `stale_id` or
   `unsupported` with no STORE. That `LIST` is the last command before the
   STORE. go-imap returns it before it reads its tagged line's end, so
   Croton waits until that line itself is read to its line feed, and sends
   the STORE right after it, with no other command or round trip in between.
   A `LIST` reply that is cut or stalls before then fails with `unavailable`
   or `timed_out`, with no STORE.
6. One `UID STORE <uid> +FLAGS.SILENT (\Deleted)` is sent, then, once its
   complete tagged OK is read, one `UID EXPUNGE <uid>`. Each goes through the
   same one-command dispatch guard as a native MOVE, so no other command,
   including a plain `EXPUNGE`, can leave the session while it is in flight.
   go-imap reports a tagged OK, NO or BAD before it reads the line's end, so
   Croton follows each with one `NOOP`. The write's status counts only once
   its line is known to have ended: Bridge answers that `NOOP` with OK, NO
   or BAD and that answer's own line is read to its line feed, or, when the
   `NOOP` gets no whole answer, the write's own tagged line was read to its
   line feed, even if part of another response followed. The `NOOP`'s own
   status never replaces the write's, and the EXPUNGE is never sent after a
   STORE whose `NOOP` got no whole answer.
7. After the EXPUNGE's complete OK, one fresh `UID SEARCH` of the view must
   no longer find the UID. An untagged `EXPUNGE` names a sequence number,
   not a UID, and may report another client's removal, so neither the OK
   nor its untagged responses show the label left this message. The search's
   tagged reply, or that of the `STATUS` that follows Bridge's NO to a search
   of an emptied view, counts only once complete, shown by one more `NOOP` as
   in step 6. That `STATUS` names the view, so it shows the removal only when
   the view is empty in the ID's own UIDVALIDITY.

A remote bearer is checked at dispatch, as the read-write `SELECT` is
submitted, as the STORE is submitted and again as the EXPUNGE is submitted.
A denial before the STORE is `access_denied` with nothing written, and a
STORE that never reached Bridge because the connection had already ended
fails with `unavailable` or `timed_out`, also with nothing written. Once the
STORE is sent, the result is `{"outcome": ..., "code": ...}`:

- `applied`: both returned a complete tagged OK, and the fresh `UID SEARCH`
  of the view, with its tagged reply complete, no longer finds the UID.
- `refused`: the STORE was answered with a complete NO or BAD
  (`unavailable`), even if the deadline expired once it was read or its
  `NOOP` then stalled past the deadline. No EXPUNGE is sent.
- `partial`: the STORE returned a complete OK, but the EXPUNGE was answered
  with a complete NO or BAD (`unavailable`), even if the deadline expired
  once it was read or its `NOOP` then stalled past the deadline, or the
  EXPUNGE never reached Bridge: the bearer was denied (`access_denied`), the
  connection ended or stalled before the STORE's `NOOP` got a whole answer,
  or it ended after that answer and before the EXPUNGE was written
  (`unavailable` or `timed_out`). The marker was acknowledged but the removal was not
  confirmed, and Croton does not clear the marker. Bridge unlabels through
  Proton before it answers, so even after a NO the label may already be
  gone. Check the current label view before acting on this result.
- `unknown`: anything else, such as a dropped connection (`unavailable`),
  even inside an otherwise complete tagged OK, NO or BAD before its final
  newline, or
  an expired command deadline (`timed_out`), at either write. After an
  uncertain STORE no EXPUNGE is sent. An OK to the EXPUNGE is also unknown
  when the connection then ends before the `UID SEARCH` reply is complete,
  even after the search's result and inside its tagged OK, when the search
  still finds the UID (`unavailable`), as when another client cleared the
  marker first, or when the search is refused and the `STATUS` that follows
  shows the view's name now holds another generation (`unavailable`), as
  when the label was renamed and another took its name. An EXPUNGE written
  to a connection that then ended is also unknown, since Bridge may have
  read it.

Neither write is ever replayed or undone. The session is kept only after a
denial, which sends nothing, or an `applied`, and is otherwise discarded. Run a fresh read before any new call. Another client
that stores a flag Proton does not hold after Croton reads `FLAGS` still has
it cleared when the removal syncs, and Croton cannot prevent that.

### Mailbox management

`create_mailbox`, `rename_mailbox` and `delete_mailbox` manage Proton folders
and labels, the `Folders/` and `Labels/` mailboxes `list_folders` shows with
kind `folder` and `label`. They move, copy, flag or delete no mail, and
change no folder colour or notification setting.

| Tool | Arguments | Write |
| --- | --- | --- |
| `create_mailbox` | `name` | one `CREATE <name>` |
| `rename_mailbox` | `name`, `newName` | one `RENAME <name> <newName>` |
| `delete_mailbox` | `name` | one `DELETE <name>` |

Each argument is a full, exact mailbox name of at most 512 bytes:
`Folders/` followed by a folder name, which may be nested as
`Folders/Parent/Child`, or `Labels/` followed by a flat label name. Bridge
creates a missing parent folder of a new name with the one `CREATE` or
`RENAME`. `*` and `%` are ordinary characters: names are compared exactly
with the listing and never used as a `LIST` pattern.
The calls fail with `invalid_argument` before any `CREATE`, `RENAME` or
`DELETE` for:

- a missing, empty or unknown argument, including a differently cased name
  such as `Name`, a name over 512 bytes, one that is not UTF-8, including an
  unpaired surrogate escape such as `\ud800`, or contains a control
  character, or one with an empty or blank part such as `Folders/A//B` or
  `Folders/A/ `;
- INBOX, Sent, Drafts, Trash, Spam, Archive, All Mail, Starred and every
  other name outside `Folders/` and `Labels/`, and the `Folders` and
  `Labels` roots themselves;
- a nested label such as `Labels/A/B`;
- a `rename_mailbox` whose `newName` is under the other root, that would
  put a folder below itself, or that would move a folder below `name` onto
  a name Proton would see as another listed folder's, such as
  `Folders/Kept` to `Folders/Gone` while `Folders/Kept/Old` and
  `Folders/Gone/Old` are listed;
- a new name, or a missing parent folder Bridge would create with it, that
  Proton would see as a listed mailbox's name, including a `newName` that
  Proton sees as `name`; a change of case only of `name` is allowed.
  Proton ignores case and the spaces around each part, a folder conflicts with the folders
  beside it, and labels and top-level folders share one set of names: while
  `Labels/Travel` exists, `Labels/ travel`, `Folders/Travel` and, without a
  `Folders/Travel` folder, `Folders/Travel/Receipts` are refused, but
  `Folders/Trips/Travel` is not;
- a new name below a listed mailbox that is neither a role-free, selectable
  `Folders/` folder nor a placeholder: the role-free, nonselectable
  `Folders/` entry Bridge lists for a missing parent folder while a folder
  below it is still listed. A placeholder is no mailbox, so it never
  conflicts with a new name, and a new name may be the placeholder's own;
- an existing `name` that carries `\Sent`, `\Drafts`, `\Junk`, `\Archive`,
  `\Trash` or `\Important`, is not selectable, or is listed twice;
- a `delete_mailbox` of a folder that holds messages or has a folder below
  it.

The checks that names alone show run before any IMAP command. The others use
one fresh `LIST "" "*"` and, for a folder `delete_mailbox`, one read-only
`STATUS` of that folder, sent last before the `DELETE`. A `name` that the
`LIST` does not show fails with `not_found`. A Bridge login that changed
since the call queued fails it with `stale_id` before the `LIST`, as for
every write that does not continue a preview's session.

`rename_mailbox` keeps a folder's messages and the folders below it, which
Bridge renames with it, and keeps a label on its messages. `delete_mailbox`
deletes a label whatever it holds: Proton removes the label from its
messages, which stay in their folders and keep their other labels.

A folder is deleted only when the `STATUS` shows it empty, but that shows
only what this Bridge login sees. In Bridge's split-address mode a folder is
shared by every address while each login sees only its own address's
messages, and Bridge applies changes made elsewhere only once it next polls
Proton's events, so a folder can still hold messages the `STATUS` does not
count. Another client can also file mail into it between the `STATUS` and
the `DELETE`. Deleting such a folder takes it off those messages, which stay
in All Mail; Croton cannot see or prevent that.

The write goes through the same one-command dispatch guard and confirming
`NOOP` as `remove_label`'s STORE, under the shared write slot. A remote bearer
is checked at dispatch and again as the write is submitted; a denial is
`access_denied` with nothing written, and a write that never reached Bridge
fails with its code, such as `unavailable` or `timed_out`, also with nothing
written. Once it is sent, the result is
`{"outcome": ..., "code": ...}`:

- `applied`: Bridge returned a complete tagged OK, even if the connection
  then ended.
- `refused`: Bridge returned a complete NO or BAD (`unavailable`), for
  example when another client took the new name after the `LIST`.
- `unknown`: the connection dropped or the command deadline expired before a
  complete reply (`unavailable` or `timed_out`).

The write is never replayed. After `unknown`, run `list_folders` before any
new call.

## Errors

Every failure is `{"error": {"code": ...}}` with `isError: true` and one code
from `invalid_argument`, `not_found`, `stale_id`, `bounds_exceeded`,
`timed_out`, `canceled`, `unavailable`, `unsupported` or `internal`. HTTP tool
admission also uses `access_denied` and `busy`, and `save_attachment` on
either transport returns `busy` while another save holds the export
directory and `cleanup_failed` when a failed save leaves its temporary file.
`unsubscribe` also returns `no_one_click` and `refused_address`.
`create_draft`, `create_forward_draft`, `edit_draft` and `send_draft` also
return `sender_not_approved` when sender authorization refuses a valid
explicit `from`.
`create_draft`, `create_forward_draft`, `edit_draft`, `send_draft`, `send_mail_with_attachments`,
`reply_mail_with_attachments`, `forward_with_attachments` and
`reply_all_mail` with `partIds` add only
`encodedBytes`, beside `bounds_exceeded`, for a message fixed over
24,000,000 octets.
Unknown
errors and handler panics collapse to `internal`; no error text, credential,
endpoint or mailbox data reaches the client.

## Audit

With `"audit": {"enabled": true}`, each tool call writes one stderr line with
only `event` (`tool_call`), `tool`, `outcome`, `code` and `truncated`, and,
over HTTP, `client_id` and `client_name`: the ID and self-reported name of the
client whose bearer HTTP admitted, even when the bearer lapses before
dispatch. `client_name` is empty when the client registered no name, and
`client_id` is empty only for a bearer issued before client IDs. Arguments, mailbox names, message IDs, subjects,
addresses and error text never appear. `outcome` is `ok` or `error`, except
for sends and drafts. A triage
call that returns per-UID rows logs `ok`; its UIDs and row outcomes are not
logged.

A send, `create_draft` or `create_forward_draft` call rejected before its write, for an argument,
bound or sender authorization failure, logs `error` with its code. Stdio
`send_forward` is the exception:
its approval step checks the submitted arguments against the prepared
preview, and any failure there, including `invalid_argument`,
`bounds_exceeded`, `unsupported` and `unavailable`, logs `refused` without a
code. The tool response still carries the code.

An HTTP write call refused at admission logs `error` with its code,
`access_denied` or `busy`. A stdio call to a tool that write policy leaves
unregistered gets an unknown tool error from the SDK before Croton's handler
runs, so it writes no audit line.

For a send, once the MIME is fixed, a failure that Croton detects before the
final dot logs `refused` with its code, such as a changed login, a closed
session, an access denial or a full quota. When Bridge itself declines the
send, by failing the connection, sign-in, `MAIL FROM`, `RCPT TO` or `DATA`,
the line logs `not_submitted` without a code.

For `create_draft` and `create_forward_draft`, an access denial and, once
From and the MIME are fixed, a failure before the `APPEND` starts, such as a
changed login, a closed session or an unusable Drafts target, log `refused`
with its code. Looking up the login, including reopening a closed session, reading the forwarded message or any selected files and
fixing the MIME come earlier, so a failure there logs `error` with its code. An `APPEND` that fails
otherwise before its final byte logs `not_saved`.

`edit_draft` logs `error` with its code for arguments refused before any
Bridge command, malformed or over a bound, such as an oversize `subject` or
`text` or more than ten `attachments`, for a failed login lookup and for an
unapproved `from`. It
logs `refused` with its code for every other refusal before the `APPEND`
starts, including a foreign, mismatched or repeated file choice, a file or
original that cannot be read, a selection over its section budget and an
oversize replacement. Otherwise it logs as
`create_draft` does. Its line logs the replacement's outcome only; the
original's outcome is not logged.

`unsubscribe` logs `error` with its code for a refusal before it chooses a
method, such as malformed arguments, a stale ID, `unsupported` or
`no_one_click`, and for a one-click call that writes no request, such as
`refused_address`, `access_denied` or `unavailable`. A one-click call that
writes any of its request logs `posted` or `unknown`. Once a `mailto:` target is chosen, the call logs exactly as a
send does from that point, with
`error` for a command refused before the MIME is fixed and `refused` with
its code for a failure Croton detects before the final dot, such as
`quota_reached`. The HTTP status, the target and the command are never
logged.

`discard_draft` logs `error` with its code for malformed arguments,
`refused` with its code when the call ends with no `MOVE` sent, and
otherwise the result's `outcome`, `applied` or `unknown`.

Otherwise the line logs the result's `outcome`: `accepted`, `not_submitted`
or `unknown` for a send, and `accepted`, `not_saved` or `unknown` for
`create_draft` and `create_forward_draft`.

HTTP also writes one line per OAuth step, with only `event`, `outcome`,
`reason`, `client_id`, `client_name` and `redirect_uri`, each present only
where it applies. `client_name` is the self-reported name, left out when the
client reported none. `redirect_uri` is cut to its scheme and host: its user
information, path, query and fragment, which can carry credentials, never
appear, and it is left out when the URI does not parse, has no host or
exceeds 2,048 bytes. No line holds a client secret, access or refresh token,
authorization code, PKCE verifier or challenge, finish proof,
comparison code, `state` or message content.

| `event` | Written when | Fields |
| --- | --- | --- |
| `oauth_register` | a registration is accepted (`outcome` `accepted`) or rejected (`rejected`) | `client_id` once accepted, `client_name`, `reason` once rejected, and `redirect_uri` when the request names exactly one readable redirect URI, or, once accepted, when exactly one redirect was kept; a rejected body is read leniently for these up to its first malformed member, and a body over 64 KiB up to that limit, keeping a field named once there, where a name followed by a malformed value counts |
| `oauth_redirect_dropped` | a registration dropped a redirect URI, one line per dropped redirect after its `oauth_register` line, whether accepted or rejected | `client_id` once accepted, `client_name`, `redirect_uri` |
| `oauth_pairing_window` | `croton-mcp pair` opens a pairing window | none |
| `oauth_authorize` | an authorization request is accepted for sign-in (`accepted`) or refused before review (`rejected`) | `reason` once rejected, and `client_id`, `client_name` and the requested `redirect_uri` when the query names the client once and it holds a pending registration or is paired; a malformed query names the redirect only when it appears once, and its refusal never waits for a mail write |
| `oauth_approve` | the owner approves a request in the terminal or from the tailnet | `client_id`, `client_name`, `redirect_uri` |
| `oauth_deny` | the owner denies a request from the tailnet | `client_id`, `client_name`, `redirect_uri` |
| `oauth_exchange` | an authorization code is exchanged for tokens | `client_id`, `client_name`, `redirect_uri` |
| `oauth_refresh` | a refresh token is exchanged | `client_id`, `client_name` |
| `oauth_token_refused` | the token endpoint refuses a request | `reason`; `client_id` and `client_name` of the client a refused refresh authenticated, a public client counting as authenticated only when it sent a refresh token of its own pairing, with `client_name` left out for a client paired before client listing; otherwise `client_id` and `client_name` when the form's single `client_id` and the Basic header name exactly one pending or paired client between them, even when the request is malformed or has another content type or a query string, and from the fields read in full when its body is over 64 KiB, and neither when they name two; and the grant's `redirect_uri` when a code, its client and its verifier matched, whatever redirect or resource the request sent and whether or not the client is named |
| `oauth_unpair` | `croton-mcp unpair` removes a client from the running server | `client_id`, `client_name` |

A rejected registration's `reason` is `body` for a request body that is not
JSON of the supported field types, is over 64 KiB or names an empty
`token_endpoint_auth_method`, or a request with another content type or a
query string, with the `client_name` and redirect when readable,
`no_window` when no pairing window is open and tailnet approval is off,
`pending_limit` when the window or the tailnet lane already holds its
pending registrations, `redirect` for a missing or excess redirect URI or
when no redirect remains after the invalid ones are dropped, `client_name` for a name over 256 bytes, `auth_method`,
`application_type`, `grant_types` or `response_types` for an unsupported
value of that field. A `client_name` over 256 bytes is left out of any line.
A refused authorization's `reason` is `client` for a client without a
pending registration or with a request already pending, `pending_limit` when
five authorization requests are already pending, `request` for
a malformed or repeated parameter, a wrong PKCE method or challenge, response type or
resource, `redirect` for a redirect URI the client did not register,
`scope` for an unsupported scope and `tailnet_scope` for a write scope
requested where only the tailnet can approve. A refused token request's
`reason` is the error code the endpoint answered: `invalid_request`,
`invalid_client`, `invalid_grant`, `invalid_scope`, `server_error`, or
`too_large` for a body over 64 KiB. Behind the public listener, a
registration, authorization or token request that the public rate limit
refuses with HTTP 429 writes its `oauth_register`, `oauth_authorize` or
`oauth_token_refused` line with `reason` `rate_limit` and no client fields,
since the limit reads nothing of the request. An `unpair` run while the
server is stopped writes no line.

Every Bridge operation takes the adapter's operation gate. Each read leases
one of `bounds.readSessions` Bridge connections (default 1), so up to that
many reads run at once, each with its own selected mailbox. A write waits
for every read to finish and then runs alone, and once a write is queued,
later reads queue behind it. A submission holds the Bridge session from its
lease to its final SMTP reply: up to `imap.commandTimeoutMs` before SMTP,
then up to the draft save allowance of [`send_mail`](#send_mail), so
operations queued behind it may wait that long. A write that does not continue a preview's
session runs under the Bridge login that was current when it queued: if a
connection has since logged in as another login, or the write's own session
reopens as one, it fails with `stale_id` before any mailbox command under
that login. With audit on, each operation also writes one line with
only `event` (`bridge_gate`), `operation`, `outcome`, `wait_us`, `hold_us`
and `worker`. `operation` is the fixed name of the Bridge method, such as
`get_message`, `archive` or `set_seen`.
`wait_us` is the time in microseconds from requesting the gate to acquiring
it, and `hold_us` the time from acquiring it to releasing it. `outcome` is
`acquired`, or `canceled` when the call was cancelled or timed out while
queued; a `canceled` line has no `hold_us`. An `acquired` line's `worker` is
the 1-based number of the Bridge connection the operation held, absent when it
held none, as when its LOGIN failed; a `canceled` line never has one. For a
read behind the public listener, the first operation's `wait_us` runs from when
the request's headers were read, so it covers the whole admission once, and `hold_us` never
includes queueing. The line is queued after the
gate is released and written in order by a background writer, so a stalled
stderr never lengthens a hold or delays a call, its cancellation or its
timeout. `tool_call` lines join the same queue, even when it is empty, so a
stalled stderr never delays a tool response. OAuth lines join it too. Up to 1024
lines of any kind can wait for stderr. Past that, Croton counts each further
line instead of queuing it, and writes the counts in order once stderr has
room as one line with only `event` (`audit_dropped`), `tool_call`, `oauth`,
`acquired` and `canceled`: the number of lost `tool_call` lines, of lost
OAuth lines and of lost `bridge_gate` lines with each outcome. At
shutdown over stdio, Croton lets the Bridge logout run to its command
timeout, then waits up to one second for queued lines, including the `close`
line, to reach stderr. Over HTTP it waits up to one second to close the
Bridge session, then up to one more for a late close to finish and for
queued lines. Lines still queued then are lost. When Croton exits with an
error, it waits up to one more second to write the error to a stalled stderr,
then exits with status 1 regardless. One tool call can log
several gate lines, or none when it fails before Bridge.

### Owner-managed HTTPS proxy

Start the loopback backend with an explicit external origin. For example, run
`croton-mcp serve --authorizer owner --public-url https://mail.example.test --config /absolute/path/to/croton.json`.
Configure the proxy to terminate HTTPS on port 443 and forward all paths to
the loopback listener with `Host: mail.example.test`. Preserve the browser's
Origin header. The issuer uses the external origin, and the
default client endpoint is `https://mail.example.test/mcp`. Use `--base-path`
to set the path separately from `--public-url`. Croton omits an explicit
port 443 from these URLs and the expected Host. Croton decodes percent-encoded
unreserved characters in the hostname, so `https://%6Dail.test` sets the issuer
to `https://mail.test`. After IDNA mapping, Croton preserves a DNS root dot
as an ASCII period. IPv4 addresses use dotted decimal with no padding or
trailing dot. For example, `https://192.0.2.001:443` sets the issuer to
`https://192.0.2.1` and the expected Host to `192.0.2.1`.

Across public OAuth and MCP routes, requests without a verified client share
30 requests per rolling minute. Each client identified by a valid bearer gets
120 per rolling minute across token rotations. Public MCP access requires a
bearer bound to a client. Forwarded headers and registration IDs grant no
identity or quota. MCP requests then pass the public read queue.

#### Public read queue

Each public MCP request takes a place before Croton reads its body. There are
`bounds.activeReads` places for reads holding a Bridge connection, at most
`bounds.readSessions` of them, and `bounds.waitingReads` more for requests
waiting. With the defaults of 3 and 8 and three read sessions, twelve
simultaneous searches run three at once, queue eight and refuse one. Once
every place is taken, a request receives HTTP 429 at once, without waiting;
with `bounds.waitingReads` 0, that happens whenever every active place is
taken. Writes, discovery and other requests hold a place too, but only reads
wait for a Bridge connection through it; writes keep their single write slot
and its `busy` error. A request whose body is still arriving when
`bounds.queueTimeoutMs` has passed since its headers were read receives HTTP 408 and
gives up its place. At 10000, the default and the most allowed, the
listener's limit of 10 seconds from the request's first byte applies instead.

A read waits at most `bounds.queueTimeoutMs`, 10000 by default, from when
its headers were read, the body read included, until a Bridge connection admits it, and
fails with `timed_out` otherwise. Its time in the queue never shortens its
execution: from admission, its Bridge work has `bounds.readTimeoutMs`, 10000
by default. Within it, `imap.commandTimeoutMs` still bounds each Bridge
operation, its connection and LOGIN included, so with the default of 5000
that is the tighter limit. Work still running at either limit fails with
`timed_out` and frees the connection. The
whole request therefore ends within both budgets, or the client's own
deadline if that is sooner. A read waiting behind a write or other reads
leaves the queue without sending a command when it times out or its client
disconnects. A lapsed bearer does not remove it: the read keeps its place
until a Bridge connection admits it or its queue time runs out. Croton checks
the bearer again each time a Bridge connection admits the read, and refuses
it with `access_denied` before any command.

Croton writes no HTTP access log. Configure proxy logging to exclude
credentials, cookies, query strings and request and response bodies.

### Tailscale Funnel

Run `croton-mcp serve --public=tailscale --authorizer owner --config /absolute/path/to/croton.json`
with Tailscale CLI 1.104.5 or later. Use the default `--bind=127.0.0.1:8787`
or choose a port on `127.0.0.1` or `[::1]`. Croton checks the bind before
asking for approval. Tailscale must report a nonempty node ID and HTTPS and
Funnel eligibility for port 443.
Routes on other ports can coexist, including case-sensitive mounts such as
`/api` and `/API`. Before approval, Croton checks that each Serve Web mount
on the node has exactly one nonempty `Path`, `Proxy`, `Text`, or `Redirect`
target. Keep exclusive control of port 443 for the entire run.
Checking the configuration and changing it are separate Tailscale CLI calls.

Croton shows the node's HTTPS origin, loopback target and routes on the owner
terminal. Typing `yes` approves public access to **all paths on port 443**.
Funnel proxies the host root for every base path. Croton checks the configuration
again and probes the configured MCP path for its bearer challenge before starting
Funnel. It then verifies the background route.
On a handled exit it checks that the node ID, hostname and published
configuration still match before removing the route and verifying removal.
A Tailscale client/daemon version warning permits publication and cleanup to
continue. A feature-enablement prompt aborts the command.
If ownership is uncertain, Croton warns and leaves the
configuration alone. After a crash, inspect `tailscale funnel status` manually.
