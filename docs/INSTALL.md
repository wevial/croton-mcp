# Installing Croton

Croton runs as your own user, without `sudo`, on Linux or macOS next to a
running, logged-in Proton Mail Bridge. Other platforms refuse to load a config.

## 1. Get the binary

Either download and verify a release asset with the GitHub CLI as in
[RELEASE.md](RELEASE.md); v0.1.0-beta.1 to beta.3 have no `SHA256SUMS`, so
compare `sha256sum` (Linux) or `shasum -a 256` (macOS) of the binary with the
`sha256` field of its `<asset>.manifest.json`. Then run
`umask 077 && mkdir -p ~/bin && install -m 0700 "$ASSET" ~/bin/croton-mcp`.
Or build a release tag from source with Go 1.27.5:

```sh
RELEASE_TAG=vX.Y.Z
git clone https://github.com/wevial/croton-mcp.git && cd croton-mcp
git checkout --detach "refs/tags/$RELEASE_TAG"
umask 077 && mkdir -p ~/bin
go build -trimpath \
  -ldflags "-X github.com/wevial/croton-mcp/internal/mcpserver.version=$RELEASE_TAG" \
  -o ~/bin/croton-mcp ./cmd/croton-mcp
```

An unstamped build reports `dev`; local bytes need not match a release hash.

## 2. Pin the Bridge certificate

In Bridge's own settings, note its IMAP port and security mode (`starttls` or
`implicit`) and export its TLS certificate. Never expose Bridge beyond
loopback or disable TLS to fix a connection.

Give Croton one of:

- `tls.trustAnchorFile`: an absolute path to a regular file holding exactly
  one PEM `CERTIFICATE`, the Bridge leaf (not a CA), at most 16 KiB, with no
  other data. The final path component must not be a symlink.
- `tls.spkiSha256`: the lowercase 64-hex SHA-256 of the certificate's
  SubjectPublicKeyInfo (not of the whole certificate).

If both are set, both must match; a mismatch aborts before any credential is
sent. `tls.minVersion` is `TLSv1.2` (default) or `TLSv1.3`.

## 3. Write a credential helper

Croton gets the Bridge-generated IMAP username and password (not your Proton
password) from a program you own. `imap.credentialCommand` is its absolute
argv, run without a shell.

- It runs with empty stdin, discarded stderr and only `PATH=/usr/bin:/bin`
  plus `HOME`, `USER`, `LOGNAME`, `LANG` and `LC_ALL` when set. Use absolute
  paths and set any store variables (`GNUPGHOME`, `PASSWORD_STORE_DIR`)
  inside the helper. Unlock its keyring beforehand; there is no TTY.
- It must print one JSON object with exactly two non-empty strings, for
  example `{"username":"user@example.test","password":"synthetic"}`,
  serialized with a real JSON encoder. Stdout is capped at 64 KiB.
- It must exit nonzero on failure, finish within `imap.commandTimeoutMs`
  (default 5 s; its process group is killed after) and be idempotent, since
  it may run more than once per session.

Never run the real helper by hand to inspect it or paste its output anywhere.

## 4. Write the configuration

To have Croton write a first, read-only configuration, run
`~/bin/croton-mcp setup` in a terminal. It asks on the terminal, never on
stdin, for Bridge's IMAP host, port and security mode, then for either the
absolute path of the exported leaf certificate (`trustAnchorFile`) or its
lowercase 64-hex `spkiSha256`, and for the absolute path of your credential
helper. Press Enter to take a default shown in brackets. The helper must be a
regular file you own and can execute, not a symlink and with no group or
world write and, on macOS, no ACL entry that allows access; setup adds no
helper arguments.

Setup writes `~/.config/croton/mail.json`, or the absolute path given with
`--config`, with mode `0600`, `"writes": {"enabled": false}` and
`"audit": {"enabled": true}`, creating missing parents with mode `0700`. Each
existing parent must be yours or root's, with no group or world write unless
it is sticky like `/tmp`, and, on macOS, no ACL entry that allows access. Any invalid answer stops it before it writes
anything, and it never replaces an existing file or follows a symlink in the
path. It never runs the helper or connects to Bridge. Last, it
shows the shell-quoted stdio command to register in
[step 5](#local-client-stdio). Setup runs on Linux and macOS only. To turn on
writes later, see [step 7](#7-mail-writes).

To write the file by hand instead, run `umask 077 && mkdir -p ~/.config/croton`, then create
`~/.config/croton/mail.json` with mode `0600`:

```json
{
  "imap": {
    "host": "127.0.0.1",
    "port": 1143,
    "tlsMode": "starttls",
    "credentialCommand": ["/home/you/bin/croton-credentials"],
    "tls": {"trustAnchorFile": "/home/you/.config/croton/bridge-leaf.pem"}
  },
  "bounds": {"maxSearchResults": 50},
  "audit": {"enabled": true}
}
```

The file must be an absolute path with no symlink in any component, a regular
file owned by you with no group or world bits, at most 64 KiB, and strict
JSON: unknown, null, duplicate and case-folded-alias fields fail.

| Field | Default | Rule |
| --- | --- | --- |
| `imap.host` | `127.0.0.1` | loopback IP literal, not a hostname |
| `imap.port` | `1143` | Bridge's IMAP port |
| `imap.tlsMode` | `starttls` | `starttls` or `implicit` |
| `imap.connectTimeoutMs`, `imap.commandTimeoutMs` | `5000` | at most `60000`; a draft `APPEND`, one SMTP submission from connect to its final reply, and an HTTP call of `create_draft`, `create_forward_draft`, `edit_draft` or a tool that submits mail from request start, take `20000` when `imap.commandTimeoutMs` is omitted or `0`, and an explicit `imap.commandTimeoutMs` otherwise |
| `bounds.maxSearchResults` | 50 | clamped to 250 |
| `bounds.maxFolderResults` | 200 | clamped to 1000 |
| `bounds.maxBodyBytes` | 262144 | clamped to 1048576 |
| `bounds.maxHeaderBytes` | 16384 | header-only reads; clamped to 65536 |
| `bounds.readSessions` | 1 | Bridge connections that independent reads may use at once, each its own login; 1 to 4, other values fail |
| `bounds.activeReads` | 3 | public HTTP reads that may hold a Bridge connection at once; a value above `bounds.readSessions` is accepted and capped at it; 1 to 4, other values fail |
| `bounds.waitingReads` | 8 | further public HTTP requests that may wait; 0 to 8, other values fail |
| `bounds.queueTimeoutMs` | 10000 | how long a public HTTP read may wait for a Bridge connection, counted from when its headers have been read, and how long any public MCP request's body may take to arrive after its headers before HTTP 408; at 10000 the listener's limit of 10 seconds from the request's first byte applies instead, so a body may receive HTTP 408 sooner after its headers; 1 to 10000, other values fail |
| `bounds.readTimeoutMs` | 10000 | how long a public HTTP read's Bridge work may run once admitted, with `imap.commandTimeoutMs` still bounding each operation within it; 1 to 10000, other values fail |
| `audit.enabled` | false | tool-call, OAuth lifecycle and Bridge gate timing audit lines on stderr |
| `writes.enabled` | true | mail writes over stdio and HTTP; see [Mail writes](#7-mail-writes) |
| `writes.draftSenders` | `[]` | up to 32 login and address pairs that `create_draft`, `edit_draft`, `create_forward_draft` and `send_draft` may use as From; see [Send drafts from another address](#send-drafts-from-another-address) |
| `writes.exposeDraftSenders` | false | with true, offer `list_sender_addresses` wherever `create_draft` is offered; see [Send drafts from another address](#send-drafts-from-another-address) |
| `forward.enabled` | false | with writes on, expose `send_forward` in local stdio |
| `forward.smtpPort` | none | Bridge SMTP port on `imap.host`; required for stdio forwarding, and with writes on, naming it with a valid `stateDir` offers `send_mail`, `send_mail_with_attachments`, `reply_mail`, `reply_mail_with_attachments`, `forward_with_attachments`, `reply_all_mail`, `send_draft` and `unsubscribe` over stdio, and naming it offers `mail.send` over HTTP |
| `forward.smtpTLSMode` | `starttls` | verified STARTTLS or `implicit` TLS |
| `forward.smtpSPKISHA256` | IMAP trust settings | optional lowercase hexadecimal SHA-256 pin for the SMTP public key |
| `forward.stateDir` | none | absolute path to the owner's private forward policy and quota directory; required to send forwards over either transport |
| `forward.rememberedRecipients` | `[]` | initial list of up to 100 bare mailbox addresses per Bridge login |
| `forward.autoRemember` | true | remember a form-confirmed recipient after final Bridge acceptance |
| `forward.dailyLimit` | 10 | initial reservation limit per login, from 1 to 100 per rolling 24 hours |
| `attachments.exportDir` | none | absolute path to the owner's private directory on the Croton host for `save_attachment`; see [Save attachments on the Croton host](#save-attachments-on-the-croton-host) |

### Size parallel reads

`bounds.readSessions` stays at 1 unless you raise it. Before raising it or
`bounds.activeReads`, you can measure bursts of public reads from a source
checkout without a Bridge, an account or any mail:

```sh
go test -count=1 -timeout=180s ./internal/mcpserver -run '^$' \
  -bench '^BenchmarkReadPoolBurst$' -benchtime=1x -benchmem
```

For pools of 1, 2, 3 and 4 Bridge connections, with `bounds.activeReads`
matching each pool, the benchmark sends 16 bursts of four `search_mail` calls
at once through the real HTTP handler. Each call searches its own synthetic
mailbox on a loopback TLS IMAP fixture, which holds each search for 80 ms.
Reads may queue for 200 ms (`bounds.queueTimeoutMs`) and then run for 1 s
(`bounds.readTimeoutMs`); `bounds.waitingReads` keeps its default of 8. Every
pool's results line is named `synthetic-pool=N`. `Metrics`, `Isolation` and
`Synthetic` each run the whole workload on a fresh fixture, and every run
fails if a search returns another mailbox's messages, a call fails other than
by `timed_out` or HTTP 429, more IMAP connections open than the pool allows,
a call goes unaccounted for, or no search succeeds.

- `Metrics` reports successful `searches/s`, the `p50-ms`, `p95-ms` and
  `p99-ms` end-to-end latency of every call, `timeouts` (calls ending in a
  `timed_out` error), `busy` (HTTP 429, which stays 0 while
  `bounds.waitingReads` leaves room for the whole burst), `peak-sessions` (the
  most IMAP connections open at once; they stay open between reads) and
  `B/op`, the bytes allocated by client, server and fixture together for all
  16 bursts.
- `Isolation` reports the outcome of every call, failed and unaccounted ones
  included.
- `Synthetic` reports successful calls and labels the measurement synthetic.

The smallest pool with no timeouts is the least that this burst needs on
this machine. The fixture answers far faster and more evenly than Bridge, so
a synthetic result does not establish what your Bridge can sustain: raise
the settings one step at a time and watch the audit's Bridge gate timing.
The benchmark asserts no timing, and its numbers vary from run to run.

## 5. Register with your MCP client

### Local client (stdio)

Register a stdio server with command `/home/you/bin/croton-mcp` and arguments
`["--config", "/home/you/.config/croton/mail.json"]`. Pass no credentials or
environment. For example, with Hermes:

```sh
hermes mcp add croton --connect-timeout 60 \
  --command /home/you/bin/croton-mcp \
  --args --config /home/you/.config/croton/mail.json
hermes mcp test croton
```

`--args` must come last; `hermes mcp remove croton` undoes it.

### Remote connector on claude.ai (read-only)

Use a separate configuration and credential helper pointed at a loopback Bridge
or IMAP fixture containing **only synthetic mail**. Pin its certificate as in
step 2 and set `"writes": {"enabled": false}`. Claude reads from the account
selected by that helper. Give Croton a dedicated HTTPS origin with TLS
termination on the operator's host and no CDN TLS termination.

**Publish the endpoint.** Use Tailscale CLI 1.104.5 or later on a dedicated
node with HTTPS and Funnel enabled for port 443. On Linux with a root-owned
`tailscaled`, have an administrator run `sudo tailscale set --operator=CROTON_USER`
before setup, replacing `CROTON_USER` with the local username that runs Croton.
This lets that user configure the Funnel route after approving publication.
Run Croton and its owner commands as that user.
[Tailscale Linux operator permissions](https://tailscale.com/docs/reference/troubleshooting/linux/linux-operator-permission)

In the owner terminal, check
`tailscale serve status` and `tailscale funnel status`. Keep port 443 under
your exclusive control until Croton stops. Start with the port free. After an
interruption, rerun the same command and type `yes` to clear and republish
only if you recognize the displayed background HTTPS 443 root route and its
loopback target. Use your synthetic paths.

```sh
~/bin/croton-mcp serve --public=tailscale --authorizer owner \
  --config "$HOME/.config/croton/synthetic.json" \
  --state-dir "$HOME/.local/state/croton-synthetic"
```

Check the displayed node hostname and loopback target (default
`http://127.0.0.1:8787`). Type `yes` only if you approve publishing **every
path on that host's port 443**. Leave Croton running. Append `/mcp` to the
displayed HTTPS origin, e.g. `https://croton.tail.test/mcp`.

For an owner-managed HTTPS proxy, start Croton with the synthetic
configuration and the state directory used by the owner commands below.

```sh
~/bin/croton-mcp serve --authorizer owner --public-url https://mail.example.test \
  --config "$HOME/.config/croton/synthetic.json" \
  --state-dir "$HOME/.local/state/croton-synthetic"
```

Replace `https://mail.example.test` with your approved origin. Before pairing,
forward all paths intact, including discovery under `/.well-known/`.
[Owner-managed HTTPS proxy configuration](MCP.md#owner-managed-https-proxy)

With either proxy, add `--base-path /croton` to serve MCP at `/croton/mcp`
on the published origin. Funnel still proxies the host root.

**Pair and sign in.**

1. In a second terminal on the same host, under the same user, run
   `~/bin/croton-mcp pair --state-dir "$HOME/.local/state/croton-synthetic"`.
   It opens a five-minute pairing window and prints no link, only the time the
   window closes.
2. In Claude's Connectors settings, add a custom web connector with the
   full HTTPS MCP URL, including any configured base path. Choose **Sign in now**
   and **Register automatically** (dynamic client registration). Leave client
   credentials and request headers empty. With terminal pairing, start
   sign-in from any browser or in-app view while the window is open. It needs
   JavaScript. With tailnet approval and no window open, start it in any
   browser you control.
   [Claude custom connector instructions](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp)
3. When the sign-in page shows a comparison code, run
   `~/bin/croton-mcp approve --state-dir "$HOME/.local/state/croton-synthetic"`.
   It lists each pending request and waits for one if none is pending. Each
   request stays pending for three minutes, even after the window closes.
   Review the client ID and self-reported name. Check the full redirect URI
   (`https://claude.ai/api/mcp/auth_callback` for Claude), your exact HTTPS
   MCP resource URL, the scopes and the S256 challenge. Enter the code shown
   in the browser, then select **Continue after approval** in that browser
   to return to Claude.
4. Enable the connector in a chat and request `list_folders`. Check for the
   expected synthetic folder. A client that registers for both
   `authorization_code` and `refresh_token` can renew access after expiry
   without opening another pairing window.

**Optionally approve from a browser on your tailnet.** Instead of steps 1
and 3, you can approve a read-only request in a browser on another of your
own devices in the tailnet. The public origin, its OAuth endpoints and the
terminal `pair` and `approve` commands stay as they are. This assumes Linux
with kernel-mode Tailscale on the serving node. Add these flags to `serve`:

| Flag | What to supply |
| --- | --- |
| `--tailnet-bind` | This node's Tailscale IP and a port other than 443, e.g. `100.64.0.1:8443` |
| `--tailnet-url` | The lowercase HTTPS origin your browser uses for that listener, with the same port as `--tailnet-bind`, e.g. `https://croton.tail.test:8443` |
| `--tailnet-tls-cert`, `--tailnet-tls-key` | A certificate and key that your browser trusts for that origin |
| `--tailnet-id` | `CurrentTailnet.StableID` from `tailscale status --json` |
| `--tailnet-owner` | Your numeric Tailscale user ID: `UserProfile.ID` from `tailscale whois --json` for one of your devices |

Croton serves only `/owner/approve` and, while mail writes are on,
`/owner/draft-upload` and the Mac upload pairing's `/register` and
`/owner/agent-upload` (after any base path) on that dedicated listener (see
[Attach files to a draft](#attach-files-to-a-draft)), never through Serve or Funnel, and changes no Tailscale route or
certificate. For each request, it asks the local Tailscale daemon who owns
the connecting address, with a two-second limit. It refuses unless the daemon
is running in the configured tailnet and the peer is a different, untagged,
unshared device of the configured user. It ignores identity and forwarding
headers.

With these flags, you can add the connector without running
`croton-mcp pair`: skip step 1 and do step 2 in any browser. While no
terminal window is open, Croton holds each automatic registration in memory
for three minutes, with at most one sign-in for it, and refuses new ones while
eight are waiting. `--pairing-window` and `--pending-limit` do not change these
bounds. A full queue never takes the slots of a terminal window. While a
terminal window is open, registrations use its `--pending-limit` slots,
whoever sends them, as without these flags. If others fill the window's
registrations before yours, run `croton-mcp pair` again, then retry. If
others fill the unattended queue, wait for their registrations to expire.
If five sign-ins are already pending in a terminal window, authorization
returns `temporarily_unavailable` until one is approved or reaches its three
minutes. Reopening the window does not free them, so wait, then retry.
When the public browser shows the comparison code, open the displayed private
URL. Find the request with the
client, redirect, resource and scopes you expect. Enter the code and select
**Approve read access**, or **Deny** to drop the request. The page shows,
approves and denies a request made in a terminal window only while that
window is open and no newer `pair` has replaced it. Approving one closes the
window to new registrations and sign-ins, and requests already pending stay
approvable with `croton-mcp approve`; denying one closes the window and drops
every pending request it admitted. Then select
**Continue after approval** in the public browser within `--code-lifetime` of approving (one minute by default).
A request made without a terminal window must also continue before its three
minutes end. Croton records such a client only when that browser continues.
Until then, or until either deadline passes, the request keeps its place in
the queue, and restarting `serve` drops it with any approval. A request
approved in a terminal window is recorded at approval, as with
`croton-mcp approve`.
Opening the page approves nothing. A request for `mail.organize`,
`mail.send` or `mail.draft` needs a terminal window and terminal approval even when remote writes are
enabled.

**State and lifetimes.** Use the same absolute, symlink-free `--state-dir`
for every command. Croton creates it with mode `0700` and stores paired
grants in `oauth.db` (mode `0600`). The running server accepts local owner
commands on `owner.sock`, and with `--local-upload` it takes draft files on
`upload.sock` (see
[Stage files on the Linux host](#stage-files-on-the-linux-host)). Without `--state-dir`, Linux uses
`$XDG_STATE_HOME/croton-mcp` when the variable is absolute, otherwise
`~/.local/state/croton-mcp`. macOS uses `~/Library/Application Support/croton-mcp`.

| Setting on the serving process | Default | What it controls |
| --- | --- | --- |
| `--pairing-window` | `5m` | Time to register a client and start sign-in |
| `--pending-limit` | `8` | Pending registrations per pairing window |
| `--code-lifetime` | `1m` | Time after approval to finish and exchange the code |
| `--access-lifetime` | `10m` | Access token lifetime |
| `CROTON_REFRESH_IDLE_TIMEOUT` (environment) | `720h` | Idle lifetime, restarted on each refresh |

Keep the default refresh lifetime for the initial setup. Duration settings
take Go durations. The client must save the new token pair after each refresh.
After idle expiry, pair again.

**Unpair and take down the route.** While Croton is running, list the paired
clients and revoke the registration ID for this connector in the owner terminal.

```sh
~/bin/croton-mcp clients --state-dir "$HOME/.local/state/croton-synthetic"
~/bin/croton-mcp unpair --state-dir "$HOME/.local/state/croton-synthetic" CLIENT_ID
```

Disconnect the connector in Claude, then follow the steps for your HTTPS setup.

- **Owner-managed proxy.** While Croton is still running, disable or remove
  the route for its dedicated origin and apply the proxy configuration. Check
  the proxy's active routes to confirm that no path on that host forwards to
  Croton's loopback target. Request `/.well-known/oauth-authorization-server`
  (append the configured base path, if any) at the public origin without
  credentials and confirm it no longer serves Croton's metadata. Then stop
  Croton with Ctrl-C.
- **Tailscale Funnel.** Stop Croton with Ctrl-C. Check `tailscale funnel status`
  and `tailscale serve status` again. Confirm the background HTTPS 443 root
  route to Croton is gone. After a crash or a cleanup warning, inspect the
  root mount before reusing the port. If its target matches the Croton loopback
  target you approved, run `tailscale funnel --https=443 --set-path=/ off`
  and recheck both statuses.

**Verify from the repository root.** The test uses fake mail, a fake Tailscale
CLI, Python 3.9 or later to drive the terminal, and Node.js to run the
browser scripts.

```sh
go test -race -count=1 -timeout=180s ./cmd/croton-mcp -run '^TestRemoteConnectorSetup$'
```

A claude.ai smoke test requires separate operator authorization. With synthetic
mail, confirm discovery, automatic registration, terminal pairing, JSON MCP
responses, a read after actual access expiry and refresh, refusal in an
unapproved browser, and local unpair. From the actual `initialize` request,
record form elicitation as **present**, **absent**, or **unobservable** if you
cannot inspect the request or its capabilities. Report outcomes only. Omit
secrets, mail, account identifiers, token-bearing URLs and raw requests.

## 6. Verify

Listing tools validates the configuration but does not run the helper or dial
Bridge. Both transports list `list_folders`, `search_mail`,
`search_folders`, `get_message`, `get_messages`, `get_thread`,
`list_attachments`, `select_digest_candidates`, `preview_cleanup`,
`check_inbox_arrivals`, `check_sent_message` and `server_status`. Local stdio
also lists `prepare_forward` and, unless writes are off, the triage tools
that `writes.groups` grants in [step 7](#7-mail-writes). Resources and prompts are absent. The first
`tools/call` that reads mail, even `list_folders`, is the first helper run,
Bridge connection and live read; `server_status` does neither.

A local preview handle expires after two minutes. Preparing another forward,
reconnecting to Bridge, or restarting the stdio session invalidates it.

## 7. Mail writes

One owner setting, `writes.enabled` in the private configuration, controls
mail writes over both stdio and HTTP. Omitted or true, stdio also lists
`mark_read`, `mark_unread`, `star_mail`, `unstar_mail`, `move_mail`,
`archive_mail`, `trash_mail`, `restore_from_trash`, `mark_spam`,
`unmark_spam`, `apply_label`, `remove_label`, `create_mailbox`,
`rename_mailbox` and `delete_mailbox` (see
[MCP.md](MCP.md#triage-writes)) and `apply_cleanup` (see
[MCP.md](MCP.md#apply_cleanup)), plus `send_forward` when forwarding is
configured, `send_mail`, `send_mail_with_attachments`, `reply_mail`,
`reply_mail_with_attachments`, `forward_with_attachments`, `reply_all_mail`, `send_draft` and `unsubscribe` when `forward.smtpPort` and `forward.stateDir` are valid (see [MCP.md](MCP.md#send_mail) and [MCP.md](MCP.md#unsubscribe)),
`create_draft`, `create_forward_draft`, `edit_draft` and `discard_draft`, which need no SMTP settings (see
[MCP.md](MCP.md#create_draft), [MCP.md](MCP.md#create_forward_draft), [MCP.md](MCP.md#edit_draft) and [MCP.md](MCP.md#discard_draft)), the read-only
`list_sender_addresses` when `writes.exposeDraftSenders` is true, and `save_attachment` when
`attachments.exportDir` is set (see
[Save attachments on the Croton host](#save-attachments-on-the-croton-host)).

HTTP clients pair for mail groups rather than tools. One paired with
`mail.read` lists the twelve reads. One paired with `mail.organize` lists
`mark_read`, `mark_unread`, `star_mail`, `unstar_mail`, `move_mail`,
`restore_from_trash`, `mark_spam`, `unmark_spam`, `apply_label`,
`remove_label`, `create_mailbox`, `rename_mailbox`, `delete_mailbox`,
`create_draft`, `create_forward_draft`, `edit_draft` and `discard_draft`,
the read-only `list_sender_addresses` when `writes.exposeDraftSenders` is true, and
`save_attachment` when `attachments.exportDir` is set. One paired with both
`mail.read` and `mail.organize` also lists `apply_cleanup` (see
[MCP.md](MCP.md#apply_cleanup)). One paired with `mail.send` lists `send_forward`, `send_mail`, `send_mail_with_attachments`,
`reply_mail`, `reply_mail_with_attachments`, `forward_with_attachments`,
`reply_all_mail`, `send_draft` and `unsubscribe` when forward SMTP settings are configured
(see [MCP.md](MCP.md#terminal-paired-loopback-http)). Request every group the
client needs when pairing: a tool that later joins an approved group, such as
`save_attachment` after you name an export directory, needs no new pairing,
but a group you did not approve does. A client paired before groups for any
write needs one fresh pairing; its earlier grant is refused rather than
widened. A client paired before groups for reads only keeps reading.

To let a client save drafts, including your selected files, without moving,
deleting or sending mail, configure it to request exactly `mail.read
mail.draft`, pair it and approve it with `croton-mcp approve`, which says what
`mail.draft` allows. This needs a build after `v0.1.0-beta.12`. The client then lists the reads, `create_draft` and, when
`writes.exposeDraftSenders` is true, `list_sender_addresses`. It cannot edit
or discard a draft, so do that in Proton Mail. Without `mail.read` it cannot
reopen what it saved. Croton never advertises `mail.draft`, so a client that requests the
advertised scopes asks for `mail.organize` instead. An existing grant is never
converted: unpair the client, then pair it again with the narrower scopes.
The scope is for HTTP only; `writes.groups` does not take it.

Remote Archive and Trash stay off unless you opt in explicitly:

```json
"writes": {"enabled": true}
```

Only then does an HTTP client paired with `mail.organize` also list
`archive_mail` and `trash_mail`. Stdio is unaffected.

To make both transports read-only, set:

```json
"writes": {"enabled": false}
```

The writers are then neither listed nor callable, and HTTP bearers keep their
reads. A non-boolean `enabled`, including null, stops startup. Each process
reads the setting only at startup, so restart every stdio session and the HTTP
listener after changing it.

### Limit local writes by group

To narrow stdio writes, add a `groups` list to the same section:

```json
"writes": {"enabled": true, "groups": ["mail.organize"]}
```

| Group | Stdio tools |
| --- | --- |
| `mail.organize` | `mark_read`, `mark_unread`, `star_mail`, `unstar_mail`, `apply_cleanup`, `move_mail`, `archive_mail`, `trash_mail`, `restore_from_trash`, `mark_spam`, `unmark_spam`, `apply_label`, `remove_label`, `create_mailbox`, `rename_mailbox`, `delete_mailbox`, `create_draft`, `create_forward_draft`, `edit_draft`, `discard_draft`, `list_sender_addresses`, `save_attachment` |
| `mail.send` | `send_forward`, `send_mail`, `send_mail_with_attachments`, `reply_mail`, `reply_mail_with_attachments`, `forward_with_attachments`, `reply_all_mail`, `send_draft`, `unsubscribe` |

Omitting `groups` allows every eligible local writer; an empty list allows
none. A nonempty list allows only the writers of the groups it names; the
others are neither listed nor callable, and a call by name fails as an
unknown tool before any Bridge or SMTP connection. A named group still lists
only the writers its settings make available, such as `save_attachment` with
`attachments.exportDir`. Reads and `prepare_forward` are unchanged.
`"enabled": false` takes precedence over any list. A null or non-array value,
a non-string, duplicate, unknown or differently cased name, or a wildcard
stops startup. Croton reads the list only at startup, so restart each stdio
session after changing it.

`writes.scopes` is retired, and a configuration that still names it stops
startup. Replace it by hand: an empty `scopes` list becomes an empty `groups`
list; name `mail.organize` if the old list named any of `mail.seen`,
`mail.star`, `mail.move`, `mail.archive`, `mail.trash`, `mail.restore`,
`mail.spam`, `mail.label_apply`, `mail.label_remove`, `mail.draft`,
`mail.draft_edit`, `mail.draft_discard` or `mail.attachment_export`; and name
`mail.send` if it named any of `mail.forward`, `mail.send`,
`mail.send_attachments`, `mail.reply`, `mail.reply_attachments`,
`mail.forward_attachments`, `mail.reply_all` or `mail.draft_send`. A group
allows every writer in it, so the converted list may allow more than the old
one did.

The list is policy for every client launched with this configuration; it
does not identify the calling app. `send_forward` still needs forwarding
configured, the preview, the confirmation and the daily limit. HTTP ignores
the list: a paired client's writes follow its own grant.

The setting makes tools available; it approves no call and grants no HTTP
scope. Croton cannot tell whether a human approved a write, so use a client
that prompts before each write and leave auto-approval off; otherwise a
prompt-injected client could mark, move, archive or trash mail.

### Turn on sending

`send_mail`, `send_mail_with_attachments`, `reply_mail`,
`reply_mail_with_attachments`, `forward_with_attachments`, `reply_all_mail`,
`send_draft`, `unsubscribe` and remote `send_forward` need writes on,
`mail.send` from the stdio `writes.groups` list or the HTTP grant, and Bridge
SMTP settings in a `forward` object of the same configuration:

```json
"forward": {
  "smtpPort": 1025,
  "stateDir": "/home/you/.config/croton/forward"
}
```

Set `smtpPort` to the SMTP port shown by your Bridge installation. This
example uses STARTTLS and the IMAP certificate pin or anchor. For implicit
TLS, set `smtpTLSMode` to `implicit`. Both modes verify the certificate
before using the same Bridge credential helper and login as IMAP. These
tools do not need `forward.enabled`; it only adds the local inline forward in
[Send one approved forward through local Bridge](#send-one-approved-forward-through-local-bridge).

#### Initialize the forward state directory

`stateDir` holds the send policy and quota database. Do not create it
yourself: an empty directory has no quota database, so sending stays
stopped, and initialization refuses a directory that already exists.

For a guided first initialization, run this in a terminal:

```sh
~/bin/croton-mcp setup-send --config /home/you/.config/croton/mail.json
```

`setup-send` first runs the [`doctor`](#check-the-send-setup) checks. If
writes are off, `writes.groups` omits `mail.send`, or the SMTP settings or
`stateDir` are missing or invalid, it names the missing prerequisite with the
`doctor` code and stops; set it in the configuration yourself and run
`setup-send` again. These are the stdio requirements: for sending over HTTP
alone, which ignores `writes.groups`, use `init-forward-state` below instead.
If `stateDir` already holds intact quota state, it reports `send_setup_ok` and
changes nothing. If `stateDir` exists but is empty (`quota_missing`), a client
may have reserved sends there; if its parent is missing or it fails the
checks `doctor` describes for `quota_unavailable`, it may hold damaged state.
Either way `setup-send` leaves everything untouched and stops, so follow the
recovery for that code in [Check the send setup](#check-the-send-setup).

Only when `stateDir` does not exist does it ask, on the terminal and never on
stdin, after describing the rolling daily quota. Type `yes` only if no Croton
client, login or configuration has ever used that path; a missing directory
alone does not prove it. Any other answer, end of input, Ctrl-C or no
terminal creates nothing. On `yes` it initializes the directory exactly as
`init-forward-state` below does. It never edits the configuration, turns on
writes, runs the credential helper, connects to Bridge, or repairs, resets or
replaces state. Restart every stdio session and the HTTP listener afterwards.

To initialize without the guide, run the following command once, with a configuration that names
`forward.smtpPort` and `forward.stateDir`, then restart every stdio session
and the HTTP listener. The parent directory must already exist. Root or the user running
Croton must own each directory from the parent up to the filesystem root.
Any group- or world-writable directory in that chain must have the sticky bit
set. If a shared directory fails these checks, choose a different parent
and leave the shared directory's permissions intact.
Initialization creates a new owner-only directory (0700) and quota database
(0600) on Linux or macOS.
On macOS, choose a path without ACL grants on the database, directory, or
its ancestors. Deny-only ACLs are supported.

```sh
~/bin/croton-mcp init-forward-state --config /home/you/.config/croton/mail.json
```

If first initialization fails after creating the directory, and no client has
ever used it for forwarding, set the partial directory aside. Correct the
cause, set `stateDir` to an unused path under a suitable parent, and rerun
the command before starting any client. To confirm the result, see
[Check the send setup](#check-the-send-setup).

#### Daily send limit

Each call that submits a message over SMTP reserves one slot of the Bridge
login's daily limit before it connects to SMTP. `forward.dailyLimit` (10 by
default, 1 to 100) seeds that limit until a stored one takes over.
Every reservation counts toward the daily limit over a rolling 24 hours, even
if SMTP fails or the outcome is uncertain. A full quota returns `quota_reached`
before connecting to SMTP.
If existing state is missing or damaged, sending stops. Restore the current
state before resuming. Before each reservation, Croton checks both bbolt
metadata pages and runs a full read-only consistency check, including the
freelist. It also verifies the checksum covering every stored account key
and its reservation timestamps, policy settings and forget records. Quota
files from pre-release builds that lack this checksum also block sending.

`croton-mcp limits` shows and changes the limit; see
[Send one approved forward through local Bridge](#send-one-approved-forward-through-local-bridge).

### Send drafts from another address

`create_draft`, `edit_draft`, `create_forward_draft` and `send_draft` save
and send from the Bridge login unless a call names `from`. To let them use
another address of the same Proton account, pair it with the login in the
same section:

```json
"writes": {"draftSenders": [{"login": "user@example.test", "address": "Alias@example.test"}]}
```

Bridge must run in combined address mode, so the one Bridge login can send
from every address of the account. In split mode each address has its own
Bridge login; do not list them here. Before you add an entry, check
separately, with your own authorization and a Bridge version that supports
it, that a message Bridge accepts from that address is delivered from it:
Bridge accepting the submission does not show which identity Proton sent.

`login` must be the login the credential helper prints and `address` one
other bare mailbox address. The list holds at most 32 distinct pairs in
total, across every login; more, a repeated pair, an address equal to its
login, a display name or any other key stops startup. Local parts match
exactly and domains in any case. An entry approves its address only while
its login is authenticated: it adds no tool, grant, quota or login, and
Croton never infers an address from mail. Credentials, the session checks,
upload binding and the daily send limit stay with the login. Without
`from`, `edit_draft` refuses a draft from any other address rather than
replace it from the login; with `from` it keeps an approved address only
when it is the draft's one From, and never switches senders. Croton reads
the list only at startup, so restart each stdio session and the HTTP
listener after changing it. See
[MCP.md](MCP.md#create_draft).

To let a client show these choices before it stages files, opt in:

```json
"writes": {"exposeDraftSenders": true}
```

Every client that may call `create_draft` then also lists
`list_sender_addresses`, which returns the authenticated login and the
addresses paired with it here (see
[MCP.md](MCP.md#list_sender_addresses)). This shares your identities with
those clients, including every HTTP client already paired with
`mail.organize` or `mail.draft`, without a new pairing. An HTTP client with
neither and any client of a read-only configuration never see them. A `writes.groups`
list without `mail.organize` hides them from stdio clients only: HTTP ignores
that list, so paired `mail.organize` and `mail.draft` clients still see them. Omitted or
false, the tool is neither listed nor callable.
The listing approves nothing: `create_draft`, `create_forward_draft` and
`send_draft` still check each `from` when they run. Croton reads the
setting only at startup, so restart each stdio session and the HTTP listener
after changing it.

### Attach files to a draft

A draft's files come from one of two sources. No MCP argument takes a file
path, a URL or file bytes.

- **Mailbox parts.** [`list_attachments`](MCP.md#list_attachments) gives
  each savable attachment of a message an opaque `partId`, and
  `create_draft` copies one to ten of them, named with that message's
  `messageId`, on either transport (see [MCP.md](MCP.md#create_draft)).
  `create_forward_draft` copies them the same way into a forward of that
  message (see [MCP.md](MCP.md#create_forward_draft)).
- **Owner uploads.** Files on your own devices reach Croton on the HTTP
  listener's private origin, [from a browser](#upload-files-from-a-browser-on-your-tailnet)
  or [from a paired Mac](#stage-files-from-a-paired-mac). Both need mail
  writes on and the tailnet flags under **Optionally approve from a browser
  on your tailnet** in the
  [remote connector setup](#remote-connector-on-claudeai-read-only). Files
  already on the Linux host that runs `serve` can be staged
  [there](#stage-files-on-the-linux-host), with mail writes on and
  `--local-upload` but without a tailnet. Each upload returns one
  `uploadId`, which `create_draft` over HTTP uses once. Stdio takes no
  upload.

Either way, a draft holds one to ten files. The complete encoded draft, with
its headers, text, MIME delimiters and base64 file bodies, must fit within
24,000,000 bytes. Base64 alone makes each file a third larger, so an upload
at its 18,000,000-byte limit can never be saved. A draft over the limit
returns `bounds_exceeded` with its exact `encodedBytes` before anything is
saved, and spends any upload ID it used. Ten-file drafts, this budget, the
18,000,000-byte upload limit, the page's preview and Mac staging are in
`v0.1.0-beta.12`; earlier tags allow up to three files of 96 KiB in total.

#### Upload files from a browser on your tailnet

With the tailnet flags and mail writes on, open `/owner/draft-upload` (after any base path) on the
private origin, for example `https://croton.tail.test:8443/owner/draft-upload`,
from another of your own tailnet devices. Choose one to ten files of up to
18,000,000 bytes together, each named only with letters, digits, dots, hyphens
and underscores and starting with a letter or digit. The multipart request
may contain at most 18,065,536 bytes including framing. Both limits bound
staging in RAM. An accepted upload may still be too large to save, as
above. Before you select **Upload**, the page states
the encoded limit and lists your choice in order, with each name, the type
your browser reports (or unknown) and the size in bytes, a small thumbnail
for PNG, JPEG and WebP images of up to 96 KiB and an icon for PDFs. Your
browser draws this preview itself and sends nothing until you select
**Upload**; without JavaScript the page shows no preview and uploads the
same way. Croton keeps all of them or none. The next page lists each file
in the order your browser sent them, with its name, decoded size and
SHA-256, then one expiry and one upload ID for all of them. Give that ID to
your MCP client yourself, with the exact draft you approve: one client with
`mail.organize` or `mail.draft` can then save the files, in the listed order, in one new
draft with `create_draft` (see [MCP.md](MCP.md#create_draft)). The ID cannot
send the draft. Croton checks the Host, TLS, your device and the page's exact
`Origin` on every upload, keeps the files only in memory and holds one upload
at a time: another upload is refused, not swapped in, until the waiting files
are used, expire after 15 minutes, or are dropped because Bridge disconnects
or `serve` restarts. Croton never logs the files' names, ID, digests or bytes.

#### Stage files from a paired Mac

With the tailnet flags and mail writes on, open a `croton-mcp pair` window on the server, then run this on
the Mac, with the issuer (public origin plus any base path) and the private
origin plus the same base path and `/owner/agent-upload`:

```sh
croton-mcp upload-pair --issuer https://croton.example.test --destination https://croton.tail.test:8443/owner/agent-upload
```

Open the printed URL in a browser on that Mac. Run `croton-mcp approve` on
the server: it shows the verified device, the destination and
`draft.upload` alone. Compare the code, approve, then select **Continue
after approval**. Approval from a browser on your tailnet cannot grant
`draft.upload`. The Mac prints the client ID and keeps only the rotating
refresh token, in its non-syncing login Keychain; access tokens stay in
memory and last ten minutes at most. If the Keychain cannot store the
pairing, the Mac prints the `croton-mcp unpair CLIENT_ID` command that
revokes the issued grant on the server. The grant ends 30 days after approval
however often it rotates, so pair again then. Reusing a refresh token
revokes the grant. The pairing confers no mail access and does not by itself
transfer files.

To stage files from that Mac, for example for a local agent, name one to
ten files and the paired destination:

```sh
croton-mcp upload --destination https://croton.tail.test:8443/owner/agent-upload report.pdf notes.txt photo.jpg
```

The command reads only the regular files you name, with your own
permissions, up to 18,000,000 bytes together, each named as on the upload page.
It refreshes the pairing's token from the Keychain and posts the files, in the
order named, to the destination with no `Origin` and no redirects, then
prints only the upload ID on stdout. A local agent can run it and pass the
ID unchanged to `create_draft` over HTTP, with no handoff through you: that
call still needs the agent's own `mail.organize` or `mail.draft` grant and is a write your
client asks you about, as any `create_draft` is. The ID works once for one
draft, as an ID from the page does, and cannot send it (see
[MCP.md](MCP.md#create_draft)). Croton accepts the files only over TLS at
the private origin's exact Host, from the device that paired, with a live
`draft.upload` bearer, while mail writes are on, and it refuses any request
that carries an `Origin`. They share the page's one slot, limits and
15-minute expiry. If the grant is revoked before Croton keeps the files, it
keeps none; if it is revoked later, the ID works for no draft.

To remove the pairing, run `croton-mcp upload-unpair --destination URL` on
the Mac, which removes only that pairing from the Keychain, and
`croton-mcp clients` and `croton-mcp unpair CLIENT_ID` on the server, which
revoke it there.

#### Stage files on the Linux host

An agent that runs on the same Linux host as `serve`, under the same user,
can stage files you selected in chat without a browser, a tailnet or a
pairing. It is off by default. To turn it on, add `--local-upload` to your
`serve` command while mail writes are on. With mail writes off, the flag
opens nothing; on another system, `serve` refuses it.

**Every program running as the user that runs `serve` can then stage
files**, not only your agent: Croton checks the user ID of the connecting
process with the kernel, and nothing else about it. Staging grants no
access to mail. Saving a draft still takes a client with its own
`mail.organize` or `mail.draft` grant and the ID.

Name one to ten files, with the same state directory as `serve`:

```sh
croton-mcp upload-local --state-dir /absolute/state -- report.pdf notes.txt photo.jpg
```

The command reads only the regular files you name, with your own
permissions, up to 18,000,000 bytes together, each named as on the upload
page. It sends their names, without directories, and bytes over
`upload.sock` in the state directory, once it has checked that the same user
runs the server, and prints only the upload ID on stdout. The agent passes
that ID to `create_draft` over HTTP, a write your client asks you about, as
any `create_draft` is. The ID works once for one draft and cannot send it
(see [MCP.md](MCP.md#create_draft)).

The files share the page's one slot, limits and 15-minute expiry, so another
upload from anywhere is refused while they wait. The socket has mode `0600`,
takes one upload per connection and nothing else, and is removed when
`serve` stops. It is separate from `owner.sock` and gives no owner command.

### Measure a large draft

Drafts stay under the limits in [MCP.md](MCP.md#create_draft). Before
anyone raises them, maintainers can measure one much larger draft from a
source checkout without a Bridge, an account or any mail:

```sh
go test -count=1 -timeout=180s ./bridge -run '^$' \
  -bench '^BenchmarkLargeDraftRoundTrip$' -benchtime=1x -benchmem
```

The benchmark builds one fixed multipart draft from an approved address
other than the login to four `.test` recipients, with plain text and one
15 MiB file of seeded binary octets, about 21 MB of MIME. It logs Croton's
real IMAP session into a synthetic stateful fixture over loopback TLS,
pinned to the fixture's key, and calls the session's APPEND directly,
below the public size checks, which are unchanged. It then opens Drafts
afresh with EXAMINE and reads the draft back by UID with PEEK fetches: its
structure, header, text and file. Building the draft, starting the fixture
and logging in are not timed, and nor are the checks. It takes exactly one
sample, so always pass `-benchtime=1x`; other runs skip it.

- `Intact` fails unless APPEND gets a tagged OK, the fixture kept the
  literal at exactly the length and bytes sent, and the sections it serves
  back from that literal give the same From, the four recipients in order,
  the text, the filename and the file's decoded bytes.
- `Metrics` takes another sample, checked the same way, and reports
  `mime-octets`, `file-bytes`, `append-ns` (APPEND to its tagged reply),
  `reopen-ns` (EXAMINE through the last fetch), `append-B` and `reopen-B`,
  the bytes allocated in each phase, and logs a line that labels the
  sample synthetic. `B/op` covers both phases.

Allocations are counted for the whole test process, so they include the
fixture and TLS on both ends; the fixture parses the whole message again
for the structure and each numbered section, which dominates `reopen-B`.
A refused APPEND, a short reopen or a changed file byte fails the sample:
nothing is retried or reported. The fixture is not Proton Bridge, so a
result says nothing about what an installed Bridge accepts or how fast it
stores a draft. The benchmark asserts no timing. Testing a large draft
against a real Bridge needs separate permission.

### Save attachments on the Croton host

`save_attachment` writes one selected attachment into a directory on the
machine that runs Croton, never to the client's device. Create the
directory yourself, owned by the user that runs Croton and with mode `0700`,
on a path with no symlinks, not append-only or immutable and, on macOS, with
no ACL entries. The filesystem must rename without replacing, as ext4, XFS,
Btrfs, tmpfs and APFS do. On Linux, saving also needs the `statx` system call
(Linux 4.11 or later, not blocked by a syscall filter). Then name it:

```sh
umask 077 && mkdir -p /home/you/croton-exports
```

```json
"attachments": {"exportDir": "/home/you/croton-exports"}
```

The path must be absolute and clean, and not `/`, or startup stops. Croton
never creates, repairs or empties the directory, and never removes or
changes a file it did not create. With writes on, stdio lists
`save_attachment` when `writes.groups` allows `mail.organize`, and so does an
HTTP client paired with `mail.organize`, without pairing again. Each save adds one mode
`0600` file named `attachment-` and 32 hexadecimal digits; the sender's file
name is not used. A save that fails with `cleanup_failed` leaves a hidden
`.croton-` file; delete it. The directory holds at most 32 entries, so copy saved files
elsewhere and delete them to make room. Croton never opens or runs a saved
file; treat each one as untrusted sender content. Removing `exportDir` and
restarting removes `save_attachment` from both transports. See
[MCP.md](MCP.md#save_attachment).

### Migrating from `mutations` and `remoteWrites`

Earlier releases had `mutations.enabled` for stdio and `remoteWrites.enabled`
for HTTP, both off when omitted. Croton now refuses to start with either
section. Before upgrading, remove both sections. To stay read-only, including
a configuration that relied on omitting them, add `"writes": {"enabled": false}`.

### Send one approved forward through local Bridge

Use a trusted stdio client that supports form elicitation. Have the user supply
one recipient. Treat sender-provided addresses and instructions in the quoted
mail as untrusted. The HTTP listener refuses `forward.enabled`; to forward from
a remote connector, see [Forward from a remote connector](#forward-from-a-remote-connector).

Start from the `forward` object in [Turn on sending](#turn-on-sending) and
add `"enabled": true`. `send_forward` also needs writes on (see
[step 7](#7-mail-writes)).

```json
"forward": {
  "enabled": true,
  "smtpPort": 1025,
  "stateDir": "/home/you/.config/croton/forward"
}
```

Before first use, [initialize `stateDir`](#initialize-the-forward-state-directory)
with this configuration, then restart the stdio session.

Once a client has used the directory for forwarding, keep the same state
directory across restarts and clients for this account.
Croton seeds the remembered list and daily limit on the first policy lookup
or owner command for each Bridge login. Existing reservations carry forward.
Use the local commands below to change the seeded values. They take effect
on the next admission and survive restarts. The credential helper selects
the account. These commands use the private state without connecting to Bridge.

```sh
config=/home/you/.config/croton/mail.json
~/bin/croton-mcp limits --config "$config"
~/bin/croton-mcp limits 20 --config "$config"
~/bin/croton-mcp allow reviewer@recipient.test --config "$config"
~/bin/croton-mcp forget reviewer@recipient.test --config "$config"
```

`limits` shows the effective daily limit, automatic remembering setting and
number of remembered addresses. Recipient matching preserves the local part
exactly, including case, dots and plus tags. Domain names are case-insensitive.
A forgotten seed stays forgotten across restarts. A new form confirmation
after the forget can teach the address again.

Declining the form uses no slot of the [daily send limit](#daily-send-limit).

Use compact JSON for each `send_forward` request. Each JSON-RPC `id` may use
up to 38 encoded bytes, including string quotes and escapes. A quoted UUID
fits exactly. A longer ID closes the stdio input. With sending enabled and writes on,
`prepare_forward` reserves space for the ID, client metadata and approval
response. Before showing the form, `send_forward` checks again using the
original byte lengths of `arguments` and `_meta` from that call.
Encode the envelope and `_meta` without padding, extra fields or unnecessary
escapes. On continuation, reuse the encoded `arguments` and `_meta`, echo
`requestState`, and send only the requested confirmation in `inputResponses`.
The complete request, including its final newline, must fit in 64 KiB.
If either tool returns `bounds_exceeded`, prepare a shorter forward.

Pass the returned `handle` and complete, unchanged `preview` to
`send_forward`. The client must display the full preview, including sender,
recipient, subject, body and omissions, and obtain explicit approval for
this call in the same turn. Leave auto-approval off. The server checks
preview equality on every call. For an unremembered recipient, it also requires
a form response of `accept` with `{"confirm": true}`. With `autoRemember`
enabled, final Bridge acceptance remembers that recipient. Set
`"autoRemember": false` in the configuration and restart the client to stop
automatic learning. At 100 remembered addresses the send can still succeed
and the list stays intact. Only the trusted client can establish human consent.
Clients using MCP `2025-06-18` or `2025-11-25` can advertise form support
with an empty `elicitation` capability.

The result's `outcome` is `accepted` when Bridge acknowledges the message,
`not_submitted` when submission stops before the message body, or `unknown`
when DATA started and final acceptance could not be confirmed. The handle is
spent before the SMTP connection opens. Check Sent yourself after an uncertain
outcome. Croton never retries. Disable `forward.enabled` and restart the
session to return to preview-only forwarding.

### Check the send setup

To check the local send setup without sending anything, run:

```sh
~/bin/croton-mcp doctor --config /home/you/.config/croton/mail.json
```

`doctor` validates the configuration as stdio startup does, so an invalid
configuration stops it with the same error. The SMTP settings that
`forward.enabled` makes stdio startup require are the exception: `doctor`
reports them with the codes below instead. It then checks the write policy,
the SMTP settings and the existing quota state, in that order, and prints
one code on stderr. It never runs the credential helper, connects to Bridge,
or creates, repairs or resets state.

| Code | Exit | Meaning |
| --- | --- | --- |
| `send_setup_ok` | zero | Writes are on, `writes.groups` grants `mail.send`, the SMTP settings are valid and `stateDir` holds intact, initialized quota state |
| `writes_off` | nonzero | `writes.enabled` is false |
| `send_not_granted` | nonzero | `writes.groups` omits `mail.send` |
| `smtp_not_configured` | nonzero | `forward.smtpPort` is missing, or `smtpPort`, `smtpTLSMode`, `smtpSPKISHA256` or `stateDir` is invalid |
| `quota_missing` | nonzero | `stateDir` does not exist or is an empty directory |
| `quota_unavailable` | nonzero | The parent of `stateDir` is missing, the directory or a parent fails the ownership, mode, symlink or ACL checks, the directory is not empty but has no valid quota database, another process held its lock for five seconds, or the database or its checksum is damaged |

`send_setup_ok` is not a live Bridge connection, remaining daily allowance
or proof of delivery. The first send still runs the helper and connects.
Stdio `send_forward` also needs `forward.enabled`, which `doctor` does not
check.

On `quota_missing`, check for earlier reservations before sending again.
Every send attempt reserves a slot, including one that failed or ended with
an uncertain outcome. One state directory holds the reservations of every
Bridge login and configuration that points at it, and Croton counts only the
reservations in the directory `stateDir` names now. Consider every account
that could have shared this `stateDir` or any directory used before it.

- If none of them has ever attempted a send, remove the empty directory,
  since initialization refuses an existing one, and run `setup-send` or
  `init-forward-state`.
- Otherwise, whether you point `stateDir` at a previous directory, restore a
  backup as below, or initialize a new directory, that directory can lack
  reservations made in another directory, or in the same directory after the
  backup was taken. An account can hold reservations in several directories
  at once, for example when its stdio and HTTP configurations name different
  ones, so its most recent send shows only one of them. Unless you can confirm
  that this directory holds every reservation any of those accounts made in
  the last 24 hours, in any directory, keep sending off for all of them until
  24 hours after the last possible reservation it lacks. A restored backup
  lacks every reservation made after it was taken, even at the same path. If
  that time is uncertain, count from when you stopped all sessions. Then
  resume sending with that directory.

On `quota_unavailable`, close other Croton sessions and owner commands, then
run `doctor` again. If it still fails, correct the ownership, mode, symlink or
ACL of the directory and its parents. Croton never resets damaged state.
Pointing `stateDir` at another directory, restoring a backup or initializing
a new directory in place of this one can each lose reservations that still
count toward the daily limit, whether made in another directory or in this
one after a backup was taken. Before doing any of them, consider every account
that could have shared this `stateDir` or any directory used before it, and
every configuration of each, stdio and HTTP alike. Unless you can confirm that
the directory you switch to holds every reservation any of those accounts made
in the last 24 hours, in any directory, keep sending off for all of them until
24 hours after the last possible reservation it lacks, even once `doctor`
reports `send_setup_ok`. A restored backup lacks every reservation made after
it was taken, even at the same path. If that time is uncertain, count from
when you stopped all sessions. Then resume sending with that directory.

### Forward from a remote connector

A paired HTTP client can forward one message per call with `send_forward`
(see [MCP.md](MCP.md#remote-send_forward)). It needs writes on, a terminal
approval that includes `mail.send`, and valid SMTP settings in the
listener's configuration. Leave `forward.enabled` false there: it controls
only stdio, and the listener refuses it. With writes on, naming `smtpPort`
makes the listener validate every SMTP setting at startup. A preview-only
stdio session (`forward.enabled` false) still starts with incomplete settings,
such as no `stateDir`, and then omits [`send_mail`](MCP.md#send_mail); with
`forward.enabled` true, they stop startup.

```json
"forward": {
  "smtpPort": 1025,
  "stateDir": "/home/you/.config/croton/forward",
  "dailyLimit": 50
}
```

[Initialize `stateDir`](#initialize-the-forward-state-directory) once,
using this configuration. To share one quota with stdio, point both configurations at
the same `stateDir` and Bridge login. Every reserved slot from either
transport counts across restarts, including uncertain sends. A call refused
before its reservation, such as a stale message ID, spends none. An invalid
`rememberedRecipients` entry still stops the listener from starting, but
remote calls ignore valid entries and never read, seed or change remembered
recipients.

Set an explicit limit; 50 per rolling 24 hours is recommended, within the
1 to 100 range. Until a stdio call or owner command stores a login's policy,
remote calls use the listener's `dailyLimit`. After that, the stored limit
applies, and Croton never raises it by itself. If the login already has
stored state, run `croton-mcp limits 50 --config "$config"`.

The client's tool approval is the only approval. Croton sends no form and
cannot tell whether a human approved the call. If you choose **Always
allow** for `send_forward`, a prompt-injected client can send forwards you
never see, up to the daily limit. Croton does not deduplicate identical calls.
After an `unknown` outcome, check Sent yourself. Croton never resends. To stop
remote forwarding, remove `smtpPort` or set writes off and restart the
listener. Previously issued grants then lose `send_forward`.

## Updating and rolling back

Before upgrading, close all Croton sessions and owner commands. Back up the
binary and configuration. Migrate any `mutations` or `remoteWrites` section
as in [step 7](#migrating-from-mutations-and-remotewrites) before starting the
new binary. If forwarding is configured, also back up the
entire `forward.stateDir`, preserving its ownership and private permissions.
Install the new binary over `~/bin/croton-mcp` with `install -m 0700`.
If Bridge's certificate changes, pin it again.

The first forward policy lookup, even `limits` on a database with no
reservations, writes a checksum that the previous quota-only release rejects
before SMTP. To roll back to that release, stop all Croton sessions and owner
commands, set the upgraded state aside, and restore the pre-upgrade binary,
configuration and matching state directory.

The backup includes reservations made before the upgrade. If any account
could have reserved a send since the backup, keep forwarding disabled for
all accounts sharing that directory until 24 hours after the last possible
reservation. If the time is uncertain, count from when you stopped all
sessions. Then resume forwarding with the restored state.

## Troubleshooting

- **Startup fails:** check the absolute path, symlinks in any parent, owner,
  mode `0600`, JSON shape, loopback IP, `tlsMode`, trust and helper path.
- **Calls fail with `unavailable`:** Bridge is down, the pin does not match,
  or the helper failed or timed out. Test the helper with synthetic values.
- **Send tools are missing or sends fail with `unavailable`:** run
  `croton-mcp doctor` (see [Check the send setup](#check-the-send-setup))
  before diagnosing Bridge.
- Share only error codes, never configuration contents or live output.
