# Croton MCP for Proton Mail

Croton is an unofficial [Model Context Protocol](https://modelcontextprotocol.io/)
server for Proton Mail through Proton Mail Bridge, on Linux and macOS. It
reaches your mailbox only through Bridge over loopback TLS and offers an
assistant named, bounded tools instead of your account. You connect it one of
two ways:

- **Local (stdio):** your MCP client starts Croton on the same machine and
  talks to it over standard input and output. Nothing listens on the network.
- **Remote (OAuth):** Croton serves MCP on an HTTPS origin you publish, and a
  connector such as claude.ai signs in through OAuth after you approve the
  pairing in a terminal.

Croton is an unofficial community project. It is not affiliated with or
endorsed by Proton AG and does not use Proton branding. The repository bundles
no credentials, account identifiers or mailbox content; its tests use synthetic
fixtures.

## Permissions

Mail writes are on by default, and the setup below starts read-only. Tools come
in three permission groups; the [MCP reference](docs/MCP.md) documents each
tool, and the [tool list](#tool-list) at the end names them by group.

| Group | What the assistant can do | What it cannot do |
| --- | --- | --- |
| `mail.read` | list folders, search, search several named folders together, read messages and threads, read several selected messages together, list attachment metadata, preview a local forward, preview what a read or star change would do, check INBOX for new entries, look in Sent for possible copies of a message, check the send setup | change or send anything |
| `mail.organize` | mark read or starred, apply a previewed read or star change once, move, archive, trash and restore, mark spam, label, manage folders and labels, save, edit and discard drafts, save an attachment on the Croton host | send, even a draft it saved |
| `mail.send` | send new mail, reply, forward, send a saved draft, leave a mailing list | — |

A local client gets the reads and every write the configuration allows, and
`writes.groups` narrows them ([details](docs/INSTALL.md#limit-local-writes-by-group)).
A remote client gets the groups you approve when pairing. Even with
`mail.organize`, a remote client can archive or trash mail only after you set
`"writes": {"enabled": true}` explicitly. Croton never empties Trash or deletes
from it, but your account's Trash retention, set in Proton, still applies.
`"writes": {"enabled": false}` turns every write off on both transports.

Sending, on either transport, also needs:

- Bridge's [SMTP port](docs/INSTALL.md#turn-on-sending) in `forward.smtpPort`;
- a `forward.stateDir` that
  [`init-forward-state` has initialized](docs/INSTALL.md#initialize-the-forward-state-directory).
  An empty directory you create yourself is not enough;
- room in the [rolling 24-hour send limit](docs/INSTALL.md#daily-send-limit).
  Each message submitted over SMTP reserves a slot first and keeps it even
  when the outcome is uncertain.

A local inline forward of a prepared preview also needs
[`forward.enabled`](docs/INSTALL.md#send-one-approved-forward-through-local-bridge).

## Install

Croton is in beta, and these docs target the published `v0.1.0-beta.12`
prerelease. Pick a version on
[GitHub Releases](https://github.com/wevial/croton-mcp/releases), which lists
prereleases too. Features marked **(since beta.12)** below are missing from
earlier tags. The reference marks changes made after `v0.1.0-beta.12`, which
are only on `main`.

Download a release binary and its `SHA256SUMS` with the GitHub CLI. Set
`RELEASE_TAG` to the tag you picked, and `ASSET` to your OS (`linux` or
`darwin`) and CPU (`amd64` or `arm64`). On macOS, replace `sha256sum -c -`
with `shasum -a 256 -c -`:

```sh
RELEASE_TAG=v0.1.0-beta.12
ASSET="croton-mcp-$RELEASE_TAG-linux-amd64"
gh release download "$RELEASE_TAG" --repo wevial/croton-mcp --pattern "$ASSET" --pattern SHA256SUMS &&
  grep " $ASSET\$" SHA256SUMS | sha256sum -c - &&
  umask 077 && mkdir -p ~/bin && install -m 0700 "$ASSET" ~/bin/croton-mcp
```

The binary is installed only if the download and checksum check succeed. To
build a tag from source with Go 1.27.5 instead, see
[docs/INSTALL.md](docs/INSTALL.md#1-get-the-binary).

## Set up a local client (read-only)

You need Linux or macOS, with Proton Mail Bridge running and logged in.
Replace `/home/you` below with your absolute home directory (on macOS,
`/Users/you`).

1. Make a private configuration directory:

   ```sh
   umask 077 && mkdir -p ~/.config/croton
   ```

2. Pin Bridge's certificate. In Bridge's settings, note its IMAP port and
   security mode (`starttls` or `implicit`), export its TLS certificate and
   save it as `~/.config/croton/bridge-leaf.pem`
   ([rules](docs/INSTALL.md#2-pin-the-bridge-certificate)).
3. Write a credential helper you trust, such as
   `/home/you/bin/croton-credentials`. It is a program you own that prints the
   Bridge-generated IMAP username and password (not your Proton password) as
   one JSON object with exactly the keys `username` and `password`, for
   example `{"username":"user@example.test","password":"synthetic"}`. It runs
   without a shell or terminal, so follow the
   [helper rules](docs/INSTALL.md#3-write-a-credential-helper), and never run
   the real helper by hand to look at its output.
4. Create `~/.config/croton/mail.json` with mode `0600`, using the IMAP port
   and security mode from step 2. `"writes": {"enabled": false}` keeps this
   first setup read-only; the [Permissions](#permissions) section covers
   turning writes on, and
   [docs/INSTALL.md](docs/INSTALL.md#4-write-the-configuration) every field.

   ```json
   {
     "imap": {
       "host": "127.0.0.1",
       "port": 1143,
       "tlsMode": "starttls",
       "credentialCommand": ["/home/you/bin/croton-credentials"],
       "tls": {"trustAnchorFile": "/home/you/.config/croton/bridge-leaf.pem"}
     },
     "writes": {"enabled": false}
   }
   ```

5. Register a stdio server in your MCP client with command
   `/home/you/bin/croton-mcp` and arguments
   `["--config", "/home/you/.config/croton/mail.json"]`. Pass no credentials
   or environment.
6. Ask your client to list your folders. The first call runs the helper,
   connects to Bridge with the pinned certificate and returns your folder
   names without changing anything. If it fails, see
   [Troubleshooting](docs/INSTALL.md#troubleshooting).

## Connect claude.ai (remote, read-only)

Follow the
[read-only claude.ai example](docs/INSTALL.md#remote-connector-on-claudeai-read-only)
end to end. It uses a separate configuration and helper pointed at a Bridge
holding only synthetic mail, with `"writes": {"enabled": false}`, publishes
Croton on a dedicated HTTPS origin through Tailscale Funnel or your own HTTPS
proxy, pairs from a terminal, approves the sign-in with a comparison code and
shows how to unpair.

## Attach files to a draft

No MCP tool takes a file path or URL. A draft's files come from one of two
places:

- **Files already in your mailbox.** List a message's attachments to get their
  opaque part IDs, then name the parts when saving a draft
  ([reference](docs/MCP.md#create_draft)). This works over both transports.
- **Files on your own devices.** These reach Croton only through an owner
  upload to the remote listener's private tailnet origin, never over stdio: [from a browser on your tailnet](docs/INSTALL.md#upload-files-from-a-browser-on-your-tailnet),
  or [from a paired Mac with `croton-mcp upload`](docs/INSTALL.md#stage-files-from-a-paired-mac)
  **(since beta.12)**. Each upload returns one upload ID, which one draft can use
  once.

Either way, a draft holds up to 10 files, and the whole encoded message, with
its headers, text, MIME boundaries and base64-encoded files, must fit within
24,000,000 bytes **(since beta.12; earlier tags allow up to three files of
96 KiB in total)**. Base64 adds
about a third to each file, so the files themselves must total well under
that.

## Send from an approved address

To save and send drafts from another address of the same Proton account,
list it for the Bridge login in
[`writes.draftSenders`](docs/INSTALL.md#send-drafts-from-another-address).
Sending a saved draft is a separate call that your client must ask you to
approve. Its arguments repeat the draft exactly: the From address, every To
address in order, the subject, the text and each file's fingerprint. The
[worked example](docs/MCP.md#example-send-a-draft-from-an-approved-address)
walks through one draft with four recipients and three uploaded files.

Message IDs and uploads do not survive a restart: search again for fresh
IDs, and upload the files again. A refusal only because the sender is not
approved leaves a valid upload in place for a corrected call
**(since beta.12)**. After an uncertain send, check Sent before doing anything
else. Never retry blindly; Croton never resends.

## Security summary

Croton keeps access local and narrow, but the assistant you connect decides
where returned content goes. Content returned to a cloud-backed assistant can
reach that assistant's model provider. Croton limits disclosure; it does not
guarantee confidentiality after that handoff or that returned content stays on
your machine. A local stdio transport means Croton runs locally, not that the
model does.

Croton cannot verify that a human approved a tool call. Any approval prompt
comes from your MCP client. Writes are on by default, so an auto-approving or
prompt-injected client could change read state, move, label, archive or trash
mail, or send mail up to the daily limit. Use a client that asks before each
write, or set `"writes": {"enabled": false}`. After an uncertain send, check
Sent yourself; Croton never resends.

Tool results are metadata first and capped, attachment bytes are never
returned, message IDs are opaque and bound to UIDVALIDITY, credentials never
appear in tool output or audit lines, and Bridge connections are loopback-only
with TLS pinned to an explicit anchor or SPKI hash.

Croton trusts the operating system, your user account, your Proton account and
Bridge. See [SECURITY.md](SECURITY.md) for reporting, the attackers in scope
and residual risks.

## Development

```sh
test -z "$(gofmt -l $(git ls-files '*.go'))"
go build ./... && go vet ./... && "$GOBIN/staticcheck" ./... && go test -race ./...
```

[CONTRIBUTING.md](CONTRIBUTING.md) sets `GOBIN`. See [docs/RELEASE.md](docs/RELEASE.md).

## License

Croton is licensed under the [Apache License 2.0](LICENSE).

## Tool list

<details>
<summary>Every tool, by permission group</summary>

### `mail.read`

- `list_folders`, `search_mail`, `get_message`, `get_thread`
- `get_messages` (up to ten selected messages in one call, one result per ID)
- `search_folders` (up to five named mailboxes in one call, one result row and
  cursor per mailbox)
- `list_attachments` (metadata only), `select_digest_candidates`
- `prepare_forward` (local stdio only; previews, sends nothing)
- `preview_cleanup` (shows which messages a read or star change would alter;
  changes nothing)
- `check_inbox_arrivals` (INBOX entries since the last call, on demand)
- `check_sent_message` (possible Sent copies after an uncertain send; no
  proof of delivery)
- `server_status` (version, draft and send availability, quota setup)

### `mail.organize`

- `mark_read`, `mark_unread`, `star_mail`, `unstar_mail`
- `apply_cleanup` (applies the client's latest previewed read or star change
  once; over HTTP also needs `mail.read`)
- `move_mail`, `archive_mail`, `trash_mail`, `restore_from_trash`
- `mark_spam`, `unmark_spam`, `apply_label`, `remove_label`
- `create_mailbox`, `rename_mailbox`, `delete_mailbox` (exact `Folders/` or
  `Labels/` names; only an empty folder can be deleted)
- `create_draft`, `create_forward_draft`, `edit_draft`, `discard_draft`
- `list_sender_addresses` (read-only, with `writes.exposeDraftSenders` set)
- `save_attachment` (with `attachments.exportDir` set)

### `mail.send`

- `send_mail`, `send_mail_with_attachments`, `send_draft`
- `reply_mail`, `reply_mail_with_attachments`, `reply_all_mail`
- `send_forward`, `forward_with_attachments`
- `unsubscribe`

</details>
