# Croton MCP for Proton Mail

Croton is a [Model Context Protocol](https://modelcontextprotocol.io/) server
for Proton Mail on Linux and macOS. It reaches your mailbox only through Proton
Mail Bridge over loopback TLS and offers an assistant named, bounded tools
instead of your account, over stdio to a local client or over OAuth to a remote
connector such as claude.ai. It reads, organizes and sends mail; you choose
which writes each client gets and can turn writes off.

Croton is an unofficial community project. It is not affiliated with or
endorsed by Proton AG and does not use Proton branding. The repository bundles
no credentials, account identifiers or mailbox content; its tests use synthetic
fixtures.

## What it can do

Tools come in three permission groups. A local client gets the reads and every
write the configuration allows; `writes.groups` narrows them. A remote client
gets the groups you approve when pairing. See [docs/MCP.md](docs/MCP.md).

### `mail.read`

- `list_folders`, `search_mail`, `get_message`, `get_thread`
- `list_attachments` (metadata only), `select_digest_candidates`
- `prepare_forward` (local stdio only; previews, sends nothing)

### `mail.organize`

- `mark_read`, `mark_unread`, `star_mail`, `unstar_mail`
- `move_mail`, `archive_mail`, `trash_mail`, `restore_from_trash`
- `mark_spam`, `unmark_spam`, `apply_label`, `remove_label`
- `create_mailbox`, `rename_mailbox`, `delete_mailbox` (exact `Folders/` or
  `Labels/` names; only an empty folder can be deleted)
- `create_draft`, `edit_draft`, `discard_draft`
- `list_sender_addresses` (read-only, with `writes.exposeDraftSenders` set)
- `save_attachment` (with `attachments.exportDir` set)

### `mail.send`

- `send_mail`, `send_mail_with_attachments`, `send_draft`
- `reply_mail`, `reply_mail_with_attachments`, `reply_all_mail`
- `send_forward`, `forward_with_attachments`
- `unsubscribe`

Sending needs Bridge's SMTP port and an initialized forward state directory;
a prepared inline forward over stdio also needs `forward.enabled`. A remote
client gets Archive and Trash only with an explicit
`"writes": {"enabled": true}`. Croton never empties Trash or deletes from it,
but your account's Trash retention, set in Proton, still applies.

## Install

Download a release binary and its `SHA256SUMS` with the GitHub CLI. Set
`ASSET` to your OS (`linux` or `darwin`) and CPU (`amd64` or `arm64`). On
macOS, replace `sha256sum -c -` with `shasum -a 256 -c -`:

```sh
RELEASE_TAG=vX.Y.Z
ASSET="croton-mcp-$RELEASE_TAG-linux-amd64"
gh release download "$RELEASE_TAG" --repo wevial/croton-mcp --pattern "$ASSET" --pattern SHA256SUMS &&
  grep " $ASSET\$" SHA256SUMS | sha256sum -c - &&
  umask 077 && mkdir -p ~/bin && install -m 0700 "$ASSET" ~/bin/croton-mcp
```

The binary is installed only if the download and checksum check succeed. To
build a release tag from source with Go 1.27.5 instead, see
[docs/INSTALL.md](docs/INSTALL.md#1-get-the-binary).

## Connect a local client (stdio)

1. Start Proton Mail Bridge and log in. Note its IMAP port and security mode
   (`starttls` or `implicit`) and export its TLS certificate to pin it.
2. Write a credential helper: a program you own that prints the
   Bridge-generated IMAP username and password as one JSON object.
3. Create `~/.config/croton/mail.json` with mode `0600`, naming the loopback
   endpoint, the pinned certificate (`tls.trustAnchorFile` or
   `tls.spkiSha256`) and the helper as an argv array, as in this
   [example](docs/INSTALL.md#4-write-the-configuration):
   `"credentialCommand": ["/home/you/bin/croton-credentials"]`.
4. Register a stdio server with command `/home/you/bin/croton-mcp` and
   arguments `["--config", "/home/you/.config/croton/mail.json"]`, replacing
   `/home/you` here and in step 3 with your absolute home directory.
5. Ask your client to list your folders. The first call runs the helper and
   connects to Bridge.

[docs/INSTALL.md](docs/INSTALL.md) has the configuration fields, the helper's
rules, `writes.groups`, sending and saving attachments.

## Connect a remote connector (claude.ai)

Prepare a separate configuration and helper as in steps 1 to 3, pointed at a
Bridge with only synthetic mail and `"writes": {"enabled": false}`, then:

1. Publish Croton on a dedicated HTTPS origin. For Tailscale Funnel, first
   meet the node, HTTPS, Funnel and operator
   [prerequisites](docs/INSTALL.md#remote-connector-on-claudeai-read-only),
   then run `~/bin/croton-mcp serve --public=tailscale --authorizer owner
   --config "$HOME/.config/croton/synthetic.json" --state-dir
   "$HOME/.local/state/croton-synthetic"`. Type `yes` only if you approve
   publishing every path on that host's port 443, and leave it running.
2. In a second terminal, run `~/bin/croton-mcp pair --state-dir
   "$HOME/.local/state/croton-synthetic"`. It prints no link, only the time the
   pairing window closes (five minutes from `pair` by default).
3. In Claude's Connectors settings, in any browser, add a custom connector
   with the HTTPS origin plus `/mcp`. Choose **Sign in now** and **Register
   automatically** while the pairing window is open.
4. When the sign-in page shows a comparison code, run `~/bin/croton-mcp
   approve --state-dir "$HOME/.local/state/croton-synthetic"`, check the
   client, redirect URI, resource and groups it lists, enter the code shown in
   the browser and select **Continue after approval** in that browser.
5. Enable the connector in a chat and ask it to list your folders.

[docs/INSTALL.md](docs/INSTALL.md#remote-connector-on-claudeai-read-only)
covers proxies, base paths, tailnet approval, lifetimes and unpairing, and
[step 7](docs/INSTALL.md#7-mail-writes) migrating older configurations.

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
