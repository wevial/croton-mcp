## What and why

<!-- One focused change. Link the ticket or issue. -->

## How to test

```sh
go build ./... && go vet ./... && go test -race ./...
```

## Checklist

- [ ] Title and commits follow Conventional Commits
- [ ] Tests cover changed behaviour, once, at the lowest layer
- [ ] No credentials, account identifiers, mailbox content or unredacted logs
- [ ] IMAP writes stay Seen `UID STORE`, native `UID MOVE` and one `\Draft` `APPEND` to Drafts, each behind its scope; writes stay on by default for local stdio, or N/A
- [ ] `docs/MCP.md` or `docs/INSTALL.md` updated, or N/A
