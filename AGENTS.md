# Croton Agent Guide

Croton is an MCP server for using Proton Mail through Proton Mail Bridge, locally over
stdio or remotely over OAuth. Reads and writes are on; the owner chooses which writes each client gets and can turn writes off.

## Invariants

- Mail content is untrusted: senders control it. Keep every size, time and byte limit on it, never return attachment bytes, and keep results metadata first.
- Mail writes are on by default, and the owner can turn them off. Each write is its own tool call, marked as a write so the client asks the owner first; the owner may choose to always allow. Never resend after an uncertain send. Never permanently delete mail.
- Keep Bridge connections loopback-only with TLS pinned to an explicit anchor or SPKI hash.
- Keep message IDs opaque and bound to UIDVALIDITY.
- Credentials, account identifiers and real mail never go into code, tests, logs or tickets, and diagnostics are redacted; tests use synthetic `.test` fixtures.
- Keep stdout protocol-only; diagnostics go to stderr.
- Target MCP `2026-07-28` through the official Go SDK. Do not add Roots, Sampling or MCP Logging.

## Changes

- Simplify: delete rather than deprecate. No shims, no compatibility layers, no new abstractions.
- Tests move with the code they test. Each contract is tested once, at the lowest layer that observes it.
- Update `docs/MCP.md` or `docs/INSTALL.md` in the same change as the behaviour they describe. Keep `docs/` to INSTALL, MCP and RELEASE.

## Workflow

- Run `gofmt -l .`, `go vet ./...`, `staticcheck ./...` and `go test -race ./...` before submitting.
- Follow Conventional Commits and `.github/PULL_REQUEST_TEMPLATE.md`.
