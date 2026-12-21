# Mail release checklist

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`, which builds
`croton-mcp` with `CGO_ENABLED=0 -trimpath` for linux and darwin on amd64 and
arm64, stamps the tag into `serverInfo.version`, packages the four builds into
one MCPB bundle with `go run ./internal/releasebundle`, writes the bundle's MCP
Registry `server.json`, writes `SHA256SUMS` over the binaries, the bundle and
`server.json`, and publishes a GitHub release. A missing build or a tag that is
not `vX.Y.Z` or `vX.Y.Z-<prerelease>` stops the workflow before it publishes.
A tag containing a hyphen is a prerelease.

1. Pick a commit on `main` that a maintainer reviewed and that passed CI.
2. Get explicit maintainer approval to publish; tagging publishes.
3. Tag and push: `git tag -a vX.Y.Z <sha> -m vX.Y.Z && git push origin vX.Y.Z`.
4. Watch the Release workflow; on failure, fix forward with a new tag.
5. Never move, reuse or delete a published tag or replace its assets.
6. Check: `gh release view vX.Y.Z` lists four `croton-mcp-vX.Y.Z-<os>-<arch>`
   binaries, `croton-mcp-vX.Y.Z.mcpb`, `server.json` and `SHA256SUMS`.
7. Publishing to the MCP Registry stays manual; see
   [List a release in the MCP Registry](#list-a-release-in-the-mcp-registry).

To install published bytes, download the native binary and `SHA256SUMS` with
the GitHub CLI (`gh`). Go is not needed; set `ASSET` to your OS (`linux` or
`darwin`) and CPU (`amd64`, or `arm64` for ARM and Apple silicon):

```sh
RELEASE_TAG=vX.Y.Z
ASSET="croton-mcp-$RELEASE_TAG-linux-amd64"
gh release download "$RELEASE_TAG" --repo wevial/croton-mcp --pattern "$ASSET" --pattern SHA256SUMS
grep " $ASSET\$" SHA256SUMS | sha256sum -c -   # macOS: shasum -a 256 -c -
```

On mismatch, STOP. Then install the binary as described in
[INSTALL.md](INSTALL.md). Checksums provide integrity, not signatures
or provenance. Publishing grants no authority to install, enable writes, or
make a live `tools/call`.

## Install the MCPB bundle

`croton-mcp-vX.Y.Z.mcpb` holds the four binaries, a POSIX launcher, its
`manifest.json` and `LICENSE`. It runs locally over stdio on Linux or macOS on
amd64 or arm64; it hosts nothing. Before installing it you need:

- Proton Mail Bridge running and logged in on the same computer.
- An existing Croton configuration file that you wrote and trust, with Bridge's
  certificate pinned and your own credential helper, as in
  [INSTALL.md](INSTALL.md) steps 2 to 4. The bundle never creates one.

Mail writes are on unless that file sets `"writes": {"enabled": false}`;
`croton-mcp setup`, run from a release binary as in
[INSTALL.md](INSTALL.md), writes it with writes off. Verify the bundle as above with
`ASSET=croton-mcp-$RELEASE_TAG.mcpb`, then open it in an MCPB client and pick
the configuration file when asked. The launcher maps `uname -s` and `uname -m`
to one bundled binary and runs it with exactly `--config` and that path, on the
client's stdio. It stops first if the path is not an existing absolute file or
the system or CPU is not supported.

## List a release in the MCP Registry

The release's `server.json` names `io.github.wevial/croton-mcp`, its version
without the leading `v`, and one stdio `mcpb` package: the bundle's release URL
and its `fileSha256`. It lists no remote. Nothing submits it automatically.
With explicit maintainer approval for this release:

1. Download `server.json`, the bundle and `SHA256SUMS`, and check both against
   `SHA256SUMS` as above.
2. Validate `server.json` against the JSON Schema its `$schema` names, and
   check that `fileSha256` equals the bundle's SHA-256.
3. Smoke the bundle natively on at least one Linux and one macOS machine:
   install it in an MCPB client with a trusted configuration and check that
   the server starts and lists its tools, without calling any tool.
4. Only then submit that `server.json` unchanged with the registry's
   `mcp-publisher`, signed in to GitHub for the `io.github.wevial` namespace.
