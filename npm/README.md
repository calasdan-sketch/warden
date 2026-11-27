# @decnutz/warden npm packaging

Thin npm wrapper so `npx @decnutz/warden` (or `npm install -g @decnutz/warden`)
works with no Go toolchain required — same pattern esbuild/sharp/turbo use.

## Layout

- `warden/` — the main `@decnutz/warden` package. `bin/warden.js` is a Node
  dispatcher: it maps `process.platform`-`process.arch` to the right
  `optionalDependency`, resolves the installed one, and execs its bundled
  binary with `spawnSync`, forwarding stdio and exit code.
- `warden-linux-x64/`, `warden-linux-arm64/`, `warden-darwin-x64/`,
  `warden-darwin-arm64/` — one tiny package per platform, each just a
  `package.json` (with `os`/`cpu` fields so npm only installs the matching
  one) plus `bin/warden`, the real Go binary for that platform. npm resolves
  the right one automatically at install time.

Windows is NOT supported. Warden's kill mechanism depends on POSIX process
groups and signals (`syscall.Kill`, `SysProcAttr.Setpgid`) that don't exist
in Go's windows build — confirmed via real compile errors, not assumed. The
dispatcher gives a clear error rather than failing silently there.

## Rebuilding the binaries

From the repo root, with Docker:

```
for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  GOOS=${platform%/*}; GOARCH_RAW=${platform#*/}
  GOARCH=$([ "$GOARCH_RAW" = amd64 ] && echo amd64 || echo arm64)
  docker run --rm -v "$PWD:/src" -w /src -e CGO_ENABLED=0 -e GOOS=$GOOS -e GOARCH=$GOARCH \
    golang:1.26 go build -o dist/$GOOS-$([ "$GOARCH" = amd64 ] && echo x64 || echo arm64)/warden ./cmd/warden
done
```

Then copy each `dist/<platform>/warden` into
`npm/warden-<platform>/bin/warden` (see the (deleted, one-off)
`_copy_bins.ps1` pattern — a few `Copy-Item` lines).

modernc.org/sqlite (pure Go, no cgo) is what makes CGO_ENABLED=0
cross-compilation work cleanly here.

## Smoke test (verified 2026-11-07)

Built `dist/linux-x64/warden`, laid it out as the `@decnutz/warden-linux-x64`
optional dependency inside a clean `node:20-slim` container, and ran
`node bin/warden.js version` / `--help` through the real dispatcher — both
worked, printing the real binary's output and exiting 0. The other three
platform binaries are cross-compiled and present but only linux-x64 has been
binary-executed and verified so far (linux-arm64/darwin-* can't be run from
an x64 Linux or Windows host without emulation).

## Status

Local package tree is complete and the dispatcher path is verified on
linux-x64. NOT yet published — nothing goes to the npm registry without
explicit sign-off. Version is currently 0.1.2 across all five packages;
bump together when publishing.
