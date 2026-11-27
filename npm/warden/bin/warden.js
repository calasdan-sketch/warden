#!/usr/bin/env node
'use strict';

// Resolves and execs the real `warden` binary for the current platform.
// Warden itself is a single static Go binary (process supervision, SIGTERM/
// SIGKILL on process groups, signed Ed25519 receipts, a SQLite store) - it
// is not something that can be reimplemented as pure JS, so this wrapper's
// only job is: find the right prebuilt binary and get out of the way.
//
// Binaries ship as small per-platform optionalDependencies
// (@decnutz/warden-<platform>-<arch>), the same pattern esbuild/sharp/turbo
// use, so a Linux CI box never downloads the macOS binary and vice versa.
// Windows is not supported: warden's kill mechanism relies on POSIX
// process groups and signals (SIGTERM/SIGKILL on a negative PGID), which
// have no equivalent on Windows without a from-scratch rewrite around Job
// Objects - this is a deliberate, documented limitation, not an oversight.

const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const PLATFORM_PACKAGES = {
  'linux-x64': '@decnutz/warden-linux-x64',
  'linux-arm64': '@decnutz/warden-linux-arm64',
  'darwin-x64': '@decnutz/warden-darwin-x64',
  'darwin-arm64': '@decnutz/warden-darwin-arm64',
};

function platformKey() {
  return `${process.platform}-${process.arch}`;
}

function resolveBinary() {
  const key = platformKey();
  const pkg = PLATFORM_PACKAGES[key];
  if (!pkg) {
    if (process.platform === 'win32') {
      throw new Error(
        'warden does not support Windows: its kill switch relies on POSIX ' +
        'process groups and signals, which Windows has no equivalent for. ' +
        'Run it under WSL2 or in a Linux/macOS CI job instead.'
      );
    }
    throw new Error(
      `warden has no prebuilt binary for ${key}. Supported: ` +
      `${Object.keys(PLATFORM_PACKAGES).join(', ')}.`
    );
  }
  try {
    // require.resolve finds the installed optionalDependency's package.json;
    // the binary sits next to it at bin/warden (see each platform package).
    const pkgJsonPath = require.resolve(`${pkg}/package.json`);
    return path.join(path.dirname(pkgJsonPath), 'bin', 'warden');
  } catch (err) {
    throw new Error(
      `warden's platform binary (${pkg}) didn't install. This usually ` +
      `means npm install ran with --no-optional, or this platform/arch ` +
      `combination was skipped. Try: npm install ${pkg} --save-optional`
    );
  }
}

function main() {
  let binPath;
  try {
    binPath = resolveBinary();
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    process.exit(1);
  }
  // The platform package has no "bin" entry, so npm may leave the binary
  // without its execute bit; set it rather than fail with EACCES.
  try {
    fs.accessSync(binPath, fs.constants.X_OK);
  } catch (_) {
    try { fs.chmodSync(binPath, 0o755); } catch (_) { /* spawn below reports it */ }
  }
  const result = spawnSync(binPath, process.argv.slice(2), {
    stdio: 'inherit',
  });
  if (result.error) {
    process.stderr.write(`failed to run warden binary at ${binPath}: ${result.error.message}\n`);
    process.exit(1);
  }
  if (result.status === null) {
    const sigs = require('os').constants.signals;
    process.exit(128 + (sigs[result.signal] || 1));
  }
  process.exit(result.status);
}

main();
