# Changelog

## 0.1.2 - 2026-11-27

- Docs: branded README with a real demo transcript, limits up front, READMEs for the npm packages, and a LICENSE file.
- `warden --help` now ends with a one-line "Start here" hint.
- Fixed: the credential-file check in shell commands was fooled by shell quoting (`cat .en''v`, `cat .e"n"v`, `cat .\env` all read `.env` but passed as allowed). Quotes and backslashes are now removed before the check. `.netrc`, `.pgpass` and `.htpasswd` are now credential-adjacent. Wildcards are still not expanded; the README says so.
- Fixed: the npm launcher now sets the execute bit on the platform binary when npm leaves it off (the platform packages have no `bin` entry), instead of failing with EACCES. The platform tarballs are also packed with the binary executable.

## 0.1.1 - 2026-11-27

- Fixed: the shell allowlist now checks every command in a chain (`a && b`, pipes, `;`), not only the first word. Command substitution (`$(...)`, backticks, `<(...)`) and unbalanced quotes are refused because they cannot be verified.
- Fixed: `wrap` keeps quoted arguments intact, so `wrap python3 -c "..."` runs as typed.
- Fixed: `gate` with no `--tool` now refuses (exit 2) instead of allowing.
- Fixed: `dashboard` refuses to listen on 0.0.0.0 without access tokens.
- New: `gate --claude-hook` is a Claude Code PreToolUse hook (exit 2 blocks the tool). Setup is in docs/hooks.md.
- Refusal messages now say which policy.yaml to edit.
- New: `make release` builds Linux and macOS binaries for the npm packages. Tests: 119 pass on Linux. Windows is still not supported.
- Known limit: allowlisted interpreters (python3 -c, node -e) can still run anything. Do not rely on the allowlist as a sandbox.
