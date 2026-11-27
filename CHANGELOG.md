# Changelog

## 0.1.3 - 2026-11-27

Shell-policy gaps closed (still pattern matching, not a sandbox; the README lists what remains bypassable):

- Wildcards and braces: `{a,b}` is expanded and a wildcard that could match a credential file (`cat .e*`, `cat .*`, `cat ~/.ssh/id_*`, `cat /etc/sh*`) is held for approval (or denied with `files.credential_adjacent: deny`). Words are also split at `<`, `>` and `=` (`cat<.envrc`, `--file=.envrc`).
- Variable expansion (`$NAME`, `${...}`) and `$'...'` quoting are refused like `$(...)` already was, because the command cannot be resolved statically. Only under `shell.default: deny`.
- `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/*`, `id_dsa*` and `ssh_host_*_key` are credential-adjacent.
- Writes to `~/.bashrc`, `.profile`, `.zshrc` and the other shell startup files, `/etc/profile`, and `authorized_keys` need approval: shell redirects, `tee`, `cp`, `sed -i` and the like, and now the Claude Write/Edit tools (the hook used to report every file tool as a read).
- `git push --force`, `-f`, `--force-with-lease`, `--force-if-includes`, `+branch`, `--mirror`, and `git -c ...` need approval.
- Inline interpreter code (`node -e/-p`, `python -c`, `perl -e`, `ruby -e`, `php -r`, `bash/sh/zsh -c`, `eval`) needs approval even when the interpreter is allowlisted. A binary that is not allowlisted is still a plain deny.
- Kept: the launcher execute-bit fix; platform tarballs repacked with the binary at 0755.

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
