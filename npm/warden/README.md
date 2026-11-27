<!-- Image URLs are absolute on purpose: npm does not resolve relative paths. -->
![warden: supervise an AI agent run and seal a signed receipt](https://raw.githubusercontent.com/calasdan-sketch/warden/master/docs/brand/warden-banner.png)

**Wrap any AI agent command, check its tool calls against a policy, and get a signed receipt of what it did, even if you kill it.**

```bash
npx @decnutz/warden version        # no Go needed
npm install -g @decnutz/warden     # or install once, then run: warden
```

Linux and macOS (x64 and arm64) only. **Windows is not supported** (kill uses POSIX process groups); use WSL2. This package installs the matching prebuilt binary for your platform.

```bash
warden init                        # creates ~/.warden (database, signing key, policy)
warden wrap -- ls                  # supervise a command; seals a receipt
warden verify                      # expect: verified 1/1 receipts, chain intact
```

- **Supervises any command** and seals a signed, hash-chained receipt, even on Ctrl-C or kill.
- **Gates tool calls** with `warden gate` (exit 0 allow, 3 deny, 4 needs approval), for hooks such as Claude Code's PreToolUse.
- **Local only.** One binary, one SQLite file, a dashboard on localhost. No cloud, no account.

## Limits up front

- **Same-user trust.** warden and the agent run as the same OS user, so a hostile agent can read the signing key and rewrite history. `verify` detects tampering afterwards; it does not prevent it. Run the agent as a separate user or container and keep a SIEM copy (`warden export`).
- **The shell policy is a speed bump, not a sandbox.** It reads the command *text*. What it does since 0.1.3: every segment of a chained command (`; & && | ||`, newline) must be allowlisted; `$(...)`, backticks, `$NAME` / `${...}` / `$'...'` and unterminated quotes are refused (they cannot be resolved without running the shell); quotes are removed and `{a,b}` braces are expanded before words are compared with credential names (`.env*`, `id_rsa*`, `.netrc`, `*credentials*`, `/etc/shadow`, `/etc/sudoers`, ssh keys, ...); a wildcard that could match one of those (`cat .e*`, `cat ~/.ssh/id_*`) is held for approval; writes to shell startup files and `authorized_keys` (`>> ~/.bashrc`, `tee`, `cp`, `sed -i`, or the Write/Edit tool) are held for approval; `git push --force` / `-f` / `--force-with-lease` / `+branch` and `git -c ...` are held for approval; and inline interpreter code (`node -e`, `python -c`, `perl -e`, `ruby -e`, `bash -c`, `sh -c`, `eval`) is held for approval, even when the interpreter is on the allowlist. "Held for approval" means the Claude hook asks you; `files.credential_adjacent: deny` turns the file checks into refusals. **Still bypassable:** an encoded payload (`echo BASE64 | base64 -d | sh`), a script written with one command and run with another, `xargs` / `find -exec` / `awk system()` helpers, a git alias or hook already in the repo config, a wildcard that only reaches a credential through a symlink, a path assembled at run time by a program you allowed, and any file not on the known-name list. A wildcard made only of wildcards (`cat *`) is not flagged. With `shell.default: allow`, the variable/`$()` refusal does not apply. These checks can also hold harmless commands (for example `python3 -m pytest -c cfg.ini`). Real enforcement needs a sandbox; use `warden gate --claude-hook` for Claude Code.
- **Tested on Linux only** (Go 1.27.4 under WSL2). Not built or tested on macOS or Windows; the darwin and linux-arm64 binaries are cross-compiled and have not been run.
- Default policy allows only: git, go, npm, node, python3, ls, cat, echo, mkdir, curl. Edit `~/.warden/policy.yaml` to change it.

Full docs, threat model and source: https://github.com/calasdan-sketch/warden

MIT licensed. Calas Automations.
