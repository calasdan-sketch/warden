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
- **The shell policy is a speed bump, not a sandbox.** Every segment of a chained command must be allowlisted, and `$(...)`, backticks and unterminated quotes are refused. But an allowlisted interpreter (`python3 -c ...`, `node -e ...`, `git` aliases) can still run anything. Real enforcement needs a sandbox; use `warden gate --claude-hook` for Claude Code.
- **Tested on Linux only** (Go 1.27.4 under WSL2). Not built or tested on macOS or Windows; the darwin and linux-arm64 binaries are cross-compiled and have not been run.
- Default policy allows only: git, go, npm, node, python3, ls, cat, echo, mkdir, curl. Edit `~/.warden/policy.yaml` to change it.

Full docs, threat model and source: https://github.com/calasdan-sketch/warden

MIT licensed. Calas Automations.
