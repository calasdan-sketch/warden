# Claude Code hook recipe

`warden gate --claude-hook` reads Claude Code's PreToolUse JSON on stdin and answers in Claude Code's format.
Deny exits 2 (the only code Claude Code treats as "block"); needs-approval returns `permissionDecision: ask`;
unreadable input fails closed (exit 2). Checked against code.claude.com/docs/en/hooks (2026-11-27).

Add to `.claude/settings.json`:

```json
{ "hooks": { "PreToolUse": [ { "matcher": "Bash|Read|Write|Edit|WebFetch",
  "hooks": [ { "type": "command", "command": "warden", "args": ["gate", "--claude-hook"] } ] } ] } }
```

Try it without Claude Code:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"ls && terraform apply"}}' | warden gate --claude-hook; echo $?   # 2
```

Limits: Bash commands are split on `; & && | ||` and newlines and every segment's binary must be allowlisted;
`$(...)`, backticks, `<(...)` and unterminated quotes are refused because they cannot be verified. This is still
a policy check, not a sandbox: an allowlisted interpreter (`python3`, `node`) can run anything.
