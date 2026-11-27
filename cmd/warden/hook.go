package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"time"

	"warden/internal/model"
	"warden/internal/policy"
	"warden/internal/redact"
)

// claudeHookInput is the part of a Claude Code PreToolUse payload we use.
type claudeHookInput struct {
	ToolName  string `json:"tool_name"`
	ToolInput struct {
		Command  string `json:"command"`
		FilePath string `json:"file_path"`
		URL      string `json:"url"`
	} `json:"tool_input"`
}

// claudeHook implements `warden gate --claude-hook`: read a Claude Code
// PreToolUse JSON payload on stdin and answer the way Claude Code expects.
// Claude Code blocks only on exit 2 (stderr is shown to the model); any other
// non-zero exit is NON-blocking, so deny must be 2, not gate's usual 3.
// Anything we cannot read or understand fails closed (exit 2).
func (a *app) claudeHook() int {
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	var in claudeHookInput
	if err == nil {
		err = json.Unmarshal(b, &in)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "warden: cannot read hook input (fail closed):", err)
		return 2
	}
	if in.ToolName == "" {
		fmt.Fprintln(os.Stderr, "warden: hook input has no tool_name (fail closed)")
		return 2
	}
	sp := &model.Span{
		Kind: model.SpanToolCall, Tool: in.ToolName, RunID: "claude-hook", AgentID: "claude-code",
		FleetID: "default", StartedAt: time.Now().UTC(),
	}
	switch in.ToolName {
	case "Bash", "PowerShell":
		sp.Tool = "bash"
		sp.ArgsSummary, _ = redact.RedactString(in.ToolInput.Command)
	case "Read", "Write", "Edit", "MultiEdit", "NotebookEdit":
		sp.Kind, sp.Path, sp.Op = model.SpanFileOp, in.ToolInput.FilePath, "read"
		if in.ToolName != "Read" {
			sp.Op = "write" // Write/Edit/MultiEdit/NotebookEdit change the file
		}
	case "WebFetch":
		u, perr := url.Parse(in.ToolInput.URL)
		if perr != nil || u.Hostname() == "" {
			fmt.Fprintf(os.Stderr, "warden: blocked WebFetch: cannot read a host from the URL (fail closed)\n")
			return 2
		}
		sp.Kind, sp.Host = model.SpanNetEgress, u.Hostname()
	}
	res := policy.NewEvaluator(a.pol, a.st).Evaluate(sp)
	switch res.Decision {
	case policy.Deny:
		fmt.Fprintf(os.Stderr, "warden: blocked: %s\n", res.Reason)
		return 2
	case policy.RequireApproval:
		out, _ := json.Marshal(map[string]any{"hookSpecificOutput": map[string]string{
			"hookEventName": "PreToolUse", "permissionDecision": "ask",
			"permissionDecisionReason": "warden: " + res.Reason,
		}})
		fmt.Println(string(out))
	}
	return 0
}
