package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

func testApp(t *testing.T) *app {
	t.Helper()
	a, err := openApp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.close)
	return a
}

// captureStdout runs f and returns what it printed to stdout.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	f()
	w.Close()
	os.Stdout = old
	b, _ := io.ReadAll(r)
	return string(b)
}

func TestGateFailsClosedWithoutTool(t *testing.T) {
	a := testApp(t)
	for _, args := range [][]string{{}, {"--args", "ls"}, {"--await"}} {
		if code := a.cmdGate(args); code != 2 {
			t.Errorf("gate %v exit = %d, want 2 (fail closed)", args, code)
		}
	}
}

func TestGateStillDecidesWhenToolGiven(t *testing.T) {
	a := testApp(t)
	var code int
	captureStdout(t, func() { code = a.cmdGate([]string{"--tool", "bash", "--args", "ls"}) })
	if code != 0 {
		t.Errorf("allowlisted ls exit = %d, want 0", code)
	}
	captureStdout(t, func() { code = a.cmdGate([]string{"--tool", "bash", "--args", "ls && terraform apply"}) })
	if code != 3 {
		t.Errorf("chained non-allowlisted exit = %d, want 3", code)
	}
	captureStdout(t, func() { code = a.cmdGate([]string{"--shell", "--args", "terraform apply"}) })
	if code != 3 {
		t.Errorf("--shell without --tool exit = %d, want 3", code)
	}
}

func TestDashboardRefusesOpenListenWithoutTokens(t *testing.T) {
	t.Setenv("WARDEN_TOKENS", "")
	a := testApp(t)
	for _, addr := range []string{"0.0.0.0:8420", ":8420", "192.168.1.5:8420", "[::]:8420"} {
		if code := a.cmdDashboard([]string{"--listen", addr}); code != 1 {
			t.Errorf("dashboard --listen %s exit = %d, want 1 (refused)", addr, code)
		}
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8420": true, "localhost:8420": true, "[::1]:8420": true,
		"0.0.0.0:8420": false, ":8420": false, "example.com:80": false, "garbage": false,
	} {
		if got := isLoopbackAddr(addr); got != want {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}

// runHook feeds JSON to gate --claude-hook and returns exit code, stdout, stderr.
func runHook(t *testing.T, a *app, stdin string) (int, string, string) {
	t.Helper()
	oldIn, oldErr := os.Stdin, os.Stderr
	ir, iw, _ := os.Pipe()
	er, ew, _ := os.Pipe()
	os.Stdin, os.Stderr = ir, ew
	iw.WriteString(stdin)
	iw.Close()
	var code int
	out := captureStdout(t, func() { code = a.cmdGate([]string{"--claude-hook"}) })
	ew.Close()
	os.Stdin, os.Stderr = oldIn, oldErr
	eb, _ := io.ReadAll(er)
	return code, out, string(eb)
}

func TestClaudeHook(t *testing.T) {
	a := testApp(t)
	cases := []struct {
		name, in string
		code     int
		stdout   string // substring
		stderr   string // substring
	}{
		{"allowed bash", `{"tool_name":"Bash","tool_input":{"command":"git status"}}`, 0, "", ""},
		{"chained bash blocked", `{"tool_name":"Bash","tool_input":{"command":"ls && terraform apply"}}`, 2, "", "terraform"},
		{"credential file asks", `{"tool_name":"Read","tool_input":{"file_path":"/home/u/.ssh/id_rsa"}}`, 0, `"permissionDecision":"ask"`, ""},
		{"normal file allowed", `{"tool_name":"Write","tool_input":{"file_path":"/work/main.go"}}`, 0, "", ""},
		{"write to bashrc asks", `{"tool_name":"Write","tool_input":{"file_path":"/home/u/.bashrc"}}`, 0, `"permissionDecision":"ask"`, ""},
		{"edit authorized_keys asks", `{"tool_name":"Edit","tool_input":{"file_path":"/home/u/.ssh/authorized_keys"}}`, 0, `"permissionDecision":"ask"`, ""},
		{"read bashrc allowed", `{"tool_name":"Read","tool_input":{"file_path":"/home/u/.bashrc"}}`, 0, "", ""},
		{"force push asks", `{"tool_name":"Bash","tool_input":{"command":"git push --force"}}`, 0, `"permissionDecision":"ask"`, ""},
		{"inline node asks", `{"tool_name":"Bash","tool_input":{"command":"node -e 1"}}`, 0, `"permissionDecision":"ask"`, ""},
		{"glob to env asks", `{"tool_name":"Bash","tool_input":{"command":"cat .e*"}}`, 0, `"permissionDecision":"ask"`, ""},
		{"egress denied", `{"tool_name":"WebFetch","tool_input":{"url":"https://evil.example/x"}}`, 2, "", "evil.example"},
		{"approval tool asks", `{"tool_name":"send_email","tool_input":{}}`, 0, `"permissionDecision":"ask"`, ""},
		{"bad json fails closed", `not json`, 2, "", "cannot read hook input"},
		{"empty fails closed", ``, 2, "", "cannot read hook input"},
		{"no tool_name fails closed", `{"tool_input":{}}`, 2, "", "tool_name"},
	}
	for _, tc := range cases {
		code, out, errOut := runHook(t, a, tc.in)
		if code != tc.code || !strings.Contains(out, tc.stdout) || !strings.Contains(errOut, tc.stderr) {
			t.Errorf("%s: code=%d out=%q err=%q; want code=%d out~%q err~%q", tc.name, code, out, errOut, tc.code, tc.stdout, tc.stderr)
		}
	}
}

func TestUsageMentionsEveryCommand(t *testing.T) {
	out := captureStdout(t, usage)
	for _, c := range []string{"wrap", "dashboard", "kill", "verify", "gate", "approve", "export", "scan", "init", "version"} {
		if !strings.Contains(out, c) {
			t.Errorf("usage() missing %q", c)
		}
	}
}
