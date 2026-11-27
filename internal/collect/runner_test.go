package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"warden/internal/model"
	"warden/internal/receipt"
	"warden/internal/store"
)

const testPolicyYAML = `
version: 1
shell:
  default: deny
  allow: [echo, sleep, sh]
egress:
  default: deny
files:
  credential_adjacent: require_approval
deny_tools: []
approval_tools: []
`

func TestWrapSuccess(t *testing.T) {
	c, st, _ := testCollector(t, testPolicyYAML)
	r, err := c.NewRunner(RunOptions{
		AgentID: "jarvis:code", FleetID: "prod", Operator: "dan", Command: "echo hello",
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	if err := r.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	r.Wait()
	if r.ExitCode() != 0 {
		t.Errorf("exit code = %d, want 0", r.ExitCode())
	}
	got, err := st.GetRun(r.RunID())
	if err != nil || got.Status != model.RunCompleted {
		t.Errorf("run status = %+v, %v; want completed", got, err)
	}
	if got.PID == 0 {
		t.Error("run should record child PID")
	}
	// Receipt sealed and verifiable.
	rec, body, err := st.GetReceipt(r.RunID())
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	signerPub := c.signer.PublicKey()
	if err := receipt.Verify(rec, body, signerPub); err != nil {
		t.Errorf("receipt verify: %v", err)
	}
	// pidfile cleaned up.
	if _, err := ReadPidFile(c.dataDir, r.RunID()); err == nil {
		t.Error("pidfile should be removed after seal")
	}
}

func TestWrapDeniedCommand(t *testing.T) {
	c, st, _ := testCollector(t, testPolicyYAML)
	_, err := c.NewRunner(RunOptions{
		AgentID: "jarvis:code", FleetID: "prod", Command: "terraform apply",
	})
	if err == nil {
		t.Fatal("expected policy refusal")
	}
	// The attempt is recorded: a failed run with a denied span.
	runs, err := st.ListRuns(store.RunFilter{Status: model.RunFailed})
	if err != nil || len(runs) != 1 {
		t.Fatalf("expected one failed run: %v %v", runs, err)
	}
	spans, _ := st.SpansForRun(runs[0].RunID)
	denied := false
	for _, s := range spans {
		if s.Status == "denied" {
			denied = true
		}
	}
	if !denied {
		t.Error("denied span not recorded")
	}
	if _, _, err := st.GetReceipt(runs[0].RunID); err != nil {
		t.Errorf("refused run must still seal a receipt: %v", err)
	}
}

func TestWrapKillLive(t *testing.T) {
	c, st, _ := testCollector(t, testPolicyYAML)
	r, err := c.NewRunner(RunOptions{
		AgentID: "jarvis:code", FleetID: "prod", Operator: "dan", Command: "sleep 30",
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	if err := r.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// The run is live: pidfile exists, status running.
	pf, err := ReadPidFile(c.dataDir, r.RunID())
	if err != nil {
		t.Fatalf("pidfile: %v", err)
	}
	if pf.PGID <= 0 {
		t.Fatalf("bad pgid in pidfile: %+v", pf)
	}

	if err := r.Shutdown("test kill: loop suspected", "tester"); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	got, err := st.GetRun(r.RunID())
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.RunKilledOperator {
		t.Errorf("status = %s, want killed_operator", got.Status)
	}
	if got.KillReason == nil || *got.KillReason != "test kill: loop suspected" {
		t.Errorf("kill reason not preserved: %+v", got.KillReason)
	}
	if got.KilledBy == nil || *got.KilledBy != "tester" {
		t.Errorf("killed_by not preserved: %+v", got.KilledBy)
	}
	// The process tree is actually dead. PgidHasRunningMember, not a bare
	// kill(-pgid, 0) == nil check, because the latter can't distinguish a
	// genuinely live process from a lingering zombie grandchild — see its
	// doc comment for why that's an expected outcome here (the shell
	// wrapping "sleep 30" can leave an orphaned child that nothing ever
	// reaps when, as in this test under `docker run golang go test ./...`,
	// warden's own process is itself a container's PID 1 with no
	// init/subreaper).
	time.Sleep(200 * time.Millisecond)
	if PgidHasRunningMember(pf.PGID) {
		t.Error("process group should be dead after kill")
	}
	// Receipt sealed even on kill, and verifiable.
	rec, body, err := st.GetReceipt(r.RunID())
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	if rec.Status != model.RunKilledOperator {
		t.Errorf("receipt status = %s, want killed_operator", rec.Status)
	}
	if err := receipt.Verify(rec, body, c.signer.PublicKey()); err != nil {
		t.Errorf("killed receipt must verify: %v", err)
	}
	// Kill is audited with the required reason.
	kills, err := st.ListKills(10)
	if err != nil || len(kills) != 1 {
		t.Fatalf("kill audit: %v %v", kills, err)
	}
	if kills[0].Scope != model.KillScopeRun || kills[0].Reason != "test kill: loop suspected" || kills[0].Actor != "tester" {
		t.Errorf("kill audit wrong: %+v", kills[0])
	}
}

func TestShutdownIdempotent(t *testing.T) {
	c, st, _ := testCollector(t, testPolicyYAML)
	r, err := c.NewRunner(RunOptions{AgentID: "a", FleetID: "f", Command: "sleep 30"})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	if err := r.Shutdown("first", "tester"); err != nil {
		t.Fatal(err)
	}
	if err := r.Shutdown("second", "tester"); err != nil {
		t.Errorf("second shutdown should be a no-op, got: %v", err)
	}
	kills, _ := st.ListKills(10)
	if len(kills) != 1 {
		t.Errorf("idempotent kill must audit exactly once, got %d", len(kills))
	}
}

func TestWrapFailedCommand(t *testing.T) {
	c, st, _ := testCollector(t, testPolicyYAML)
	r, err := c.NewRunner(RunOptions{AgentID: "a", FleetID: "f", Command: "echo hi; sh -c 'exit 3'"})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	r.Wait()
	if r.ExitCode() != 3 {
		t.Errorf("exit code = %d, want 3", r.ExitCode())
	}
	got, _ := st.GetRun(r.RunID())
	if got.Status != model.RunFailed {
		t.Errorf("status = %s, want failed", got.Status)
	}
}

func TestWrapArgvKeepsQuotedArgs(t *testing.T) {
	c, _, _ := testCollector(t, testPolicyYAML)
	out := filepath.Join(t.TempDir(), "out.txt")
	// Equivalent of: warden wrap -- sh -c 'echo "(1)" > OUT'. Joining with spaces
	// and re-parsing with sh -c would break on the parentheses.
	args := []string{"sh", "-c", `echo "(1) x" > ` + out}
	r, err := c.NewRunner(RunOptions{AgentID: "a", FleetID: "f", Command: QuoteArgs(args), Args: args})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	r.Wait()
	if r.ExitCode() != 0 {
		t.Fatalf("exit = %d, want 0", r.ExitCode())
	}
	b, _ := os.ReadFile(out)
	if strings.TrimSpace(string(b)) != "(1) x" {
		t.Errorf("output = %q", b)
	}
}

func TestQuoteArgsRoundTripsThroughPolicySplitter(t *testing.T) {
	got := QuoteArgs([]string{"echo", "a;b", "it's"})
	if got != `echo 'a;b' 'it'\''s'` {
		t.Errorf("QuoteArgs = %s", got)
	}
}

func TestWrapRefusalSaysHowToFix(t *testing.T) {
	c, _, _ := testCollector(t, testPolicyYAML)
	_, err := c.NewRunner(RunOptions{AgentID: "a", FleetID: "f", Command: "terraform apply"})
	if err == nil || !strings.Contains(err.Error(), "policy.yaml") {
		t.Errorf("refusal should point at policy.yaml, got %v", err)
	}
}
