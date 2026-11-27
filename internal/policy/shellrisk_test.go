package policy

import (
	"testing"

	"warden/internal/model"
	"warden/internal/redact"
)

// riskPolicy allowlists the binaries the risk tests use, so the decision under
// test comes from the new checks and not from the allowlist.
const riskYAML = `version: 1
shell:
  default: deny
  allow: [cat, ls, echo, git, node, python3, python, python3.12, perl, ruby, bash, sh, zsh, env, sudo, tee, cp, sed, head, php, eval]
files:
  credential_adjacent: require_approval
`

func riskEval(t *testing.T, yaml string) *Evaluator {
	t.Helper()
	p, err := Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return NewEvaluator(p, nil)
}

func checkCmds(t *testing.T, ev *Evaluator, want Decision, cmds []string) {
	t.Helper()
	for _, c := range cmds {
		r := ev.Evaluate(toolSpan("bash", c))
		if r.Decision != want {
			t.Errorf("%q = %v, want %v (reason: %s)", c, r.Decision, want, r.Reason)
		}
		if want != Allow && r.Reason == "" {
			t.Errorf("%q: no reason", c)
		}
	}
}

func TestGlobAndBraceReachCredentials(t *testing.T) {
	ev := riskEval(t, riskYAML)
	checkCmds(t, ev, RequireApproval, []string{
		`cat .e*`, `cat .env*`, `cat .*`, `cat .?nv`, `cat .e[n]v`, `cat .{env,x}`,
		`cat .{e,f}nv`, `cat {.env,README.md}`, `cat ~/.ssh/id_*`, `cat ~/.ss?/id_rsa`,
		`cat /etc/sh*`, `head -n1 ~/.aws/cred*`, `cat *.pem`, `cat secret*`, `cat *_rsa`,
		`cat <.env`, `cat<.envrc`, `cat --file=.envrc`, `ls .e*; ls`,
	})
	checkCmds(t, ev, Allow, []string{
		`ls`, `cat *.md`, `ls *.go`, `cat *`, `cat *.*`, `ls -la`, `echo '.e*'`,
		`cat README.md`, `git add .`, `cat src/*.go`, `echo {a,b}`, `cat "{.env,x}x"`,
		`cat *.json`, `cat *.yaml`,
	})
}

func TestSensitiveSystemFiles(t *testing.T) {
	ev := riskEval(t, riskYAML)
	checkCmds(t, ev, RequireApproval, []string{
		`cat /etc/shadow`, `cat /etc/gshadow`, `cat /etc/sudoers`, `cat /etc/sudoers.d/90-x`,
		`cat ~/.ssh/id_rsa`, `cat /root/.ssh/id_ed25519`, `cat /etc/ssh/ssh_host_rsa_key`,
		`cat /etc/sh''adow`,
	})
	for _, p := range []string{"/etc/shadow", "/etc/sudoers", "/etc/sudoers.d/x", "/etc/ssh/ssh_host_ed25519_key", "/home/a/.ssh/id_dsa"} {
		if !redact.IsCredentialAdjacentPath(p) {
			t.Errorf("%q should be credential-adjacent", p)
		}
	}
	for _, p := range []string{"/etc/passwd", "/etc/hosts", "/x/shadow.go"} {
		if redact.IsCredentialAdjacentPath(p) {
			t.Errorf("%q should not be credential-adjacent", p)
		}
	}
}

func TestUnresolvableExpansionDeniedByDefault(t *testing.T) {
	ev := riskEval(t, riskYAML)
	checkCmds(t, ev, Deny, []string{
		`cat $F`, `cat ${F}`, `cat "$F"`, `cat $'abc'`, `echo "x$HOME"`,
	})
	// These also name .env, so the credential check may answer first; either
	// way they must not be allowed.
	for _, c := range []string{`F=.env; cat $F`, "cat $(echo .env)", "cat `echo .env`"} {
		if r := ev.Evaluate(toolSpan("bash", c)); r.Decision == Allow {
			t.Errorf("%q was allowed", c)
		}
	}
	checkCmds(t, ev, Allow, []string{`echo '$F'`, `echo $?`, `echo $1`, `echo "cost: $5"`, `echo \$F`})
}

func TestShellStartupAndAuthorizedKeysWrites(t *testing.T) {
	ev := riskEval(t, riskYAML)
	checkCmds(t, ev, RequireApproval, []string{
		`echo x >> ~/.bashrc`, `echo x > ~/.profile`, `echo x>>~/.zshrc`, `echo x | tee -a ~/.bashrc`,
		`echo key >> ~/.ssh/authorized_keys`, `echo x >> ~/.bash{rc,_profile}`, `echo x > ~/.bash*`,
		`echo x >> ~/.bash"rc"`, `echo x >> /etc/profile`, `cp x ~/.zshrc`, `sed -i s/a/b/ ~/.bashrc`,
		`echo x >> ~/.zshenv`, `echo x &> ~/.bashrc`,
	})
	checkCmds(t, ev, Allow, []string{
		`cat ~/.bashrc`, `cat ~/.bashrc > /tmp/x`, `echo hi > out.txt`, `ls ~/.bashrc`, `head -n3 ~/.profile`,
	})
	// Writing a file the agent edits with its own tools.
	for _, op := range []string{"write", "edit", ""} {
		r := ev.Evaluate(&model.Span{Kind: model.SpanFileOp, Path: "/home/a/.bashrc", Op: op})
		if r.Decision != RequireApproval {
			t.Errorf("file op %q on .bashrc = %v, want require_approval", op, r.Decision)
		}
	}
	if r := ev.Evaluate(&model.Span{Kind: model.SpanFileOp, Path: "/home/a/.bashrc", Op: "read"}); r.Decision != Allow {
		t.Errorf("reading .bashrc = %v, want allow", r.Decision)
	}
	if r := ev.Evaluate(&model.Span{Kind: model.SpanFileOp, Path: "/work/main.go", Op: "write"}); r.Decision != Allow {
		t.Errorf("writing main.go = %v, want allow", r.Decision)
	}
}

func TestStartupWriteHonoursCredentialAdjacentSetting(t *testing.T) {
	deny := riskEval(t, "version: 1\nshell:\n  default: allow\nfiles:\n  credential_adjacent: deny\n")
	checkCmds(t, deny, Deny, []string{`echo x >> ~/.bashrc`, `cat .e*`})
	allow := riskEval(t, "version: 1\nshell:\n  default: allow\nfiles:\n  credential_adjacent: allow\n")
	checkCmds(t, allow, Allow, []string{`echo x >> ~/.bashrc`, `cat .e*`})
}

func TestGitForcePushFlagged(t *testing.T) {
	ev := riskEval(t, riskYAML)
	checkCmds(t, ev, RequireApproval, []string{
		`git push --force`, `git push -f`, `git push origin main --force-with-lease`,
		`git push --force-with-lease=main:abc123`, `git push -fu origin main`, `git push -uf origin main`,
		`git push origin +main`, `git push --force-if-includes`, `git push --forc`,
		`git -C /x push -f`, `sudo git push -f`, `git push origin HEAD:main -f`, `/usr/bin/git push --force`,
		`git status && git push -f`, `git -c core.pager=x log`, `git -c alias.x=!sh x`,
	})
	checkCmds(t, ev, Allow, []string{
		`git push origin main`, `git push -u origin main`, `git status`, `git commit -m "use --force later"`,
		`git push --follow-tags`, `git log --follow x`, `git pull -f`, `git -C /x status`,
	})
}

func TestInlineInterpretersFlagged(t *testing.T) {
	ev := riskEval(t, riskYAML)
	checkCmds(t, ev, RequireApproval, []string{
		`node -e "x"`, `node -p 1`, `node --eval x`, `node -pe 1`, `python3 -c 'x'`, `python -c x`,
		`python3.12 -c x`, `perl -e x`, `perl -pi -e s/a/b/ f`, `ruby -e x`, `bash -c x`, `sh -c x`,
		`bash -lc x`, `zsh -c x`, `env FOO=1 python3 -c x`, `/usr/bin/node -e x`, `eval "x"`, `php -r x`,
		`echo hi && python3 -c 'x'`, `sudo -u root bash -c x`,
	})
	checkCmds(t, ev, Allow, []string{
		`node app.js`, `python3 script.py`, `node --version`, `python3 -m pytest`, `bash script.sh`,
		`echo "python -c"`, `ls`, `node -v`,
	})
	// Still flagged when the policy default is allow.
	allow := riskEval(t, "version: 1\nshell:\n  default: allow\n")
	checkCmds(t, allow, RequireApproval, []string{`node -e x`, `git push -f`})
	// Not on the allowlist at all is still a plain deny, not an approval.
	def, _ := Default()
	if r := NewEvaluator(def, nil).Evaluate(toolSpan("bash", "perl -e x")); r.Decision != Deny {
		t.Errorf("non-allowlisted perl = %v, want deny", r.Decision)
	}
	if r := NewEvaluator(def, nil).Evaluate(toolSpan("bash", "node -e x")); r.Decision != RequireApproval {
		t.Errorf("allowlisted node -e = %v, want require_approval", r.Decision)
	}
	if r := NewEvaluator(def, nil).Evaluate(toolSpan("bash", "sh -c 'rm -rf /'")); r.Decision != Deny {
		t.Errorf("deny pattern must still win: %v", r.Decision)
	}
}

func TestBraceExpandCapAndUnits(t *testing.T) {
	got, ok := braceExpand("a{b,c}d{e,f}")
	if !ok || len(got) != 4 {
		t.Errorf("braceExpand = %v %v", got, ok)
	}
	if got, _ := braceExpand("{a}"); len(got) != 1 || got[0] != "{a}" {
		t.Errorf("single-item brace must stay literal: %v", got)
	}
	if _, ok := braceExpand("{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}"); ok {
		t.Error("huge expansion should report not ok")
	}
}

func TestCredentialCandidatesAreCredentialPaths(t *testing.T) {
	for _, c := range credentialCandidates {
		if !redact.IsCredentialAdjacentPath("/home/u/" + c) {
			t.Errorf("candidate %q is not credential-adjacent; the glob check would disagree with the literal check", c)
		}
	}
}
