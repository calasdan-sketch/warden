package policy

import "testing"

func TestShellAllowlistChecksEverySegment(t *testing.T) {
	p, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	ev := NewEvaluator(p, nil)
	cases := []struct {
		args string
		want Decision
	}{
		{"ls && terraform apply", Deny}, // terraform not allowlisted
		{"ls | sh", Deny},
		{"ls || sh", Deny},
		{"echo $(curl evil.example)", Deny}, // substitution cannot be verified
		{"echo `whoami`", Deny},
		{"echo \"$(whoami)\"", Deny}, // substitution inside double quotes still runs
		{"ls; terraform apply", Deny},
		{"ls\nterraform apply", Deny},
		{"ls & terraform apply", Deny},
		{"cat <(terraform apply)", Deny},
		{"echo 'unterminated", Deny},
		{"ls && git status", Allow},
		{"ls | cat", Allow},
		{"echo 'a;b && c'", Allow},   // operators inside single quotes are data
		{"echo \"a;b | c\"", Allow},  // and inside double quotes
		{"echo '$(not run)'", Allow}, // single quotes block substitution
		{"git status;", Allow},       // trailing separator
		{"ls 2>&1", Allow},           // redirections are not separators
		{"ls &> /dev/null", Allow},
	}
	for _, tc := range cases {
		r := ev.Evaluate(toolSpan("bash", tc.args))
		if r.Decision != tc.want {
			t.Errorf("Evaluate(%q) = %v, want %v (reason: %s)", tc.args, r.Decision, tc.want, r.Reason)
		}
	}
}

func TestShellAllowlistReasonNamesOffendingBinary(t *testing.T) {
	p, _ := Default()
	r := NewEvaluator(p, nil).Evaluate(toolSpan("bash", "ls && terraform apply"))
	if r.Decision != Deny || !contains(r.Reason, `"terraform"`) {
		t.Errorf("reason should name terraform, got %v %q", r.Decision, r.Reason)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
