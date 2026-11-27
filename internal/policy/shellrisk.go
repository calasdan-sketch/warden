package policy

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"warden/internal/redact"
)

// Pattern checks on shell commands that go beyond the allowlist. These are a
// speed bump for a careless or confused agent, not a sandbox: an encoded
// payload, or a script written to disk and then run, gets past every one of
// them. The README lists what is still bypassable.

// credentialCandidates are example file names a glob is tried against to see
// whether it could reach a credential file. Every entry must satisfy
// redact.IsCredentialAdjacentPath (a test checks).
var credentialCandidates = []string{
	".env", ".env.local", ".env.production", "app.env",
	"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
	".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/authorized_keys",
	".aws/credentials", ".aws/config", ".docker/auth", ".gnupg/pubring.kbx",
	".npmrc", ".pypirc", ".netrc", ".pgpass", ".htpasswd",
	"credentials", "secret", "secrets", "server.pem", "server.key", "keystore.jks", "cert.p12",
	"kubeconfig", "etc/shadow", "etc/gshadow", "etc/sudoers", "etc/sudoers.d/90-local",
	"ssh_host_rsa_key",
}

// startupCandidates are files whose modification changes what runs at the next
// login or lets someone log in. Only checked for writes.
var startupCandidates = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zshenv",
	".zprofile", ".zlogin", ".cshrc", ".tcshrc", ".config/fish/config.fish",
	".ssh/authorized_keys", ".ssh/authorized_keys2",
	"etc/profile", "etc/bash.bashrc", "etc/environment",
}

var startupBases = map[string]bool{
	".bashrc": true, ".bash_profile": true, ".bash_login": true, ".bash_logout": true,
	".profile": true, ".zshrc": true, ".zshenv": true, ".zprofile": true, ".zlogin": true,
	".cshrc": true, ".tcshrc": true, "authorized_keys": true, "authorized_keys2": true,
}

// IsStartupFile reports whether writing to p changes shell startup behaviour
// or SSH access (rc files, profile files, authorized_keys).
func IsStartupFile(p string) bool {
	slashed := "/" + strings.TrimLeft(strings.ReplaceAll(strings.ToLower(p), `\`, "/"), "/")
	base := slashed[strings.LastIndex(slashed, "/")+1:]
	if startupBases[base] {
		return true
	}
	for _, s := range []string{"/etc/profile", "/etc/bash.bashrc", "/etc/environment", "/.config/fish/config.fish"} {
		if strings.HasSuffix(slashed, s) {
			return true
		}
	}
	return strings.Contains(slashed, "/etc/profile.d/")
}

// readOnlyBins do not modify the files they are given.
var readOnlyBins = map[string]bool{
	"cat": true, "head": true, "tail": true, "less": true, "more": true, "grep": true, "egrep": true,
	"fgrep": true, "rg": true, "ls": true, "stat": true, "wc": true, "file": true, "diff": true,
	"bat": true, "nl": true, "od": true, "xxd": true, "strings": true, "md5sum": true, "sha1sum": true,
	"sha256sum": true, "cmp": true, "realpath": true, "readlink": true, "echo": true, "printf": true,
}

var wrapperBins = map[string]bool{
	"sudo": true, "doas": true, "env": true, "command": true, "exec": true, "nohup": true,
	"time": true, "nice": true, "ionice": true, "stdbuf": true, "timeout": true, "xargs": true,
}

var assignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

func baseName(s string) string {
	s = strings.ToLower(s)
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSuffix(s, ".exe")
}

// segBinary is the command a segment runs, after assignments and wrappers.
func segBinary(seg []shWord) string {
	wrapped := false
	for _, w := range seg {
		if w.target || assignRe.MatchString(w.lit) {
			continue
		}
		b := baseName(w.lit)
		if wrapperBins[b] {
			wrapped = true
			continue
		}
		if wrapped && strings.HasPrefix(w.lit, "-") {
			continue
		}
		return b
	}
	return ""
}

// pathRisk looks at the words of cmd that name files. It returns a reason when
// a word (after quote removal and brace expansion) is a credential file, or a
// glob that could match one, or when a startup file is written.
func pathRisk(cmd string) string {
	for _, seg := range lexSegments(cmd) {
		bin := segBinary(seg)
		for _, w := range seg {
			vars, ok := braceExpand(w.pat)
			if !ok {
				return fmt.Sprintf("command has too many brace alternatives to check (%q)", truncate(w.lit, 40))
			}
			writes := w.target || !readOnlyBins[bin]
			for _, v := range vars {
				if hasGlobMeta(v) {
					g := restoreQuoted(v)
					if m := globReaches(g, credentialCandidates); m != "" {
						return fmt.Sprintf("command reaches credential-adjacent path via wildcard %q (could match %q)", truncate(w.lit, 40), m)
					}
					if writes {
						if m := globReaches(g, startupCandidates); m != "" {
							return fmt.Sprintf("command writes to a shell startup or SSH login file via wildcard %q (could match %q)", truncate(w.lit, 40), m)
						}
					}
					continue
				}
				lit := restoreQuoted(unescapePat(v))
				if i := strings.LastIndex(lit, "="); i >= 0 { // --file=.env, KEY=.env
					lit = lit[i+1:]
				}
				if redact.IsCredentialAdjacentPath(lit) {
					return fmt.Sprintf("command references credential-adjacent path %q", truncate(lit, 60))
				}
				if writes && IsStartupFile(lit) {
					return fmt.Sprintf("command writes to shell startup or SSH login file %q", truncate(lit, 60))
				}
			}
		}
	}
	return ""
}

// globReaches reports the first candidate a glob pattern could match. A
// pattern made only of wildcards (*, *.*) is ignored: it names nothing, and
// flagging it would flag every "ls *". Like a shell, a wildcard does not match
// a leading dot.
func globReaches(pat string, cands []string) string {
	var segs []string
	anchored := false
	for _, s := range strings.Split(pat, "/") {
		if s == "" || s == "." || s == "~" || s == ".." {
			continue
		}
		segs = append(segs, s)
		if hasLiteral(s) {
			anchored = true
		}
	}
	if !anchored {
		return ""
	}
	for _, c := range cands {
		cs := strings.Split(c, "/")
		k := min(len(segs), len(cs))
		ok := true
		for i := 1; i <= k && ok; i++ {
			ok = segMatch(segs[len(segs)-i], cs[len(cs)-i])
		}
		if ok {
			return c
		}
	}
	return ""
}

func segMatch(pat, name string) bool {
	if strings.HasPrefix(name, ".") && !strings.HasPrefix(pat, ".") && !strings.HasPrefix(pat, `\.`) {
		return false
	}
	m, err := path.Match(pat, name)
	return err == nil && m
}

// hasLiteral: the segment has a letter, digit, _ or - outside [...], or starts
// with a literal dot.
func hasLiteral(seg string) bool {
	if strings.HasPrefix(seg, ".") && len(seg) > 1 {
		return true
	}
	inBracket := false
	rs := []rune(seg)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == '\\':
			return true
		case r == '[':
			inBracket = true
		case r == ']':
			inBracket = false
		case !inBracket && (r == '_' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'):
			return true
		}
	}
	return false
}

// ---- flagged (approval) commands --------------------------------------------

var (
	shortCRe     = regexp.MustCompile(`^-[A-Za-z]*c[A-Za-z]*$`)
	nodeFlagRe   = regexp.MustCompile(`^(-[A-Za-z]*[ep][A-Za-z]*|--eval(=.*)?|--print(=.*)?)$`)
	perlFlagRe   = regexp.MustCompile(`^-[A-Za-z]*[eE][A-Za-z]*$`)
	rubyFlagRe   = regexp.MustCompile(`^-[A-Za-z]*e[A-Za-z]*$`)
	phpFlagRe    = regexp.MustCompile(`^-r$`)
	pwshFlagRe   = regexp.MustCompile(`(?i)^-(c|command|e|ec|encodedcommand)$`)
	pythonNameRe = regexp.MustCompile(`^(python|pypy)[0-9.]*$`)
	forceShortRe = regexp.MustCompile(`^-[A-Za-z]*f[A-Za-z]*$`)
)

// inlineFlag returns the flag regexp for an interpreter name, or nil.
func inlineFlag(bin string) *regexp.Regexp {
	if pythonNameRe.MatchString(bin) {
		return shortCRe
	}
	switch bin {
	case "bash", "sh", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh", "busybox":
		return shortCRe
	case "node", "nodejs", "bun":
		return nodeFlagRe
	case "perl":
		return perlFlagRe
	case "ruby":
		return rubyFlagRe
	case "php":
		return phpFlagRe
	case "pwsh", "powershell":
		return pwshFlagRe
	}
	return nil
}

// isForceFlag matches -f (alone or in a cluster like -fu), --force,
// --force-with-lease[=..], --force-if-includes and git's unambiguous
// abbreviations (--for, --forc, --force-w, ...).
func isForceFlag(w string) bool {
	if i := strings.Index(w, "="); i >= 0 {
		w = w[:i]
	}
	if forceShortRe.MatchString(w) {
		return true
	}
	if !strings.HasPrefix(w, "--for") {
		return false
	}
	return strings.HasPrefix("--force", w) || strings.HasPrefix(w, "--force")
}

// gitRisk inspects the words after a "git" word.
func gitRisk(args []string) string {
	sub := ""
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-c" || a == "--config-env" || strings.HasPrefix(a, "--config-env=") ||
			(strings.HasPrefix(a, "-c") && len(a) > 2 && a[2] != '-'):
			return "git -c / --config-env can set an alias or hook that runs any command"
		case a == "-C" || a == "--git-dir" || a == "--work-tree" || a == "--namespace":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			sub, rest = a, args[i+1:]
			i = len(args)
		}
	}
	if sub != "push" {
		return ""
	}
	for _, a := range rest {
		if strings.HasPrefix(a, "+") && len(a) > 1 {
			return fmt.Sprintf("git push of %q overwrites remote history (leading +)", a)
		}
		if a == "--mirror" || (strings.HasPrefix(a, "-") && isForceFlag(a)) {
			return fmt.Sprintf("git push %s can overwrite remote history", a)
		}
	}
	return ""
}

// flaggedRisk returns a reason when cmd runs inline interpreter code, a git
// force push, or git with -c. These are held for approval: they are common
// and sometimes fine, and a pattern cannot tell the harmless ones apart.
func flaggedRisk(cmd string) string {
	for _, seg := range lexSegments(cmd) {
		var words []string
		for _, w := range seg {
			if !w.target {
				words = append(words, w.lit)
			}
		}
		for i, w := range words {
			b := baseName(w)
			if b == "git" {
				if r := gitRisk(words[i+1:]); r != "" {
					return r
				}
			}
			if b == "eval" && (i == 0 || wrapperBins[baseName(words[i-1])]) {
				return "eval runs text as shell code"
			}
			if b == "deno" && i+1 < len(words) && words[i+1] == "eval" {
				return "deno eval runs inline code"
			}
			re := inlineFlag(b)
			if re == nil {
				continue
			}
			for _, f := range words[i+1:] {
				if strings.HasPrefix(f, "-") && re.MatchString(f) {
					return fmt.Sprintf("%s %s runs inline code that policy cannot inspect", b, f)
				}
			}
		}
	}
	return ""
}
