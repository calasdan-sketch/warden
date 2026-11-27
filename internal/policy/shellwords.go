package policy

import (
	"strings"
	"unicode"
)

// A small shell lexer for the path and flag checks in shellrisk.go. Like
// splitShell it is a pattern aid, not a shell: it knows quotes, backslashes,
// the command separators and the redirect operators, and nothing else.

// shWord is one word of a simple command.
type shWord struct {
	lit    string // the word with quotes and backslashes removed
	pat    string // like lit, but quoted glob/brace characters are escaped
	target bool   // the target of a > redirect (the file being written)
}

// Quoted brace characters are swapped for these while a pattern is built, so
// braceExpand can tell {a,b} typed bare from "{a,b}" typed in quotes.
const (
	qOpen  = ''
	qClose = ''
	qComma = ''
)

// lexSegments splits cmd into simple commands (on ; & | && || and newlines)
// and each command into words. Redirect operators are dropped; the word after
// a > is marked as a write target.
func lexSegments(cmd string) [][]shWord {
	var segs [][]shWord
	var words []shWord
	var lit, pat strings.Builder
	inWord, nextTarget, skipNext := false, false, false

	endWord := func() {
		if !inWord {
			return
		}
		words = append(words, shWord{lit: lit.String(), pat: pat.String(), target: nextTarget})
		lit.Reset()
		pat.Reset()
		inWord, nextTarget = false, false
	}
	endSeg := func() {
		endWord()
		if len(words) > 0 {
			segs = append(segs, words)
		}
		words = nil
		nextTarget = false
	}
	put := func(r rune, quoted bool) {
		inWord = true
		lit.WriteRune(r)
		switch {
		case quoted && r == '{':
			pat.WriteRune(qOpen)
		case quoted && r == '}':
			pat.WriteRune(qClose)
		case quoted && r == ',':
			pat.WriteRune(qComma)
		case quoted && strings.ContainsRune(`*?[]\`, r):
			pat.WriteRune('\\')
			pat.WriteRune(r)
		default:
			pat.WriteRune(r)
		}
	}

	rs := []rune(cmd)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case c == '\\' && i+1 < len(rs):
			i++
			put(rs[i], true)
		case c == '\'':
			inWord = true
			for i++; i < len(rs) && rs[i] != '\''; i++ {
				put(rs[i], true)
			}
		case c == '"':
			inWord = true
			for i++; i < len(rs) && rs[i] != '"'; i++ {
				if rs[i] == '\\' && i+1 < len(rs) {
					i++
				}
				put(rs[i], true)
			}
		case unicode.IsSpace(c) && c != '\n' && c != '\r':
			endWord()
		case c == ';' || c == '\n' || c == '\r' || c == '(' || c == ')':
			endSeg()
		case c == '|':
			endSeg()
			if i+1 < len(rs) && rs[i+1] == '|' {
				i++
			}
		case c == '&':
			if i+1 < len(rs) && rs[i+1] == '>' { // &> and &>> redirect
				i++
				if i+1 < len(rs) && rs[i+1] == '>' {
					i++
				}
				endWord()
				nextTarget = true
				break
			}
			endSeg()
			if i+1 < len(rs) && rs[i+1] == '&' {
				i++
			}
		case c == '<':
			// Input redirect or heredoc: the file is read, not written.
			if inWord && isDigits(lit.String()) {
				lit.Reset()
				pat.Reset()
				inWord = false
			}
			endWord()
			for i+1 < len(rs) && (rs[i+1] == '<' || rs[i+1] == '&') {
				i++
			}
		case c == '>':
			if inWord && isDigits(lit.String()) { // 2>file: the digits are an fd
				lit.Reset()
				pat.Reset()
				inWord = false
			}
			endWord()
			for i+1 < len(rs) && (rs[i+1] == '>' || rs[i+1] == '|') {
				i++
			}
			if i+1 < len(rs) && rs[i+1] == '&' { // 2>&1: &1 is an fd, not a file
				i++
				skipNext = true
			} else {
				nextTarget = true
			}
		default:
			put(c, false)
		}
		if skipNext && inWord && (i+1 >= len(rs) || unicode.IsSpace(rs[i+1])) {
			// drop the fd word after >&
			lit.Reset()
			pat.Reset()
			inWord, skipNext = false, false
		}
	}
	endSeg()
	return segs
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// maxBraceAlternatives bounds {a,b}{c,d}... expansion.
const maxBraceAlternatives = 256

// braceExpand expands bash-style {a,b} alternatives in a pattern. Escaped
// characters (\{) are left alone and {x} with no comma stays literal. ok is
// false when the result would exceed maxBraceAlternatives.
func braceExpand(p string) (out []string, ok bool) {
	rs := []rune(p)
	open := -1
	for i := 0; i < len(rs); i++ {
		if rs[i] == '\\' {
			i++
			continue
		}
		if rs[i] != '{' {
			continue
		}
		open = i
		depth, last := 1, i
		var alts []string
		for j := i + 1; j < len(rs) && depth > 0; j++ {
			switch rs[j] {
			case '\\':
				j++
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					alts = append(alts, string(rs[last+1:j]))
					if len(alts) > 1 {
						return expandAlts(string(rs[:open]), alts, string(rs[j+1:]))
					}
					// {x} has no comma: literal; keep scanning after it.
					i = j
				}
			case ',':
				if depth == 1 {
					alts = append(alts, string(rs[last+1:j]))
					last = j
				}
			}
		}
	}
	return []string{p}, true
}

func expandAlts(prefix string, alts []string, suffix string) ([]string, bool) {
	var out []string
	for _, a := range alts {
		sub, ok := braceExpand(prefix + a + suffix)
		if !ok {
			return nil, false
		}
		out = append(out, sub...)
		if len(out) > maxBraceAlternatives {
			return nil, false
		}
	}
	return out, true
}

// restoreQuoted turns the quoted-brace placeholders back into real characters.
func restoreQuoted(s string) string {
	return strings.NewReplacer(string(qOpen), "{", string(qClose), "}", string(qComma), ",").Replace(s)
}

// hasGlobMeta reports whether an unescaped * ? or [ is in p.
func hasGlobMeta(p string) bool {
	rs := []rune(p)
	for i := 0; i < len(rs); i++ {
		switch rs[i] {
		case '\\':
			i++
		case '*', '?', '[':
			return true
		}
	}
	return false
}

// unescapePat removes the backslashes lexSegments added.
func unescapePat(p string) string {
	var b strings.Builder
	rs := []rune(p)
	for i := 0; i < len(rs); i++ {
		if rs[i] == '\\' && i+1 < len(rs) {
			i++
		}
		b.WriteRune(rs[i])
	}
	return b.String()
}
