package policy

import (
	"errors"
	"strings"
	"unicode"
)

// splitShell splits a shell command line into simple-command segments on the
// unquoted operators ; & && | || and newline. It is quote-aware (single,
// double, backslash). It returns an error, so the caller fails closed, when
// the line contains something it cannot verify: an unterminated quote, a
// variable expansion ($NAME, ${...}, $'...'), a command substitution ($( or backtick, even inside double quotes) or a
// process substitution (<( or >().
func splitShell(cmd string) ([]string, error) {
	var segs []string
	var cur strings.Builder
	flush := func() {
		segs = append(segs, cur.String())
		cur.Reset()
	}
	rs := []rune(cmd)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch c {
		case '\\':
			cur.WriteRune(c)
			if i+1 < len(rs) {
				i++
				cur.WriteRune(rs[i])
			}
		case '\'':
			cur.WriteRune(c)
			for i++; i < len(rs) && rs[i] != '\''; i++ {
				cur.WriteRune(rs[i])
			}
			if i >= len(rs) {
				return nil, errors.New("unterminated single quote")
			}
			cur.WriteRune('\'')
		case '"':
			cur.WriteRune(c)
			closed := false
			for i++; i < len(rs); i++ {
				d := rs[i]
				if d == '\\' && i+1 < len(rs) {
					cur.WriteRune(d)
					i++
					cur.WriteRune(rs[i])
					continue
				}
				if d == '$' && i+1 < len(rs) && (rs[i+1] == '{' || rs[i+1] == '_' || unicode.IsLetter(rs[i+1])) {
					return nil, errors.New("variable expansion")
				}
				if d == '`' || (d == '$' && i+1 < len(rs) && rs[i+1] == '(') {
					return nil, errors.New("command substitution")
				}
				cur.WriteRune(d)
				if d == '"' {
					closed = true
					break
				}
			}
			if !closed {
				return nil, errors.New("unterminated double quote")
			}
		case '`':
			return nil, errors.New("command substitution")
		case '$', '<', '>':
			if i+1 < len(rs) && rs[i+1] == '(' && (c == '$' || c == '<' || c == '>') {
				return nil, errors.New("command or process substitution")
			}
			if c == '$' && i+1 < len(rs) && (rs[i+1] == '{' || rs[i+1] == '_' || rs[i+1] == '\'' || rs[i+1] == '"' || unicode.IsLetter(rs[i+1])) {
				return nil, errors.New("variable expansion or $'...' quoting")
			}
			cur.WriteRune(c)
		case ';', '&', '|', '\n', '\r':
			if c == '&' && (strings.HasSuffix(cur.String(), ">") || strings.HasSuffix(cur.String(), "<") ||
				(i+1 < len(rs) && rs[i+1] == '>')) {
				cur.WriteRune(c) // 2>&1, <&3, &>file are redirections, not separators
				break
			}
			flush()
			// swallow the second char of && and ||
			if (c == '&' || c == '|') && i+1 < len(rs) && rs[i+1] == c {
				i++
			}
		default:
			cur.WriteRune(c)
		}
	}
	flush()
	return segs, nil
}
