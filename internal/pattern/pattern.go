// Package pattern implements OpenSSH-style wildcard pattern matching.
package pattern

import "strings"

// Match reports whether s matches pattern. In pattern, "*" matches any
// sequence of bytes (including none) and "?" matches exactly one byte.
// Every other byte matches itself, case-sensitively. A leading "!" has
// no special meaning here; see [MatchList] for negation.
//
// Matching runs in O(len(pattern)*len(s)) time at worst and never
// recurses.
func Match(pattern, s string) bool {
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case star >= 0:
			mark++
			i = mark
			p = star + 1
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// MatchList reports whether s is selected by list, an already split
// pattern list. An element starting with "!" is a negated pattern: if
// any negated pattern matches s the result is false, whatever the
// other elements say. Otherwise the result is true when at least one
// non-negated element matches. A list with only negated elements, or
// an empty list, matches nothing.
//
// Elements are used verbatim: blanks are significant and nothing is
// trimmed.
func MatchList(list []string, s string) bool {
	matched := false
	for _, p := range list {
		if neg, ok := strings.CutPrefix(p, "!"); ok {
			if Match(neg, s) {
				return false
			}
			continue
		}
		if !matched && Match(p, s) {
			matched = true
		}
	}
	return matched
}
