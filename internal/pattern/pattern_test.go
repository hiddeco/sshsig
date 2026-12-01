package pattern

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestMatch(t *testing.T) {
	tests := []struct {
		pattern, s string
		want       bool
	}{
		{"*@example.com", "a@example.com", true},
		{"*@example.com", "a@example.org", false},
		{"a?", "ab", true},
		{"a?", "abc", false},
		{"*", "", true},
		{"", "x", false},
		{"", "", true},
		{"A@x", "a@x", false},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "abc", true},
		{"a*b*c", "abd", false},
		{"?", "", false},
		// A leading "!" is a literal character in Match; negation is
		// MatchList's concern.
		{"!a", "!a", true},
		{"!a", "a", false},
		{"!*", "a", false},
		{"!*", "!a", true},
		// Blanks are significant.
		{" file", "file", false},
		{"file ", "file", false},
		{"git ", "git", false},
	}
	for _, tt := range tests {
		t.Run(tt.pattern+"|"+tt.s, func(t *testing.T) {
			assert.Equal(t, tt.want, Match(tt.pattern, tt.s))
		})
	}
}

func TestMatchList(t *testing.T) {
	tests := []struct {
		name string
		list []string
		s    string
		want bool
	}{
		{"negation beats positive", []string{"!a@x", "*@x"}, "a@x", false},
		{"other matches positive", []string{"!a@x", "*@x"}, "b@x", true},
		{"negation only", []string{"!a@x"}, "b@x", false},
		{"nil", nil, "a@x", false},
		{"order does not matter", []string{"alice", "!alice"}, "alice", false},
		{"negated wildcard", []string{"!*"}, "alice", false},
		{"two negations", []string{"!alice", "!bob"}, "carol", false},
		{"star then negation", []string{"*", "!alice"}, "bob", true},
		{"negation then star", []string{"!git", "*"}, "file", true},
		{"negated match", []string{"!file", "*"}, "file", false},
		{"blank is significant", []string{"git", " file"}, "file", false},
		{"trailing blank", []string{"git ", "file"}, "file", true},
		{"leading blank only", []string{" file"}, "file", false},
		{"case-sensitive", []string{"alice"}, "Alice", false},
		{"wildcard", []string{"g*"}, "file", false},
		{"empty element matches only empty", []string{""}, "file", false},
		{"empty element, empty string", []string{""}, "", true},
		{"negated blank does not negate", []string{"file", "! file"}, "file", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, MatchList(tt.list, tt.s))
		})
	}
}

func TestMatch_NoExponentialBacktrack(t *testing.T) {
	start := time.Now()
	got := Match(strings.Repeat("*a", 50)+"b", strings.Repeat("a", 10000))
	assert.False(t, got)
	// Exponential backtracking would never finish; the match takes
	// milliseconds at most. The bound leaves room for -race and loaded
	// CI machines.
	assert.Less(t, time.Since(start), 2*time.Second)
}
