// Package wildcard provides glob-style pattern matching for AWS action and ARN strings.
package wildcard

import "strings"

// Match reports whether name matches the pattern.
// The pattern may contain '*' (matches any sequence of characters)
// and '?' (matches exactly one character).
func Match(pattern, name string) bool {
	return match(pattern, name)
}

// MatchCaseInsensitive is like Match but case-insensitive.
func MatchCaseInsensitive(pattern, name string) bool {
	return match(strings.ToLower(pattern), strings.ToLower(name))
}

func match(pattern, name string) bool {
	for len(pattern) > 0 {
		switch pattern[0] {
		case '*':
			// Skip consecutive stars.
			for len(pattern) > 0 && pattern[0] == '*' {
				pattern = pattern[1:]
			}
			if len(pattern) == 0 {
				return true
			}
			for i := 0; i <= len(name); i++ {
				if match(pattern, name[i:]) {
					return true
				}
			}
			return false
		case '?':
			if len(name) == 0 {
				return false
			}
			pattern = pattern[1:]
			name = name[1:]
		default:
			if len(name) == 0 || pattern[0] != name[0] {
				return false
			}
			pattern = pattern[1:]
			name = name[1:]
		}
	}
	return len(name) == 0
}
