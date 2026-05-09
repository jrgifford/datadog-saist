package filtering

import (
	"regexp"
	"strings"
)

var reRubyBlock = regexp.MustCompile(`(?ms)^=begin.*?^=end`)

func stripRubyComments(code string) string {
	code = reRubyBlock.ReplaceAllString(code, "")

	lines := strings.Split(code, "\n")
	out := lines[:0]
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}
