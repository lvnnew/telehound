package output

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxCellLines = 2
	// A remainder shorter than this gets its own line: a marker would save nothing.
	minTruncatedTail = 8
)

var moreSuffixRe = regexp.MustCompile(`^\+(\d+)( more)?$`)

// cellTokens splits s after spaces, commas and semicolons, so words and emails
// stay whole. A trailing "+N" stays attached to the list item before it.
func cellTokens(s string) []string {
	var out []string
	start := 0
	for i := 1; i < len(s); i++ {
		if !isBreakByte(s[i-1]) || isBreakByte(s[i]) {
			continue
		}
		if s[i] == '+' && s[i-1] == ' ' {
			continue
		}
		out = append(out, s[start:i])
		start = i
	}
	return append(out, s[start:])
}

func isBreakByte(b byte) bool {
	return b == ' ' || b == ',' || b == ';'
}

func longestToken(s string) int {
	n := 0
	for _, t := range cellTokens(s) {
		n = max(n, displayWidth(strings.TrimRight(t, " ")))
	}
	return n
}

// fitCell wraps s to the column width and, past maxCellLines, ends with "+N more"
// for a cut list or "…" for cut prose. A token wider than the column is never cut.
func fitCell(s string, width int) string {
	if displayWidth(s) <= width || strings.Contains(s, "\x1b") {
		return s
	}
	tokens := cellTokens(s)
	var lines []string
	var starts []int
	cur := ""
	for i, t := range tokens {
		if cur != "" && displayWidth(strings.TrimRight(cur+t, " ")) <= width {
			cur += t
			continue
		}
		if cur != "" {
			lines = append(lines, strings.TrimRight(cur, " "))
		}
		cur = t
		starts = append(starts, i)
	}
	lines = append(lines, strings.TrimRight(cur, " "))

	shortTail := len(lines) == maxCellLines+1 && displayWidth(lines[maxCellLines]) < minTruncatedTail
	if len(lines) <= maxCellLines || shortTail {
		return strings.Join(lines, "\n")
	}

	from := starts[maxCellLines-1]
	last := ""
	for to := len(tokens) - 1; to >= from; to-- {
		kept := strings.TrimRight(strings.Join(tokens[:to], ""), " ")
		head := strings.TrimRight(strings.Join(tokens[from:to], ""), " ")
		last = withMarker(kept, head, strings.TrimSpace(strings.Join(tokens[to:], "")))
		if displayWidth(last) <= width {
			break
		}
	}
	return strings.Join(append(lines[:maxCellLines-1], last), "\n")
}

func withMarker(kept, head, rest string) string {
	if strings.HasSuffix(kept, ",") {
		if n, ok := countListItems(rest); ok {
			more := fmt.Sprintf("+%d more", n)
			if head == "" {
				return more
			}
			return strings.TrimSuffix(head, ",") + " " + more
		}
	}
	return strings.TrimRight(head, " ,;:(") + "…"
}

// countListItems counts the items in the tail of a comma list, including any
// already summarized by a trailing "+N". It reports false for prose.
func countListItems(rest string) (int, bool) {
	items := strings.Split(rest, ",")
	n := 0
	for i, item := range items {
		fields := strings.Fields(item)
		if len(fields) == 0 || strings.ContainsAny(fields[0], "();") {
			return 0, false
		}
		n++
		if len(fields) == 1 {
			continue
		}
		m := moreSuffixRe.FindStringSubmatch(strings.Join(fields[1:], " "))
		if m == nil || i != len(items)-1 {
			return 0, false
		}
		extra, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, false
		}
		n += extra
	}
	return n, true
}
