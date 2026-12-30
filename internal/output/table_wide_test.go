package output

import (
	"strings"
	"testing"
)

func TestFitRowsFallbackWidthAndWide(t *testing.T) {
	header := []string{"Subject", "Evidence"}
	long := strings.TrimSpace(strings.Repeat("alpha beta ", 40))
	rows := [][]string{{"bob", long}}

	fitted := fitRowsToTerminal(header, rows, false)
	lines := strings.Split(fitted[0][1], "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[1], "…") {
		t.Fatalf("expected 2 lines ending in an ellipsis, got %q", fitted[0][1])
	}

	wide := fitRowsToTerminal(header, rows, true)
	if wide[0][1] != long {
		t.Fatal("--wide must keep full Evidence")
	}
}

func TestFitCell(t *testing.T) {
	cases := []struct {
		name, in string
		width    int
		want     string
	}{
		{"fits", "one two", 7, "one two"},
		{"wraps short prose", "label selectors match zero", 16, "label selectors\nmatch zero"},
		{"short tail keeps third line", "aaaa bbbb cccc", 4, "aaaa\nbbbb\ncccc"},
		{"prose cut at word", "one two three four five six seven", 9, "one two\nthree…"},
		{
			"list cut at item",
			"users: a@x.example, b@x.example, c@x.example, d@x.example, e@x.example",
			28,
			"users: a@x.example,\nb@x.example +3 more",
		},
		{"existing +N is added", "aaa, bbb, ccc, ddd, eee, fff, ggg +10", 12, "aaa, bbb,\nccc +14 more"},
		{"long email stays whole", "someone.long@example.com", 10, "someone.long@example.com"},
	}
	for _, tc := range cases {
		if got := fitCell(tc.in, tc.width); got != tc.want {
			t.Errorf("%s: fitCell(%q, %d) = %q, want %q", tc.name, tc.in, tc.width, got, tc.want)
		}
	}
}

func TestFitCellNeverCutsTokens(t *testing.T) {
	in := "login root on 3 nodes for 2 users (ann@x.example, bob@x.example); resources: n1.example, n2.example +7"
	whole := map[string]bool{}
	for _, f := range strings.Fields(in) {
		whole[strings.Trim(f, ",;")] = true
	}
	for width := 10; width < 110; width++ {
		for _, f := range strings.Fields(fitCell(in, width)) {
			f = strings.Trim(strings.TrimSuffix(f, "…"), ",;:")
			if f == "" || f == "more" || strings.HasPrefix(f, "+") || whole[f] || whole[f+":"] || whole["("+f] {
				continue
			}
			t.Fatalf("width %d cut a token: %q in %q", width, f, fitCell(in, width))
		}
	}
}
