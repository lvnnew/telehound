package output

import (
	"strings"
	"testing"
)

func TestWrapPlainCards(t *testing.T) {
	parts := []string{"[Users 1]", "[Roles 2]", "[Resources 3]", "[Edges 4]", "[CRITICAL 0]", "[HIGH 0]", "[MEDIUM 0]", "[LOW 0]", "[INFO 0]", "[HYGIENE 0]", "[DORMANT 5]"}
	got := wrapPlainCards(parts, 40)
	if !strings.Contains(got, "\n") {
		t.Fatalf("expected wrapped lines, got %q", got)
	}
	for _, p := range parts {
		if !strings.Contains(got, p) {
			t.Fatalf("missing %s in %q", p, got)
		}
	}
}

func TestWrapStyledCardsSingleFits(t *testing.T) {
	got := wrapStyledCards([]string{"ab", "cd"}, 80)
	if strings.Contains(got, "\n") {
		t.Fatalf("expected one row, got %q", got)
	}
}
