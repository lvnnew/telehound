package output

import (
	"strings"
	"testing"
)

func TestTruncateRowsFallbackWidthAndWide(t *testing.T) {
	header := []string{"Subject", "Evidence"}
	long := strings.Repeat("abcdefghij", 40) // 400 chars
	rows := [][]string{{"bob", long}}

	fitted := truncateRowsToTerminal(header, rows, false)
	if fitted[0][1] == long {
		t.Fatal("expected Evidence truncation with fallback width")
	}
	if !strings.Contains(fitted[0][1], "+more") && !strings.HasSuffix(fitted[0][1], "…") {
		t.Fatalf("expected truncation marker, got %q", fitted[0][1])
	}

	wide := truncateRowsToTerminal(header, rows, true)
	if wide[0][1] != long {
		t.Fatal("--wide must keep full Evidence")
	}
}
