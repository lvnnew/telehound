package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	fn()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String()
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func TestCLISummaryCardsConsistent(t *testing.T) {
	demo, err := filepath.Abs(filepath.Join("..", "..", "examples", "demo.json"))
	if err != nil {
		t.Fatal(err)
	}
	resetCLIFlags()
	flagSnapshot = demo
	flagNoColor = true
	flagFormat = "table"

	risksOut := captureStdout(t, func() {
		cmd := newRisksCmd()
		cmd.SetArgs([]string{})
		if err := cmd.Execute(); err != nil {
			t.Errorf("risks: %v", err)
		}
	})
	resetCLIFlags()
	flagSnapshot = demo
	flagNoColor = true
	flagFormat = "table"
	whatOut := captureStdout(t, func() {
		cmd := newWhatCanCmd()
		cmd.SetArgs([]string{"bob"})
		if err := cmd.Execute(); err != nil {
			t.Errorf("what-can: %v", err)
		}
	})
	rLine, wLine := firstLine(risksOut), firstLine(whatOut)
	if rLine == "" || wLine == "" {
		t.Fatalf("empty cards\nrisks:    %q\nwhat-can: %q", rLine, wLine)
	}
	// Inventory + edges + hygiene must match. what-can skips the cluster-wide
	// risk matrix (single-user path), so severity counts may be zero there.
	for _, key := range []string{"Users", "Roles", "Resources", "Edges", "HYGIENE"} {
		if !strings.Contains(rLine, key) || !strings.Contains(wLine, key) {
			t.Fatalf("missing %s\nrisks:    %q\nwhat-can: %q", key, rLine, wLine)
		}
	}
	rEdges := cardValue(rLine, "Edges")
	wEdges := cardValue(wLine, "Edges")
	if rEdges == "" || rEdges != wEdges {
		t.Fatalf("edges differ\nrisks:    %q\nwhat-can: %q", rLine, wLine)
	}
}

func cardValue(line, key string) string {
	idx := strings.Index(line, key)
	if idx < 0 {
		return ""
	}
	// "[Edges 129]" — value is the token after key
	rest := strings.TrimSpace(line[idx+len(key):])
	end := strings.IndexAny(rest, "] ")
	if end < 0 {
		return rest
	}
	return strings.TrimSpace(rest[:end])
}
