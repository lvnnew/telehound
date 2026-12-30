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
	if rLine == "" || rLine != wLine {
		t.Fatalf("cards differ\nrisks:    %q\nwhat-can: %q", rLine, wLine)
	}
	if !strings.Contains(rLine, "HYGIENE") {
		t.Fatalf("expected Hygiene card separate from risk severities: %s", rLine)
	}
}

func resetCLIFlags() {
	flagSnapshot = ""
	flagConfig = ""
	flagFormat = "auto"
	flagFailOn = ""
	flagNoColor = false
	flagWide = false
	flagVerbose = false
}
