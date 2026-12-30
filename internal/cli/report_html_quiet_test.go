package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportHTMLWritesOneLineToStdout(t *testing.T) {
	demo, err := filepath.Abs(filepath.Join("..", "..", "examples", "demo.json"))
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "report.html")
	resetCLIFlags()
	flagSnapshot = demo
	flagNoColor = true

	stdout := captureStdout(t, func() {
		cmd := newReportCmd()
		cmd.SetArgs([]string{"-o", out})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("report: %v", err)
		}
	})
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 1 {
		t.Fatalf("want exactly 1 stdout line, got %d:\n%s", len(lines), stdout)
	}
	if !strings.Contains(lines[0], "HTML report written to") || !strings.Contains(lines[0], out) {
		t.Fatalf("unexpected line: %q", lines[0])
	}
	if !strings.Contains(lines[0], "B") {
		t.Fatalf("expected human size in line: %q", lines[0])
	}
	if strings.Contains(stdout, "Security risks") || strings.Contains(stdout, "Access matrix") {
		t.Fatalf("HTML mode must not dump terminal tables: %s", stdout)
	}
	st, err := os.Stat(out)
	if err != nil || st.Size() < 1000 {
		t.Fatalf("report missing or tiny: %v %#v", err, st)
	}
}
