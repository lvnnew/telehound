package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDemoDiffHTMLUsesOutputDirNotTmp(t *testing.T) {
	dir := t.TempDir()
	// Ensure demo snapshots resolve (examples or embed).
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Join(wd, "..", "..")
	if err := os.Chdir(repoRoot); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	out, err := runCLI(t, "demo", "--diff", "--output-dir", dir)
	if err != nil {
		if strings.Contains(err.Error(), "demo-before snapshot not found") ||
			strings.Contains(err.Error(), "demo snapshot not found") {
			t.Skip("demo snapshots unavailable in this checkout")
		}
		t.Fatal(err)
	}
	if strings.Contains(out, os.TempDir()) && strings.Contains(out, "telehound-demo-diff.html") {
		t.Fatalf("demo should not write HTML under /tmp, got output: %s", out)
	}
	html := filepath.Join(dir, "telehound-demo-diff.html")
	if _, err := os.Stat(html); err != nil {
		t.Fatalf("expected HTML at %s: %v\n%s", html, err, out)
	}
}