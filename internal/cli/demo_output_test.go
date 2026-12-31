package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDemoDiffHTMLUsesOutputDirNotTmp(t *testing.T) {
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Join(wd, "..", "..")
	if err := os.Chdir(repoRoot); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	// runDemoSubcommand must not re-exec the go test binary (fork-bomb).
	if !isGoTestBinary(mustExecutable(t)) {
		t.Fatal("expected go test binary for this package test")
	}

	out, err := runCLI(t, "demo", "--diff", "--output-dir", dir)
	if err != nil {
		if strings.Contains(err.Error(), "demo-before snapshot not found") ||
			strings.Contains(err.Error(), "demo snapshot not found") {
			t.Skip("demo snapshots unavailable in this checkout")
		}
		t.Fatal(err)
	}
	if strings.Contains(out, filepath.Join(os.TempDir(), "telehound-demo-diff.html")) {
		t.Fatalf("demo should not write HTML under TempDir, got: %s", out)
	}
	html := filepath.Join(dir, "telehound-demo-diff.html")
	if _, err := os.Stat(html); err != nil {
		t.Fatalf("expected HTML at %s: %v\n%s", html, err, out)
	}
}

func mustExecutable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func TestIsGoTestBinary(t *testing.T) {
	if !isGoTestBinary("/tmp/go-build/cli.test") {
		t.Fatal("expected .test suffix")
	}
	if isGoTestBinary("/usr/local/bin/telehound") {
		t.Fatal("release binary must not look like a test")
	}
}
