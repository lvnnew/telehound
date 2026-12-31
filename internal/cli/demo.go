package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/lvnnew/telehound/internal/snapshot"
	"github.com/lvnnew/telehound/internal/tui"
)

func newDemoCmd() *cobra.Command {
	var openUI, showDiff bool
	var outputDir string
	cmd := &cobra.Command{
		Use:   "demo",
		Short: "Run showcase commands against the demo snapshot",
		Example: `  telehound demo
  telehound demo --ui
  telehound demo --diff`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if openUI && showDiff {
				return fmt.Errorf("--ui and --diff cannot be combined")
			}
			if openUI {
				if !term.IsTerminal(int(os.Stdin.Fd())) {
					return fmt.Errorf("telehound demo --ui requires an interactive terminal (stdin is not a TTY)\n\nTry: telehound report --snapshot examples/demo.json --html report.html")
				}
				snap, err := loadDemoSnapshot()
				if err != nil {
					return err
				}
				cfg, err := loadRiskConfig()
				if err != nil {
					return err
				}
				return tui.Run(snap, cfg)
			}
			path := resolveDemoSnapshot()
			if path == "" {
				return fmt.Errorf("demo snapshot not found; expected %s or embedded demo", snapshot.DemoPath())
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			if showDiff {
				before := resolveDemoBefore()
				if before == "" {
					return fmt.Errorf("demo-before snapshot not found; expected %s", snapshot.DemoBeforePath())
				}
				outDir := outputDir
				if outDir == "" {
					outDir, _ = os.Getwd()
				}
				if err := os.MkdirAll(outDir, 0o755); err != nil {
					return fmt.Errorf("demo output dir: %w", err)
				}
				htmlPath := filepath.Join(outDir, "telehound-demo-diff.html")
				_, _ = fmt.Fprintf(os.Stdout, "\n═══ demo: diff ═══\n")
				_, _ = fmt.Fprintf(os.Stdout, "HTML report: %s\n", htmlPath)
				c := exec.Command(exe, "diff", before, path, "--html", htmlPath)
				c.Stdout = os.Stdout
				c.Stderr = os.Stderr
				if err := c.Run(); err != nil {
					return fmt.Errorf("demo step diff: %w", err)
				}
				_, _ = fmt.Fprintf(os.Stdout, "\n═══ demo: notify (dry-run) ═══\n")
				c = exec.Command(exe, "diff", before, path, "--notify", "webhook", "--dry-run", "--summary")
				c.Stdout = os.Stdout
				c.Stderr = os.Stderr
				c.Env = append(os.Environ(), "TELEHOUND_WEBHOOK_URL=https://example.invalid/hook")
				if err := c.Run(); err != nil {
					return fmt.Errorf("demo step notify: %w", err)
				}
				return nil
			}
			showcase := []struct {
				name string
				args []string
			}{
				{"who-can", []string{"who-can", "node/prod-db-01", "--snapshot", path}},
				{"what-can", []string{"what-can", "bob", "--snapshot", path}},
				{"risks", []string{"risks", "--snapshot", path}},
				{"orphans", []string{"orphans", "--snapshot", path}},
			}
			for _, s := range showcase {
				_, _ = fmt.Fprintf(os.Stdout, "\n═══ demo: %s ═══\n", s.name)
				c := exec.Command(exe, s.args...)
				c.Stdout = os.Stdout
				c.Stderr = os.Stderr
				if err := c.Run(); err != nil {
					return fmt.Errorf("demo step %s: %w", s.name, err)
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&openUI, "ui", false, "open interactive TUI on the embedded demo snapshot")
	cmd.Flags().BoolVar(&showDiff, "diff", false, "show snapshot diff + dry-run notification against demo-before")
	cmd.Flags().StringVar(&outputDir, "output-dir", "", "directory for demo HTML output (default: current working directory)")
	return cmd
}

func loadDemoSnapshot() (*snapshot.Snapshot, error) {
	path := resolveDemoSnapshot()
	if path == "" {
		return snapshot.LoadDemo()
	}
	return snapshot.Load(path)
}

func resolveDemoSnapshot() string {
	return resolveSnapshotFile(snapshot.DemoPath(), snapshot.LoadDemo, "telehound-demo.json")
}

func resolveDemoBefore() string {
	return resolveSnapshotFile(snapshot.DemoBeforePath(), snapshot.LoadDemoBefore, "telehound-demo-before.json")
}

func resolveSnapshotFile(rel string, embedLoad func() (*snapshot.Snapshot, error), tmpName string) string {
	cwd, _ := os.Getwd()
	candidates := []string{
		rel,
		filepath.Join(cwd, rel),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	snap, err := embedLoad()
	if err != nil {
		return ""
	}
	tmp := filepath.Join(os.TempDir(), tmpName)
	if err := snap.Save(tmp); err != nil {
		return ""
	}
	return tmp
}
