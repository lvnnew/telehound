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
	var openUI bool
	cmd := &cobra.Command{
		Use:   "demo",
		Short: "Run showcase commands against the demo snapshot",
		Example: `  telehound demo
  telehound demo --ui`,
		RunE: func(cmd *cobra.Command, args []string) error {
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
	cwd, _ := os.Getwd()
	candidates := []string{
		snapshot.DemoPath(),
		filepath.Join(cwd, snapshot.DemoPath()),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	// Fallback: materialize embedded demo to temp file
	snap, err := snapshot.LoadDemo()
	if err != nil {
		return ""
	}
	tmp := filepath.Join(os.TempDir(), "telehound-demo.json")
	if err := snap.Save(tmp); err != nil {
		return ""
	}
	return tmp
}
