package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func newDemoCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "demo",
		Short:   "Run showcase commands against the demo snapshot",
		Example: `  telehound demo`,
		RunE: func(cmd *cobra.Command, args []string) error {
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
	return cmd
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
