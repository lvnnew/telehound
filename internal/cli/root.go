package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/version"
)

// Execute runs the telehound CLI.
func Execute() error {
	return newRootCmd().Execute()
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "telehound",
		Short: "Audit Teleport access from cluster snapshots",
		Long: `telehound answers who can access what in a Teleport cluster.
Works from offline snapshots or a live read-only connection (tbot identity or tsh profile).

Examples:
  telehound demo
  telehound who-can node/prod-db-01 --snapshot examples/demo.json
  telehound report --snapshot examples/demo.json --html report.html`,
		Version:      version.String(),
		SilenceUsage: true,
	}

	root.PersistentFlags().StringVarP(&flagSnapshot, "snapshot", "s", "", "path to cluster snapshot JSON (env: TELEHOUND_SNAPSHOT)")
	root.PersistentFlags().StringVarP(&flagConfig, "config", "c", "", "risk analysis config YAML")
	root.PersistentFlags().StringVar(&flagFormat, "format", "table", "output format: table|json|csv|markdown")
	root.PersistentFlags().BoolVar(&flagNoColor, "no-color", false, "disable ANSI colors")
	root.PersistentFlags().BoolVarP(&flagVerbose, "verbose", "v", false, "verbose logging")

	root.AddCommand(
		newScanCmd(),
		newWhoCanCmd(),
		newWhatCanCmd(),
		newRisksCmd(),
		newOrphansCmd(),
		newReportCmd(),
		newDemoCmd(),
	)

	root.InitDefaultCompletionCmd()

	return root
}

// ExitWithError prints err and exits with code 1.
func ExitWithError(err error) {
	if err == nil {
		return
	}
	_, _ = fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
