package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/version"
)

// Execute runs the telehound CLI.
func Execute() error {
	if handled, err := maybeRunExplorerWelcome(); handled {
		return err
	}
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
  telehound report --snapshot examples/demo.json --html report.html
  telehound what-can bob --snapshot examples/demo.json`,
		Version:       version.String(),
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return validateGlobalFlags(cmd.Name())
		},
	}

	root.PersistentFlags().StringVarP(&flagSnapshot, "snapshot", "s", "", "path to cluster snapshot JSON (env: TELEHOUND_SNAPSHOT)")
	root.PersistentFlags().StringVarP(&flagConfig, "config", "c", "", "risk analysis config YAML")
	root.PersistentFlags().StringVar(&flagFormat, "format", "auto", "output format: auto|compact|tree|table|json|csv|markdown (auto: compact for who-can/what-can, table for risks/orphans/report)")
	root.PersistentFlags().StringVar(&flagFailOn, "fail-on", "", "exit 2 if any finding is at or above severity (critical|high|medium|low); severity order: critical > high > medium > low > info")
	root.PersistentFlags().BoolVar(&flagNoColor, "no-color", false, "disable ANSI colors")
	root.PersistentFlags().BoolVar(&flagWide, "wide", false, "do not truncate table columns (full Evidence text)")
	root.PersistentFlags().BoolVarP(&flagVerbose, "verbose", "v", false, "verbose logging")

	root.AddCommand(
		newScanCmd(),
		newWhoCanCmd(),
		newWhatCanCmd(),
		newRisksCmd(),
		newOrphansCmd(),
		newDormantCmd(),
		newDiffCmd(),
		newNotifyCmd(),
		newReportCmd(),
		newUICmd(),
		newDemoCmd(),
		newVersionCmd(),
	)

	root.InitDefaultCompletionCmd()

	return root
}

// ExitCodeError requests a specific process exit code.
type ExitCodeError struct {
	Code int
	Msg  string
}

func (e *ExitCodeError) Error() string {
	return e.Msg
}

// ExitWithError prints err and exits (code 2 for ExitCodeError, else 1).
func ExitWithError(err error) {
	if err == nil {
		return
	}
	var ec *ExitCodeError
	if errors.As(err, &ec) {
		_, _ = fmt.Fprintln(os.Stderr, ec.Msg)
		os.Exit(ec.Code)
	}
	_, _ = fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
