package cli

import (
	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/analyze"
)

func newOrphansCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "orphans",
		Short: "Report hygiene findings (unused roles, stale bots, etc.)",
		Example: `  telehound orphans --snapshot examples/demo.json
  telehound orphans --snapshot examples/demo.json --format markdown`,
		RunE: func(cmd *cobra.Command, args []string) error {
			snap, err := loadSnapshot(true)
			if err != nil {
				return err
			}
			eval := newEvaluator(snap)
			findings := analyze.FindOrphans(snap, eval)
			printSummary(snap, eval, findings)
			if err := emitFindings(findings, "Orphans & hygiene"); err != nil {
				return err
			}
			return checkFailOn(findings)
		},
	}
	return cmd
}
