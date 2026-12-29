package cli

import (
	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/analyze"
)

func newRisksCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "risks",
		Short: "Run security risk rules against a snapshot",
		Example: `  telehound risks --snapshot examples/demo.json
  telehound risks --snapshot examples/demo.json --format json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			snap, err := loadSnapshot(true)
			if err != nil {
				return err
			}
			cfg, err := loadRiskConfig()
			if err != nil {
				return err
			}
			eval := newEvaluator(snap)
			findings := analyze.FindRisks(snap, cfg.Risks, eval)
			printSummary(snap, eval, findings)
			if err := emitFindings(findings, "Security risks"); err != nil {
				return err
			}
			return checkFailOn(findings)
		},
	}
	return cmd
}
