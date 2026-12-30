package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/output"
	"github.com/lvnnew/telehound/internal/report"
)

func newReportCmd() *cobra.Command {
	var htmlPath string
	var outPath string

	cmd := &cobra.Command{
		Use:   "report",
		Short: "Full access and risk report",
		Example: `  telehound report --snapshot examples/demo.json
  telehound report --snapshot examples/demo.json --html report.html
  telehound report --snapshot examples/demo.json -o report.html`,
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
			risks := analyze.FindRisks(snap, cfg.Risks, eval)
			orphans := analyze.FindOrphans(snap, eval)
			grants := eval.AccessMatrix()

			allFindings := append(append([]analyze.Finding{}, risks...), orphans...)
			printSummary(snap, eval, allFindings)

			if err := emitFindings(risks, "Security risks (summary)"); err != nil {
				return err
			}
			if err := emitFindings(orphans, "Orphans & hygiene (summary)"); err != nil {
				return err
			}
			eff := output.EffectiveFindingsFormat(outputOpts().Format)
			if eff == output.FormatTable {
				if err := emitGrants(grants, "Access matrix (all grants)"); err != nil {
					return err
				}
			}

			if htmlPath == "" {
				htmlPath = outPath
			}
			if htmlPath != "" {
				data := report.BuildReportData(snap, grants, risks, orphans)
				f, err := os.Create(htmlPath)
				if err != nil {
					return fmt.Errorf("create html report: %w", err)
				}
				if err := report.WriteHTML(f, data); err != nil {
					_ = f.Close()
					return fmt.Errorf("write html: %w", err)
				}
				if err := f.Close(); err != nil {
					return fmt.Errorf("close html report: %w", err)
				}
				_, _ = fmt.Fprintf(os.Stderr, "HTML report written to %s\n", htmlPath)
			}
			return checkFailOn(allFindings)
		},
	}

	cmd.Flags().StringVar(&htmlPath, "html", "", "write self-contained HTML report to path")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "alias for --html")
	return cmd
}
