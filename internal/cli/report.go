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
	var full bool

	cmd := &cobra.Command{
		Use:   "report",
		Short: "Full access and risk report",
		Example: `  telehound report --snapshot examples/demo.json
  telehound report --snapshot examples/demo.json --full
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
			dormant := analyze.FindDormant(snap, eval, cfg)
			mergeEvalWarnings(snap, eval)
			allFindings := append(append([]analyze.Finding{}, risks...), orphans...)

			if htmlPath == "" {
				htmlPath = outPath
			}
			if htmlPath != "" {
				// Stream grants into the HTML payload — avoid retaining the full matrix.
				data := report.BuildReportDataFromEval(snap, eval, risks, orphans, dormant)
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
				info, err := os.Stat(htmlPath)
				size := "0 B"
				if err == nil {
					size = formatBytes(info.Size())
				}
				_, _ = fmt.Fprintf(os.Stdout, "✓ HTML report written to %s (%s)\n", htmlPath, size)
				return checkFailOn(allFindings)
			}
			// Terminal path still materializes display grants for --full / edge count.
			grants := eval.AccessMatrixDisplay()

			dormantCount := -1
			if dormant.HasActivity {
				dormantCount = len(dormant.Findings)
			}
			printSummaryWithDormant(snap, eval, dormantCount)
			if err := emitFindings(risks, "Security risks"); err != nil {
				return err
			}
			if err := emitFindings(orphans, "Orphans & hygiene"); err != nil {
				return err
			}
			if dormant.HasActivity {
				printDormantCoverage(dormant)
				if err := emitFindings(dormant.Findings, "Dormant access"); err != nil {
					return err
				}
			}
			if output.EffectiveFindingsFormat(outputOpts().Format) == output.FormatTable {
				if full {
					if err := emitGrants(snap, grants, "Access matrix (all grants)"); err != nil {
						return err
					}
				} else {
					_, _ = fmt.Fprintf(os.Stdout, "\nAccess matrix: %s (use --full to print the grant tree)\n",
						output.Plural(len(grants), "grant", "grants"))
				}
			}
			return checkFailOn(allFindings)
		},
	}

	cmd.Flags().BoolVar(&full, "full", false, "also print the access grant tree (terminal output only)")
	cmd.Flags().StringVar(&htmlPath, "html", "", "write self-contained HTML report to path")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "alias for --html")
	return cmd
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.0f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
