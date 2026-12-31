package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/output"
)

func newRisksCmd() *cobra.Command {
	var (
		flagSummary bool
		flagRule    string
		flagSubject string
	)
	cmd := &cobra.Command{
		Use:   "risks",
		Short: "Run security risk rules against a snapshot",
		Example: `  telehound risks --snapshot examples/demo.json
  telehound risks --snapshot examples/demo.json --summary
  telehound risks --snapshot examples/demo.json --rule dangerous-login --subject bob
  telehound risks --snapshot examples/demo.json --format json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			rule, err := parseRule(flagRule)
			if err != nil {
				return err
			}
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
			orphans := analyze.FindOrphans(snap, eval)
			all := append(append([]analyze.Finding{}, findings...), orphans...)
			printSummary(snap, eval, all)
			findings = analyze.FilterFindings(findings, rule, flagSubject)
			if flagSummary {
				if err := emitRiskSummary(findings); err != nil {
					return err
				}
			} else {
				if err := emitRiskFindings(findings); err != nil {
					return err
				}
			}
			return checkFailOn(findings)
		},
	}
	cmd.Flags().BoolVar(&flagSummary, "summary", false, "print per-rule finding counts instead of the detail table")
	cmd.Flags().StringVar(&flagRule, "rule", "", "filter findings by rule id (e.g. dangerous-login)")
	cmd.Flags().StringVar(&flagSubject, "subject", "", "filter findings by subject (user or role substring)")
	return cmd
}

func emitRiskSummary(findings []analyze.Finding) error {
	o := outputOpts()
	w := os.Stdout
	counts := analyze.SummarizeByRule(findings)
	switch o.Format {
	case output.FormatJSON:
		return output.WriteJSON(w, map[string]any{"title": "Security risks summary", "rules": counts, "total": len(findings)})
	case output.FormatCSV:
		rows := make([][]string, len(counts))
		for i, c := range counts {
			rows[i] = []string{c.ID, fmt.Sprintf("%d", c.Count)}
		}
		return output.WriteCSV(w, []string{"rule", "count"}, rows)
	case output.FormatMarkdown:
		_, _ = fmt.Fprintf(w, "### Security risks summary\n\n")
		rows := make([][]string, len(counts))
		for i, c := range counts {
			rows[i] = []string{c.ID, fmt.Sprintf("%d", c.Count)}
		}
		return output.WriteMarkdownTable(w, []string{"Rule", "Count"}, rows)
	default:
		_, _ = fmt.Fprintf(w, "\nSecurity risks summary (%s)\n\n", output.Plural(len(findings), "finding", "findings"))
		rows := make([][]string, len(counts))
		for i, c := range counts {
			rows[i] = []string{c.ID, fmt.Sprintf("%d", c.Count)}
		}
		output.PrintBorderedTable(o, []string{"Rule", "Count"}, rows)
		return nil
	}
}

func emitRiskFindings(findings []analyze.Finding) error {
	o := outputOpts()
	w := os.Stdout
	switch o.Format {
	case output.FormatJSON:
		return output.WriteJSON(w, map[string]any{"title": "Security risks", "findings": findingsToJSON(findings)})
	case output.FormatCSV:
		rows := make([][]string, len(findings))
		for i, f := range findings {
			rows[i] = output.FindingRow(f, false, false)
		}
		return output.WriteCSV(w, []string{"severity", "id", "title", "subject", "evidence", "fix"}, rows)
	case output.FormatMarkdown:
		rows := make([][]string, len(findings))
		for i, f := range findings {
			rows[i] = output.FindingRow(f, false, false)
		}
		_, _ = fmt.Fprintf(w, "### Security risks\n\n")
		return output.WriteMarkdownTable(w, []string{"Severity", "ID", "Title", "Subject", "Evidence", "Fix"}, rows)
	default:
		eff := output.EffectiveFindingsFormat(o.Format)
		if eff != output.FormatTable {
			return fmt.Errorf("unsupported format %q for findings", o.Format)
		}
		printGroupedFindings(o, "Security risks", findings)
		return nil
	}
}

// printGroupedFindings prints one Subject | Evidence table per severity and rule.
// Findings must already be in analyze.SortFindings order.
func printGroupedFindings(o output.Options, heading string, findings []analyze.Finding) {
	w := io.Writer(os.Stdout)
	if o.Writer != nil {
		w = o.Writer
	}
	_, _ = fmt.Fprintf(w, "\n%s\n", heading)
	if len(findings) == 0 {
		_, _ = fmt.Fprintf(w, "\n(none)\n")
		return
	}

	type group struct {
		sev   analyze.Severity
		id    string
		title string
		fix   string
		items []analyze.Finding
	}
	var groups []group
	for _, f := range findings {
		if len(groups) == 0 || groups[len(groups)-1].sev != f.Severity || groups[len(groups)-1].id != f.ID {
			groups = append(groups, group{sev: f.Severity, id: f.ID, title: f.Title, fix: f.Fix})
		}
		g := &groups[len(groups)-1]
		g.items = append(g.items, f)
		if g.fix == "" {
			g.fix = f.Fix
		}
	}

	color := o.ColorEnabled()
	fixStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	for _, g := range groups {
		sevLabel := strings.ToUpper(string(g.sev))
		if color {
			sevLabel = output.SeverityBadge(g.sev, true)
		}
		_, _ = fmt.Fprintf(w, "\n%s · %s — %s\n", sevLabel, g.id, g.title)
		if g.fix != "" {
			line := "Fix: " + g.fix
			if color {
				line = fixStyle.Render(line)
			}
			_, _ = fmt.Fprintln(w, line)
		}
		rows := make([][]string, len(g.items))
		for i, f := range g.items {
			rows[i] = output.FindingRowCompact(f)
		}
		output.PrintBorderedTable(o, []string{"Subject", "Evidence"}, rows)
	}
}
