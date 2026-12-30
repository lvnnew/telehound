package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/analyze"
	thclient "github.com/lvnnew/telehound/internal/client"
	"github.com/lvnnew/telehound/internal/collector"
	"github.com/lvnnew/telehound/internal/output"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
	"github.com/lvnnew/telehound/internal/version"
)

func newDormantCmd() *cobra.Command {
	var (
		flagSummary         bool
		flagUser            string
		flagRole            string
		flagKind            string
		flagBy              string
		flagFull            bool
		flagIncludeBots     bool
		flagWindow          string
		flagMaxEvents       int
		flagActivityTimeout string
		identity            string
		profile             string
		profileDir          string
		proxy               string
		authServer          string
		insecure            bool
		failOnDormant       bool
	)

	cmd := &cobra.Command{
		Use:   "dormant",
		Short: "Find unused (dormant) access from audit-log activity",
		Long: `Reports dormant-user, dormant-role, and dormant-privilege findings.

Requires activity aggregates in the snapshot (telehound scan --activity 90d).
Without a snapshot, connects live and collects activity (default window 90d).

Bots are excluded by default (API-only usage often emits no session events); pass --include-bots to include them.

Findings are separate from security risks and do not affect --fail-on on other commands.`,
		Example: `  telehound dormant --snapshot examples/demo.json
  telehound dormant --snapshot snap.json --by role --summary
  telehound dormant --snapshot snap.json --kind node --full
  telehound dormant --identity ./identity.pem --activity 30d
  telehound dormant --snapshot snap.json --user carol --format json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			by, err := parseBy(flagBy, "role", "user")
			if err != nil {
				return err
			}
			kind, err := parseKind(flagKind)
			if err != nil {
				return err
			}
			cfg, err := loadRiskConfig()
			if err != nil {
				return err
			}
			window := flagWindow
			if window == "" {
				window = cfg.Dormant.Window
			}
			if window == "" {
				window = "90d"
			}

			snap, err := loadSnapshot(false)
			if err != nil {
				return err
			}
			if snap == nil {
				ctx := cmd.Context()
				if ctx == nil {
					ctx = context.Background()
				}
				clt, err := thclient.Connect(ctx, thclient.Options{
					IdentityFile: identity,
					ProfileName:  profile,
					ProfileDir:   profileDir,
					ProxyAddr:    proxy,
					AuthServer:   authServer,
					Insecure:     insecure,
				})
				if err != nil {
					return err
				}
				defer func() { _ = clt.Close() }()
				c := collector.Collector{Client: clt, ToolVersion: version.String()}
				snap, err = c.Collect(ctx)
				if err != nil {
					return err
				}
				win, norm, err := snapshot.ParseWindow(window)
				if err != nil {
					return err
				}
				budget, err := parseActivityTimeout(flagActivityTimeout)
				if err != nil {
					return err
				}
				if err := c.CollectActivity(ctx, snap, collector.ActivityOptions{
					Window:     win,
					WindowStr:  norm,
					MaxEvents:  flagMaxEvents,
					TimeBudget: budget,
					Progress:   os.Stderr,
				}); err != nil {
					return err
				}
			} else if snap.Activity == nil {
				_, _ = fmt.Fprintln(os.Stderr, "no activity data in snapshot; collect with:")
				_, _ = fmt.Fprintln(os.Stderr, "  telehound scan --activity 90d -o snapshot.json")
				_, _ = fmt.Fprintln(os.Stderr, "or run: telehound dormant --identity <id>  (live, default 90d)")
				return fmt.Errorf("snapshot has no activity aggregates")
			}

			eval := newEvaluator(snap)
			res := analyze.FindDormantOpts(snap, eval, cfg, analyze.DormantOptions{
				Kind:        string(kind),
				Full:        flagFull,
				IncludeBots: flagIncludeBots,
			})
			findings := filterDormantFindings(res.Findings, flagUser, flagRole, by)

			printSummaryDormant(snap, eval, len(res.Findings))
			printDormantCoverage(res)

			if flagSummary {
				if err := emitDormantSummary(findings, res); err != nil {
					return err
				}
			} else {
				title := "Dormant access"
				if by == "user" {
					title = "Dormant access (by user)"
					findings = prioritizeUserFindings(findings)
				}
				if err := emitFindings(findings, title); err != nil {
					return err
				}
			}
			if failOnDormant {
				if flagFailOn == "" {
					if len(findings) > 0 {
						return &ExitCodeError{Code: 2, Msg: "dormant findings present"}
					}
					return nil
				}
				return checkFailOn(findings)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&flagSummary, "summary", false, "print per-rule finding counts")
	cmd.Flags().StringVar(&flagUser, "user", "", "filter by user substring")
	cmd.Flags().StringVar(&flagRole, "role", "", "filter by role substring")
	cmd.Flags().StringVar(&flagKind, "kind", "", "filter to roles/users/privileges involving this resource kind")
	cmd.Flags().StringVar(&flagBy, "by", "role", "emphasize grouping: role (default) or user")
	cmd.Flags().BoolVar(&flagFull, "full", false, "list all holder names in dormant-role/privilege evidence (default: first few +N)")
	cmd.Flags().BoolVar(&flagIncludeBots, "include-bots", false, "include bot principals in dormancy findings (excluded by default)")
	cmd.Flags().StringVar(&flagWindow, "activity", "", "activity window for live collection (default 90d or config dormant.window)")
	cmd.Flags().IntVar(&flagMaxEvents, "max-events", 500000, "cap audit events for live collection")
	cmd.Flags().StringVar(&flagActivityTimeout, "activity-timeout", "2m", "wall-clock budget for live activity SearchEvents (e.g. 2m, 90s)")
	cmd.Flags().BoolVar(&failOnDormant, "fail-on-dormant", false, "exit 2 if any dormant finding exists (honors --fail-on severity when set)")
	cmd.Flags().StringVar(&identity, "identity", "", "tbot/tctl identity for live collection")
	cmd.Flags().StringVar(&profile, "profile", "", "tsh profile name")
	cmd.Flags().StringVar(&profileDir, "profile-dir", "", "tsh profile directory")
	cmd.Flags().StringVar(&proxy, "proxy", "", "Teleport proxy address")
	cmd.Flags().StringVar(&authServer, "auth-server", "", "Teleport auth server address")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "skip TLS verification for proxy discovery")

	return cmd
}

func filterDormantFindings(findings []analyze.Finding, user, role, by string) []analyze.Finding {
	_ = by
	user = strings.ToLower(strings.TrimSpace(user))
	role = strings.ToLower(strings.TrimSpace(role))
	var out []analyze.Finding
	for _, f := range findings {
		if user != "" {
			ok := strings.Contains(strings.ToLower(f.User), user)
			if !ok {
				for _, ex := range f.Examples {
					if strings.Contains(strings.ToLower(ex), user) {
						ok = true
						break
					}
				}
			}
			if !ok {
				continue
			}
		}
		if role != "" && !strings.Contains(strings.ToLower(f.Role), role) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func prioritizeUserFindings(findings []analyze.Finding) []analyze.Finding {
	var users, rest []analyze.Finding
	for _, f := range findings {
		if f.ID == analyze.RuleDormantUser {
			users = append(users, f)
		} else {
			rest = append(rest, f)
		}
	}
	return append(users, rest...)
}

func printDormantCoverage(res analyze.DormantResult) {
	if !res.HasActivity {
		return
	}
	o := outputOpts()
	if o.Format == output.FormatJSON || o.Format == output.FormatCSV || o.Format == output.FormatMarkdown {
		return
	}
	w := os.Stdout
	line := fmt.Sprintf("activity window %s", res.Window)
	if !res.From.IsZero() && !res.To.IsZero() {
		line += fmt.Sprintf(" (%s → %s)", res.From.Format("2006-01-02"), res.To.Format("2006-01-02"))
	}
	if res.EventsScanned > 0 {
		line += fmt.Sprintf(", %s scanned", output.Plural(res.EventsScanned, "event", "events"))
	}
	if res.Partial {
		line += " [PARTIAL]"
	}
	if res.CoverageShort {
		line += " [SHORT COVERAGE]"
	}
	_, _ = fmt.Fprintln(w, line)
	if res.CoverageNote != "" {
		_, _ = fmt.Fprintf(w, "  %s\n", res.CoverageNote)
	}
	_, _ = fmt.Fprintln(w)
}

func printSummaryDormant(snap *snapshot.Snapshot, eval *rbac.Evaluator, dormantCount int) {
	o := outputOpts()
	cfg, err := loadRiskConfig()
	var risks, orphans []analyze.Finding
	if err == nil {
		risks = analyze.FindRisks(snap, cfg.Risks, eval)
		orphans = analyze.FindOrphans(snap, eval)
	}
	edges := len(eval.AccessMatrixDisplay())
	output.SummaryCards(
		o,
		len(snap.Users),
		len(snap.Roles),
		resourceCount(snap),
		edges,
		output.CountSeverities(risks),
		len(orphans),
		dormantCount,
	)
}

func emitDormantSummary(findings []analyze.Finding, res analyze.DormantResult) error {
	o := outputOpts()
	w := os.Stdout
	counts := analyze.SummarizeByRule(findings)
	payload := map[string]any{
		"title":   "Dormant access summary",
		"rules":   counts,
		"total":   len(findings),
		"window":  res.Window,
		"partial": res.Partial,
		"note":    res.CoverageNote,
	}
	switch o.Format {
	case output.FormatJSON:
		return output.WriteJSON(w, payload)
	case output.FormatCSV:
		rows := make([][]string, len(counts))
		for i, c := range counts {
			rows[i] = []string{c.ID, fmt.Sprintf("%d", c.Count)}
		}
		return output.WriteCSV(w, []string{"rule", "count"}, rows)
	case output.FormatMarkdown:
		_, _ = fmt.Fprintf(w, "### Dormant access summary\n\n")
		rows := make([][]string, len(counts))
		for i, c := range counts {
			rows[i] = []string{c.ID, fmt.Sprintf("%d", c.Count)}
		}
		return output.WriteMarkdownTable(w, []string{"Rule", "Count"}, rows)
	default:
		_, _ = fmt.Fprintf(w, "\nDormant access summary (%s)\n\n", output.Plural(len(findings), "finding", "findings"))
		rows := make([][]string, len(counts))
		for i, c := range counts {
			rows[i] = []string{c.ID, fmt.Sprintf("%d", c.Count)}
		}
		output.PrintBorderedTable(o, []string{"Rule", "Count"}, rows)
		return nil
	}
}
