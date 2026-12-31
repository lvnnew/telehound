package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/rbac"
)

func newWhoCanCmd() *cobra.Command {
	var (
		loginFilter string
		kindFilter  string
		flagFull    bool
		flagMatch   string
		flagBy      string
	)

	cmd := &cobra.Command{
		Use:   "who-can RESOURCE",
		Short: "List users who can access a resource",
		Args:  cobra.ExactArgs(1),
		Long: `Prints a compact per-role summary. --full prints the grant tree instead.
Nodes and desktops are shown by hostname; the UUID is used when there is no hostname
and, with --full, is also shown in parentheses.`,
		Example: `  telehound who-can node/prod-db-01 --snapshot examples/demo.json
  telehound who-can prod-db-01 --snapshot examples/demo.json
  telehound who-can node/<hostname-or-uuid> --snapshot examples/demo.json --full`,
		RunE: func(cmd *cobra.Command, args []string) error {
			onlyKind, err := parseKind(kindFilter)
			if err != nil {
				return err
			}
			by, err := parseBy(flagBy, "role", "user", "resource")
			if err != nil {
				return err
			}
			if err := validateMatch(flagMatch); err != nil {
				return err
			}
			kind, name, search, err := ParseResourceArg(args[0])
			if err != nil {
				return err
			}
			snap, err := loadSnapshot(true)
			if err != nil {
				return err
			}
			eval := newEvaluator(snap)

			var grants []rbac.Grant
			title := ""

			if search {
				matches := findResourcesByName(snap, name)
				if len(matches) == 0 {
					return fmt.Errorf("no resource named %q in snapshot; try kind/name like node/prod-db-01", name)
				}
				for _, res := range matches {
					k := normalizeKind(res.Kind)
					grants = append(grants, eval.WhoCan(k, res.Name)...)
				}
				title = fmt.Sprintf("Who can access %q", name)
			} else {
				matches := findResourcesByKindName(snap, kind, name)
				if len(matches) == 0 {
					return fmt.Errorf("no %s named %q in snapshot (hostname or UUID)", kind, name)
				}
				for _, res := range matches {
					grants = append(grants, eval.WhoCan(kind, res.Name)...)
				}
				shown := name
				if matches[0].DisplayName() != "" {
					shown = matches[0].DisplayName()
				}
				title = fmt.Sprintf("Who can access %s/%s", kind, shown)
			}

			grants = filterGrantsByKind(grants, onlyKind)
			grants = filterGrantsByLogin(grants, loginFilter)
			eval.ProbeExpressionWarnings()
			mergeEvalWarnings(snap, eval)

			findings, err := clusterFindings(snap, eval)
			if err != nil {
				return err
			}
			printSummary(snap, eval, findings)
			kindForWarn := string(onlyKind)
			if kindForWarn == "" && kind != "" {
				kindForWarn = string(kind)
			}
			if err := emitWhoCan(snap, grants, title, flagFull, kindForWarn, flagMatch, by); err != nil {
				return err
			}
			return checkFailOn(findings)
		},
	}

	cmd.Flags().StringVar(&loginFilter, "login", "", "filter grants to users with this SSH login")
	cmd.Flags().StringVar(&kindFilter, "kind", "", "filter by resource kind: node|kube|app|db|desktop")
	cmd.Flags().BoolVar(&flagFull, "full", false, "show the full grant tree (hostnames, UUIDs in parentheses)")
	cmd.Flags().StringVar(&flagMatch, "match", "", "filter by substring or glob (user, role, or resource)")
	cmd.Flags().StringVar(&flagBy, "by", "role", "group compact output by role, user, or resource")

	return cmd
}
