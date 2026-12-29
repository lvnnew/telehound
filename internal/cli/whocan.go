package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/rbac"
)

func newWhoCanCmd() *cobra.Command {
	var loginFilter string
	var kindFilter string

	cmd := &cobra.Command{
		Use:   "who-can RESOURCE",
		Short: "List users who can access a resource",
		Args:  cobra.ExactArgs(1),
		Example: `  telehound who-can node/prod-db-01 --snapshot examples/demo.json
  telehound who-can prod-db-01 --snapshot examples/demo.json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			snap, err := loadSnapshot(true)
			if err != nil {
				return err
			}
			eval := newEvaluator(snap)

			kind, name, search, err := ParseResourceArg(args[0])
			if err != nil {
				return err
			}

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
				grants = eval.WhoCan(kind, name)
				title = fmt.Sprintf("Who can access %s/%s", kind, name)
			}

			if k := normalizeKind(kindFilter); kindFilter != "" {
				grants = filterGrantsByKind(grants, k)
			}
			grants = filterGrantsByLogin(grants, loginFilter)

			findings, err := clusterFindings(snap, eval)
			if err != nil {
				return err
			}
			printSummary(snap, eval, findings)
			if err := emitGrants(grants, title); err != nil {
				return err
			}
			return checkFailOn(findings)
		},
	}

	cmd.Flags().StringVar(&loginFilter, "login", "", "filter grants to users with this SSH login")
	cmd.Flags().StringVar(&kindFilter, "kind", "", "filter by resource kind")

	return cmd
}
