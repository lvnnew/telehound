package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/analyze"
)

func newWhatCanCmd() *cobra.Command {
	var (
		flagFull  bool
		flagKind  string
		flagMatch string
		flagBy    string
	)
	cmd := &cobra.Command{
		Use:   "what-can USER",
		Short: "List resources a user can access",
		Args:  cobra.ExactArgs(1),
		Long: `Prints a compact per-role summary. --full prints the grant tree instead.
Nodes and desktops are shown by hostname; the UUID is used when there is no hostname
and, with --full, is also shown in parentheses.`,
		Example: `  telehound what-can alice --snapshot examples/demo.json
  telehound what-can bob --snapshot examples/demo.json --full
  telehound what-can bob --snapshot examples/demo.json --kind node --match 'prod-*'
  telehound what-can bob --snapshot examples/demo.json --format json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			kind, err := parseKind(flagKind)
			if err != nil {
				return err
			}
			by, err := parseBy(flagBy, "role", "resource")
			if err != nil {
				return err
			}
			if err := validateMatch(flagMatch); err != nil {
				return err
			}
			snap, err := loadSnapshot(true)
			if err != nil {
				return err
			}
			eval := newEvaluator(snap)
			user := args[0]
			if !snap.HasPrincipal(user) {
				return fmt.Errorf("user %q not found in snapshot", user)
			}
			grants := eval.WhatCan(user)
			grants = filterGrantsByKind(grants, kind)
			eval.ProbeExpressionWarnings()
			mergeEvalWarnings(snap, eval)
			// Single-user path: do not build the cluster-wide access matrix.
			// --fail-on still needs findings; otherwise only orphans (cheap) for hygiene card.
			var findings []analyze.Finding
			if flagFailOn != "" {
				var err error
				findings, err = clusterFindings(snap, eval)
				if err != nil {
					return err
				}
			} else {
				findings = analyze.FindOrphans(snap, eval)
				if findings == nil {
					findings = []analyze.Finding{} // non-nil so printSummary does not recompute risks
				}
			}
			printSummary(snap, eval, findings)
			if err := emitWhatCan(snap, grants, fmt.Sprintf("What %s can access", user), flagFull, string(kind), flagMatch, by, user); err != nil {
				return err
			}
			return checkFailOn(findings)
		},
	}
	cmd.Flags().BoolVar(&flagFull, "full", false, "show the full grant tree (hostnames, UUIDs in parentheses)")
	cmd.Flags().StringVar(&flagKind, "kind", "", "filter by resource kind: node|kube|app|db|desktop")
	cmd.Flags().StringVar(&flagMatch, "match", "", "filter resources by substring or glob")
	cmd.Flags().StringVar(&flagBy, "by", "role", "group compact output by role or resource")
	return cmd
}
