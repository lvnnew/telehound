package cli

import (
	"fmt"

	"github.com/spf13/cobra"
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
		Example: `  telehound what-can alice --snapshot examples/demo.json
  telehound what-can bob --snapshot examples/demo.json --full
  telehound what-can bob --snapshot examples/demo.json --kind node --match 'prod-*'
  telehound what-can bob --snapshot examples/demo.json --format json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			snap, err := loadSnapshot(true)
			if err != nil {
				return err
			}
			eval := newEvaluator(snap)
			user := args[0]
			var found bool
			for _, u := range snap.Users {
				if u.Name == user {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("user %q not found in snapshot", user)
			}
			grants := eval.WhatCan(user)
			kind := normalizeKind(flagKind)
			if flagKind != "" {
				grants = filterGrantsByKind(grants, kind)
			}
			findings, err := clusterFindings(snap, eval)
			if err != nil {
				return err
			}
			printSummary(snap, eval, findings)
			if err := emitWhatCan(snap, grants, fmt.Sprintf("What %s can access", user), flagFull, flagKind, flagMatch, flagBy); err != nil {
				return err
			}
			return checkFailOn(findings)
		},
	}
	cmd.Flags().BoolVar(&flagFull, "full", false, "show the full grant tree (UUIDs kept)")
	cmd.Flags().StringVar(&flagKind, "kind", "", "filter by resource kind: node|kube|app|db|desktop")
	cmd.Flags().StringVar(&flagMatch, "match", "", "filter resources by substring or glob")
	cmd.Flags().StringVar(&flagBy, "by", "role", "group compact output by role or resource")
	return cmd
}
