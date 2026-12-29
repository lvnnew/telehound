package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newWhatCanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "what-can USER",
		Short: "List resources a user can access",
		Args:  cobra.ExactArgs(1),
		Example: `  telehound what-can alice --snapshot examples/demo.json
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
			findings, err := clusterFindings(snap, eval)
			if err != nil {
				return err
			}
			printSummary(snap, eval, findings)
			if err := emitGrants(grants, fmt.Sprintf("What %s can access", user)); err != nil {
				return err
			}
			return checkFailOn(findings)
		},
	}
	return cmd
}
