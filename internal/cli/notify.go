package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/diff"
	"github.com/lvnnew/telehound/internal/notify"
)

func newNotifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "notify",
		Short: "Notification helpers",
	}
	cmd.AddCommand(newNotifyTestCmd())
	return cmd
}

func newNotifyTestCmd() *cobra.Command {
	var (
		channels string
		dryRun   bool
	)
	cmd := &cobra.Command{
		Use:   "test",
		Short: "Send a test notification to verify delivery",
		Example: `  telehound notify test --notify telegram,slack
  telehound notify test --notify webhook --dry-run`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if channels == "" {
				return fmt.Errorf("--notify is required (telegram,slack,webhook)")
			}
			chs, err := notify.ParseChannels(channels)
			if err != nil {
				return err
			}
			if !dryRun {
				if err := notify.ResolveCreds(chs); err != nil {
					return err
				}
			}
			msg := notify.TestMessage()
			res := diff.Result{
				Cluster:   msg.Cluster,
				OldTime:   msg.OldTime,
				NewTime:   msg.NewTime,
				Summary:   msg.Summary,
				HasChange: true,
				Changes: []diff.Change{{
					Kind:  diff.KindAccessGained,
					Title: msg.Lines[0],
					Count: 1,
				}},
			}
			logs, err := notify.Send(cmd.Context(), res, notify.Options{
				Channels:    chs,
				On:          "all",
				NotifyEmpty: true,
				DryRun:      dryRun,
			})
			for _, line := range logs {
				_, _ = fmt.Fprintln(os.Stdout, line)
			}
			return err
		},
	}
	cmd.Flags().StringVar(&channels, "notify", "", "channels: telegram,slack,webhook")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print payload instead of sending")
	return cmd
}
