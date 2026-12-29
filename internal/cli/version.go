package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/version"
)

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version, commit, and build date",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "telehound %s\n", version.Version)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  commit: %s\n", version.Commit)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  built:  %s\n", version.Date)
		},
	}
}
