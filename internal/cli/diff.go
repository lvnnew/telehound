package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/diff"
	"github.com/lvnnew/telehound/internal/notify"
)

func newDiffCmd() *cobra.Command {
	var (
		force          bool
		userFilter     string
		roleFilter     string
		kindFilter     string
		summary        bool
		full           bool
		privilegedOnly bool
		htmlPath       string
		outPath        string
		exitCode       bool
		failOnPriv     bool
		latestDir      string
		notifyChannels string
		notifyOn       string
		notifyEmpty    bool
		notifyDryRun   bool
	)

	cmd := &cobra.Command{
		Use:   "diff [OLD.json NEW.json | --latest DIR]",
		Short: "Compare two cluster snapshots",
		Example: `  telehound diff old.json new.json
  telehound diff --latest ./snapshots --notify slack --dry-run
  telehound diff old.json new.json --privileged-only --html diff.html
  telehound diff old.json new.json --exit-code --fail-on-privileged`,
		Args: cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			oldPath, newPath, err := resolveDiffPaths(args, latestDir)
			if err != nil {
				return err
			}
			htmlOut := htmlPath
			if htmlOut == "" {
				htmlOut = outPath
			}
			return runDiffCompare(cmd.Context(), oldPath, newPath, diffRunFlags{
				force:          force,
				userFilter:     userFilter,
				roleFilter:     roleFilter,
				kindFilter:     kindFilter,
				summary:        summary,
				full:           full,
				privilegedOnly: privilegedOnly,
				htmlPath:       htmlOut,
				exitCode:       exitCode,
				failOnPriv:     failOnPriv,
				notifyChannels: notifyChannels,
				notifyOn:       notifyOn,
				notifyEmpty:    notifyEmpty,
				notifyDryRun:   notifyDryRun,
			})
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "allow comparing snapshots from different clusters")
	cmd.Flags().StringVar(&userFilter, "user", "", "only changes involving this user")
	cmd.Flags().StringVar(&roleFilter, "role", "", "only changes involving this role")
	cmd.Flags().StringVar(&kindFilter, "kind", "", "only changes for this resource kind")
	cmd.Flags().BoolVar(&summary, "summary", false, "print headline counts only")
	cmd.Flags().BoolVar(&full, "full", false, "include field-level / per-user details")
	cmd.Flags().BoolVar(&privilegedOnly, "privileged-only", false, "only privileged gains and related findings")
	cmd.Flags().StringVar(&htmlPath, "html", "", "write standalone HTML diff report")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "alias for --html")
	cmd.Flags().BoolVar(&exitCode, "exit-code", false, "exit 1 when any changes are present")
	cmd.Flags().BoolVar(&failOnPriv, "fail-on-privileged", false, "exit 2 when privileged gains are present")
	cmd.Flags().StringVar(&latestDir, "latest", "", "compare the two newest telehound-*.json snapshots in DIR")
	cmd.Flags().StringVar(&notifyChannels, "notify", "", "notify channels: telegram,slack,webhook (comma-separated); secrets from env")
	cmd.Flags().StringVar(&notifyOn, "notify-on", "all", "when to notify: all|privileged|<severity>")
	cmd.Flags().BoolVar(&notifyEmpty, "notify-empty", false, "send a notification even when there are no changes")
	cmd.Flags().BoolVar(&notifyDryRun, "dry-run", false, "print notification payload instead of sending")

	return cmd
}

func validateDiffFlags(kind, notifyChannels, notifyOn string) error {
	if kind != "" {
		if _, err := parseKind(kind); err != nil {
			return err
		}
	}
	if notifyChannels != "" {
		if _, err := notify.ParseChannels(notifyChannels); err != nil {
			return err
		}
	}
	return validateNotifyOn(notifyOn)
}

func resolveDiffPaths(args []string, latestDir string) (oldPath, newPath string, err error) {
	if latestDir != "" {
		if len(args) != 0 {
			return "", "", fmt.Errorf("--latest cannot be combined with snapshot path arguments")
		}
		return diff.LatestPair(latestDir)
	}
	if len(args) != 2 {
		return "", "", fmt.Errorf("diff requires OLD.json NEW.json, or --latest DIR")
	}
	return args[0], args[1], nil
}

func diffExit(res diff.Result, exitCode bool, failOn string, failOnPriv bool) error {
	if failOnPriv && res.Summary.PrivilegedGained > 0 {
		return &ExitCodeError{Code: 2, Msg: fmt.Sprintf("fail-on-privileged: %d privileged gain(s)", res.Summary.PrivilegedGained)}
	}
	if failOn != "" {
		sev, ok := analyze.ParseSeverityThreshold(failOn)
		if !ok {
			return fmt.Errorf("invalid --fail-on %q", failOn)
		}
		var findings []analyze.Finding
		for _, c := range res.Changes {
			if c.Severity == "" {
				continue
			}
			cs, ok := analyze.ParseSeverityThreshold(c.Severity)
			if !ok {
				continue
			}
			findings = append(findings, analyze.Finding{Severity: cs})
		}
		if analyze.ExceedsSeverity(findings, sev) {
			return &ExitCodeError{Code: 2, Msg: fmt.Sprintf("fail-on %s: matching changes present", failOn)}
		}
	}
	if exitCode && res.HasChange {
		return &ExitCodeError{Code: 1, Msg: fmt.Sprintf("changes detected (%d)", res.Summary.Total)}
	}
	return nil
}

func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}
