package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	thclient "github.com/lvnnew/telehound/internal/client"
	"github.com/lvnnew/telehound/internal/collector"
	"github.com/lvnnew/telehound/internal/diff"
	"github.com/lvnnew/telehound/internal/output"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
	"github.com/lvnnew/telehound/internal/version"
)

func newScanCmd() *cobra.Command {
	var (
		identity        string
		profile         string
		profileDir      string
		proxy           string
		authServer      string
		insecure        bool
		outPath         string
		snapshotDir     string
		keep            int
		activity        string
		maxEvents       int
		activityTimeout string
		doDiff          bool
		notifyChannels  string
		notifyOn        string
		notifyEmpty     bool
		notifyDryRun    bool
		exitCode        bool
		failOnPriv      bool
		privilegedOnly  bool
		summary         bool
	)

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Connect to a live Teleport cluster and write a snapshot",
		Example: `  telehound scan --identity ./identity.pem --out snapshot.json
  telehound scan --snapshot-dir ./snapshots --keep 14
  telehound scan --snapshot-dir ./snapshots --keep 14 --diff --notify slack --notify-on privileged`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if doDiff && snapshotDir == "" {
				return fmt.Errorf("--diff requires --snapshot-dir")
			}
			if (notifyChannels != "" || notifyDryRun) && !doDiff {
				return fmt.Errorf("--notify requires --diff (with --snapshot-dir)")
			}
			if snapshotDir != "" && cmd.Flags().Changed("out") {
				return fmt.Errorf("--snapshot-dir cannot be combined with --out/-o")
			}
			if outPath == "" {
				outPath = "snapshot.json"
			}
			if err := validateNotifyEarly(notifyChannels, notifyOn, notifyDryRun); err != nil {
				return err
			}
			if identity != "" {
				if _, err := os.Stat(identity); err != nil {
					if os.IsNotExist(err) {
						return fmt.Errorf("identity file not found: %q", identity)
					}
					return fmt.Errorf("identity file %q: %w", identity, err)
				}
			}
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			// TELEHOUND_IDENTITY / TELEHOUND_PROXY honored via client.applyEnv when flags empty.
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
			snap, err := c.Collect(ctx)
			if err != nil {
				return err
			}
			if activity != "" {
				win, norm, err := snapshot.ParseWindow(activity)
				if err != nil {
					return err
				}
				budget, err := parseActivityTimeout(activityTimeout)
				if err != nil {
					return err
				}
				if err := c.CollectActivity(ctx, snap, collector.ActivityOptions{
					Window:     win,
					WindowStr:  norm,
					MaxEvents:  maxEvents,
					TimeBudget: budget,
					Progress:   os.Stdout,
				}); err != nil {
					return err
				}
			}
			// Record unevaluable *_labels_expression warnings on the snapshot
			// (one per role/side/kind) so scan JSON/HTML surfaces hidden access.
			{
				ev := &rbac.Evaluator{Snap: snap}
				ev.ProbeExpressionWarnings()
				mergeEvalWarnings(snap, ev)
			}
			if snapshotDir != "" {
				if err := snap.Validate(); err != nil {
					return err
				}
				data, err := json.MarshalIndent(snap, "", "  ")
				if err != nil {
					return err
				}
				path, pruned, err := diff.WriteTimestamped(snapshotDir, data, keep)
				if err != nil {
					return fmt.Errorf("write snapshot dir: %w", err)
				}
				if flagVerbose {
					_, _ = fmt.Fprintf(os.Stdout, "wrote snapshot to %s (%s, %s)", path,
						output.Plural(len(snap.Users), "user", "users"), output.Plural(len(snap.Roles), "role", "roles"))
					if pruned > 0 {
						_, _ = fmt.Fprintf(os.Stdout, "; pruned %d old snapshot(s)", pruned)
					}
					_, _ = fmt.Fprintln(os.Stdout)
				} else {
					_, _ = fmt.Fprintf(os.Stdout, "wrote %s\n", path)
				}
				if !doDiff {
					return nil
				}
				prev, err := diff.PreviousSnapshot(snapshotDir, path)
				if err != nil {
					return err
				}
				if prev == "" {
					_, _ = fmt.Fprintln(os.Stdout, "baseline snapshot stored; no previous snapshot to diff")
					return nil
				}
				return runDiffCompare(ctx, prev, path, diffRunFlags{
					summary:        summary,
					privilegedOnly: privilegedOnly,
					exitCode:       exitCode,
					failOnPriv:     failOnPriv,
					notifyChannels: notifyChannels,
					notifyOn:       notifyOn,
					notifyEmpty:    notifyEmpty,
					notifyDryRun:   notifyDryRun,
				})
			}
			if err := snap.Save(outPath); err != nil {
				return fmt.Errorf("write snapshot: %w", err)
			}
			if flagVerbose {
				_, _ = fmt.Fprintf(os.Stdout, "wrote snapshot to %s (%s, %s)\n", outPath,
					output.Plural(len(snap.Users), "user", "users"), output.Plural(len(snap.Roles), "role", "roles"))
			} else {
				_, _ = fmt.Fprintf(os.Stdout, "wrote %s\n", outPath)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&identity, "identity", "", "tbot/tctl identity file (env: TELEHOUND_IDENTITY)")
	cmd.Flags().StringVar(&profile, "profile", "", "tsh profile name")
	cmd.Flags().StringVar(&profileDir, "profile-dir", "", "tsh profile directory")
	cmd.Flags().StringVar(&proxy, "proxy", "", "Teleport proxy address (env: TELEHOUND_PROXY)")
	cmd.Flags().StringVar(&authServer, "auth-server", "", "Teleport auth server address")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "skip TLS verification for proxy discovery")
	cmd.Flags().StringVarP(&outPath, "out", "o", "snapshot.json", "output snapshot JSON path")
	cmd.Flags().StringVar(&snapshotDir, "snapshot-dir", "", "write a timestamped telehound-YYYYMMDD-HHMMSS.json into DIR")
	cmd.Flags().IntVar(&keep, "keep", 0, "with --snapshot-dir, keep only N newest managed snapshots (prune older)")
	cmd.Flags().BoolVar(&doDiff, "diff", false, "with --snapshot-dir, diff against the previous snapshot (baseline = store only)")
	cmd.Flags().StringVar(&notifyChannels, "notify", "", "with --diff, notify channels: telegram,slack,webhook")
	cmd.Flags().StringVar(&notifyOn, "notify-on", "all", "when to notify: all|privileged|<severity>")
	cmd.Flags().BoolVar(&notifyEmpty, "notify-empty", false, "notify even when the diff is empty")
	cmd.Flags().BoolVar(&notifyDryRun, "dry-run", false, "print notification instead of sending")
	cmd.Flags().BoolVar(&exitCode, "exit-code", false, "with --diff, exit 1 when changes are present")
	cmd.Flags().BoolVar(&failOnPriv, "fail-on-privileged", false, "with --diff, exit 2 on privileged gains")
	cmd.Flags().BoolVar(&privilegedOnly, "privileged-only", false, "with --diff, only privileged gains")
	cmd.Flags().BoolVar(&summary, "summary", false, "with --diff, headline counts only")
	cmd.Flags().StringVar(&activity, "activity", "", "collect audit-log activity aggregates for window (e.g. 90d, 30d, 12w, 720h); opt-in")
	cmd.Flags().IntVar(&maxEvents, "max-events", 500000, "cap audit events scanned with --activity (marks partial when hit)")
	cmd.Flags().StringVar(&activityTimeout, "activity-timeout", "2m", "wall-clock budget for --activity SearchEvents (e.g. 2m, 90s); marks partial on exceed")

	return cmd
}
