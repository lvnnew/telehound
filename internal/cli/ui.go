package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	thclient "github.com/lvnnew/telehound/internal/client"
	"github.com/lvnnew/telehound/internal/collector"
	"github.com/lvnnew/telehound/internal/snapshot"
	"github.com/lvnnew/telehound/internal/tui"
	"github.com/lvnnew/telehound/internal/version"
)

func newUICmd() *cobra.Command {
	var (
		identity   string
		profile    string
		profileDir string
		proxy      string
		authServer string
		insecure   bool
	)

	cmd := &cobra.Command{
		Use:   "ui",
		Short: "Interactive TUI to explore users, resources, and findings",
		Long: `Browse cluster access in a k9s-style terminal UI.

Requires an interactive terminal (TTY). For scripted output use report, who-can, or demo without --ui.`,
		Example: `  telehound ui --snapshot examples/demo.json
  telehound demo --ui
  telehound ui --identity ./identity.pem --proxy teleport.example.com:443`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !term.IsTerminal(int(os.Stdin.Fd())) {
				return fmt.Errorf("telehound ui requires an interactive terminal (stdin is not a TTY)\n\nTry: telehound demo --ui   or generate a report:\n  telehound report --snapshot examples/demo.json --html report.html")
			}

			snap, err := loadSnapshotForUI(cmd.Context(), identity, profile, profileDir, proxy, authServer, insecure)
			if err != nil {
				return err
			}
			cfg, err := loadRiskConfig()
			if err != nil {
				return err
			}
			return tui.Run(snap, cfg)
		},
	}

	cmd.Flags().StringVar(&identity, "identity", "", "tbot/tctl identity file (env: TELEHOUND_IDENTITY)")
	cmd.Flags().StringVar(&profile, "profile", "", "tsh profile name")
	cmd.Flags().StringVar(&profileDir, "profile-dir", "", "tsh profile directory")
	cmd.Flags().StringVar(&proxy, "proxy", "", "Teleport proxy address")
	cmd.Flags().StringVar(&authServer, "auth-server", "", "Teleport auth server address")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "skip TLS verification for proxy discovery")

	return cmd
}

func loadSnapshotForUI(ctx context.Context, identity, profile, profileDir, proxy, authServer string, insecure bool) (*snapshot.Snapshot, error) {
	snap, err := loadSnapshot(false)
	if err != nil {
		return nil, err
	}
	if snap != nil {
		return snap, nil
	}
	if identity == "" {
		identity = os.Getenv("TELEHOUND_IDENTITY")
	}
	if identity == "" && profile == "" {
		return nil, fmt.Errorf("no snapshot provided; pass --snapshot/-s, set TELEHOUND_SNAPSHOT, or provide --identity/--profile to collect live")
	}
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
		return nil, err
	}
	defer func() { _ = clt.Close() }()

	c := collector.Collector{Client: clt, ToolVersion: version.String()}
	return c.Collect(ctx)
}
