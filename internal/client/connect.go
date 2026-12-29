package client

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gravitational/teleport/api/client"
)

// Options configures how telehound connects to a Teleport cluster.
type Options struct {
	IdentityFile string // tbot / tctl identity
	ProfileDir   string // tsh profile dir, default ~/.tsh
	ProfileName  string // tsh profile name, default current
	ProxyAddr    string // --proxy / TELEHOUND_PROXY
	AuthServer   string // --auth-server / TELEHOUND_AUTH_SERVER
	Insecure     bool
}

// Connect establishes an authenticated Teleport API client.
// Auth precedence: identity file if set, otherwise tsh profile.
func Connect(ctx context.Context, opt Options) (*client.Client, error) {
	applyEnv(&opt)

	var creds client.Credentials
	switch {
	case opt.IdentityFile != "":
		creds = client.LoadIdentityFile(opt.IdentityFile)
	default:
		dir := opt.ProfileDir
		if dir == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, fmt.Errorf("profile directory: %w", err)
			}
			dir = filepath.Join(home, ".tsh")
		}
		creds = client.LoadProfile(dir, opt.ProfileName)
	}

	cfg := client.Config{
		Credentials:              []client.Credentials{creds},
		InsecureAddressDiscovery: opt.Insecure,
	}

	addrs := addrsFromOptions(opt)
	if len(addrs) > 0 {
		cfg.Addrs = addrs
	}

	clt, err := client.New(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w; provide credentials via tbot/tctl identity file (TELEHOUND_IDENTITY) or tsh profile (TELEHOUND_PROFILE), and cluster address via --proxy / TELEHOUND_PROXY or --auth-server / TELEHOUND_AUTH_SERVER", err)
	}
	return clt, nil
}

func applyEnv(opt *Options) {
	if opt.IdentityFile == "" {
		opt.IdentityFile = os.Getenv("TELEHOUND_IDENTITY")
	}
	if opt.ProxyAddr == "" {
		opt.ProxyAddr = os.Getenv("TELEHOUND_PROXY")
	}
	if opt.AuthServer == "" {
		opt.AuthServer = os.Getenv("TELEHOUND_AUTH_SERVER")
	}
	if opt.ProfileName == "" {
		opt.ProfileName = os.Getenv("TELEHOUND_PROFILE")
	}
	if opt.ProfileDir == "" {
		if dir := os.Getenv("TELEHOUND_PROFILE_DIR"); dir != "" {
			opt.ProfileDir = dir
		}
	}
}

func addrsFromOptions(opt Options) []string {
	var addrs []string
	for _, addr := range []string{opt.ProxyAddr, opt.AuthServer} {
		addr = strings.TrimSpace(addr)
		if addr != "" {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}
