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
		if _, err := os.Stat(opt.IdentityFile); err != nil {
			if os.IsNotExist(err) {
				return nil, fmt.Errorf("identity file not found: %q (pass --identity on scan or set TELEHOUND_IDENTITY)", opt.IdentityFile)
			}
			return nil, fmt.Errorf("identity file %q: %w", opt.IdentityFile, err)
		}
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
		if opt.ProfileName == "" {
			if _, err := os.Stat(dir); err != nil {
				if os.IsNotExist(err) {
					return nil, fmt.Errorf("tsh profile directory not found: %q; log in with tsh or pass --identity / TELEHOUND_IDENTITY", dir)
				}
				return nil, fmt.Errorf("tsh profile directory %q: %w", dir, err)
			}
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
		proxyHint := strings.TrimSpace(opt.ProxyAddr)
		if proxyHint == "" {
			proxyHint = strings.TrimSpace(opt.AuthServer)
		}
		if proxyHint != "" {
			return nil, fmt.Errorf("cannot reach Teleport at %s: %w; check --proxy / TELEHOUND_PROXY and network, or credentials via --identity / tsh profile", proxyHint, err)
		}
		return nil, fmt.Errorf("%w; provide cluster address via --proxy / TELEHOUND_PROXY or --auth-server / TELEHOUND_AUTH_SERVER, and credentials via tbot/tctl identity (TELEHOUND_IDENTITY) or tsh profile (TELEHOUND_PROFILE)", err)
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
