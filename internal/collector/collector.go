package collector

import (
	"context"
	"fmt"
	"sort"
	"time"

	apiclient "github.com/gravitational/teleport/api/client"
	"github.com/gravitational/teleport/api/defaults"
	machineidv1 "github.com/gravitational/teleport/api/gen/proto/go/teleport/machineid/v1"
	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/lvnnew/telehound/internal/snapshot"
)

// Collector gathers Teleport cluster state into a snapshot.
type Collector struct {
	Client      *apiclient.Client
	ToolVersion string
}

// Collect builds a snapshot of the Teleport cluster accessible to the client.
func (c *Collector) Collect(ctx context.Context) (*snapshot.Snapshot, error) {
	if c.Client == nil {
		return nil, fmt.Errorf("collector: client is nil")
	}

	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta: snapshot.Meta{
			CapturedAt:  time.Now().UTC(),
			ToolVersion: c.ToolVersion,
		},
	}

	steps := []struct {
		name string
		fn   func() error
	}{
		{"ping", func() error {
			resp, err := c.Client.Ping(ctx)
			if err != nil {
				return err
			}
			if resp.ClusterName != "" {
				snap.Meta.ClusterName = resp.ClusterName
			}
			if resp.ServerVersion != "" {
				snap.Meta.TeleportVersion = resp.ServerVersion
			}
			if resp.ProxyPublicAddr != "" {
				snap.Meta.ProxyAddr = resp.ProxyPublicAddr
			}
			if cur, err := c.Client.GetCurrentUser(ctx); err == nil && cur != nil {
				snap.Meta.CollectorIdentity = cur.GetName()
			}
			return nil
		}},
		{"users", func() error {
			users, err := c.Client.GetUsers(ctx, false)
			if err != nil {
				return err
			}
			for _, u := range users {
				snap.Users = append(snap.Users, convertUser(u))
			}
			sort.Slice(snap.Users, func(i, j int) bool { return snap.Users[i].Name < snap.Users[j].Name })
			return nil
		}},
		{"roles", func() error {
			roles, err := c.Client.GetRoles(ctx)
			if err != nil {
				return err
			}
			for _, r := range roles {
				snap.Roles = append(snap.Roles, convertRole(r))
			}
			sort.Slice(snap.Roles, func(i, j int) bool { return snap.Roles[i].Name < snap.Roles[j].Name })
			return nil
		}},
		{"nodes", func() error {
			nodes, err := c.Client.GetNodes(ctx, defaults.Namespace)
			if err != nil {
				return err
			}
			for _, n := range nodes {
				snap.Nodes = append(snap.Nodes, convertNode(n))
			}
			sort.Slice(snap.Nodes, func(i, j int) bool { return snap.Nodes[i].Name < snap.Nodes[j].Name })
			return nil
		}},
		{"kube_clusters", func() error {
			servers, err := c.Client.GetKubernetesServers(ctx)
			if err != nil {
				return err
			}
			seen := make(map[string]struct{})
			for _, srv := range servers {
				cluster := srv.GetCluster()
				if cluster == nil {
					continue
				}
				name := cluster.GetName()
				key := kubeClusterKey(name, cluster.GetStaticLabels())
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
				snap.KubeClusters = append(snap.KubeClusters, convertKubeCluster(name, cluster.GetStaticLabels()))
			}
			sort.Slice(snap.KubeClusters, func(i, j int) bool { return snap.KubeClusters[i].Name < snap.KubeClusters[j].Name })
			return nil
		}},
		{"databases", func() error {
			servers, err := c.Client.GetDatabaseServers(ctx, defaults.Namespace)
			if err != nil {
				return err
			}
			seen := make(map[string]struct{})
			for _, srv := range servers {
				db := srv.GetDatabase()
				if db == nil {
					continue
				}
				if _, ok := seen[db.GetName()]; ok {
					continue
				}
				seen[db.GetName()] = struct{}{}
				snap.Databases = append(snap.Databases, convertDatabase(db))
			}
			sort.Slice(snap.Databases, func(i, j int) bool { return snap.Databases[i].Name < snap.Databases[j].Name })
			return nil
		}},
		{"apps", func() error {
			servers, err := c.Client.GetApplicationServers(ctx, defaults.Namespace)
			if err != nil {
				return err
			}
			seen := make(map[string]struct{})
			for _, srv := range servers {
				app := srv.GetApp()
				if app == nil {
					continue
				}
				if _, ok := seen[app.GetName()]; ok {
					continue
				}
				seen[app.GetName()] = struct{}{}
				snap.Apps = append(snap.Apps, convertApp(app))
			}
			sort.Slice(snap.Apps, func(i, j int) bool { return snap.Apps[i].Name < snap.Apps[j].Name })
			return nil
		}},
		{"windows_desktops", func() error {
			desktops, err := c.Client.GetWindowsDesktops(ctx, types.WindowsDesktopFilter{})
			if err != nil {
				return err
			}
			for _, d := range desktops {
				snap.WindowsDesktops = append(snap.WindowsDesktops, convertWindowsDesktop(d))
			}
			sort.Slice(snap.WindowsDesktops, func(i, j int) bool {
				return snap.WindowsDesktops[i].Name < snap.WindowsDesktops[j].Name
			})
			return nil
		}},
		{"github_connectors", func() error {
			connectors, err := c.Client.GetGithubConnectors(ctx, false)
			if err != nil {
				return err
			}
			for _, conn := range connectors {
				snap.GitHubConnectors = append(snap.GitHubConnectors, convertGitHubConnector(conn))
			}
			sort.Slice(snap.GitHubConnectors, func(i, j int) bool {
				return snap.GitHubConnectors[i].Name < snap.GitHubConnectors[j].Name
			})
			return nil
		}},
		{"bots", func() error {
			return c.collectBots(ctx, &snap.Bots)
		}},
		{"tokens", func() error {
			tokens, err := c.Client.GetTokens(ctx)
			if err != nil {
				return err
			}
			for _, tok := range tokens {
				snap.Tokens = append(snap.Tokens, convertToken(tok))
			}
			sort.Slice(snap.Tokens, func(i, j int) bool { return snap.Tokens[i].Name < snap.Tokens[j].Name })
			return nil
		}},
		{"locks", func() error {
			// inForceOnly=false: keep expired locks in inventory; grant marking
			// still uses Lock.InForce so only active locks annotate access.
			locks, err := c.Client.GetLocks(ctx, false)
			if err != nil {
				return err
			}
			for _, l := range locks {
				snap.Locks = append(snap.Locks, convertLock(l))
			}
			sort.Slice(snap.Locks, func(i, j int) bool { return snap.Locks[i].Name < snap.Locks[j].Name })
			return nil
		}},
	}

	for _, step := range steps {
		if err := collectStep(&snap.Warnings, step.name, step.fn); err != nil {
			return nil, err
		}
	}

	if err := snap.Validate(); err != nil {
		return nil, err
	}
	return snap, nil
}

func (c *Collector) collectBots(ctx context.Context, out *[]snapshot.Bot) error {
	botSvc := c.Client.BotServiceClient()
	var pageToken string
	for {
		resp, err := botSvc.ListBots(ctx, &machineidv1.ListBotsRequest{
			PageSize:  100,
			PageToken: pageToken,
		})
		if err != nil {
			return err
		}
		for _, b := range resp.GetBots() {
			if b == nil {
				continue
			}
			*out = append(*out, convertBot(b))
		}
		pageToken = resp.GetNextPageToken()
		if pageToken == "" {
			break
		}
	}
	sort.Slice(*out, func(i, j int) bool { return (*out)[i].Name < (*out)[j].Name })
	return nil
}

func collectStep(warnings *[]string, step string, fn func() error) error {
	if err := fn(); err != nil {
		if isSoftCollectError(err) {
			*warnings = append(*warnings, softCollectWarning(step, err))
			return nil
		}
		return fmt.Errorf("%s: %w", step, err)
	}
	return nil
}

func softCollectWarning(step string, err error) string {
	msg := trace.UserMessage(err)
	if isPermissionDenied(err) {
		resource := collectStepResource(step)
		return fmt.Sprintf("missing permission to list %s; add list/read on %s to role telehound-reader (see deploy/telehound-reader.yaml): %s", step, resource, msg)
	}
	return fmt.Sprintf("%s: %s", step, msg)
}

func isPermissionDenied(err error) bool {
	if trace.IsAccessDenied(err) {
		return true
	}
	if st, ok := status.FromError(trace.Unwrap(err)); ok && st.Code() == codes.PermissionDenied {
		return true
	}
	return false
}

func collectStepResource(step string) string {
	switch step {
	case "users":
		return "user"
	case "roles":
		return "role"
	case "nodes":
		return "node"
	case "kube_clusters":
		return "kube_server"
	case "databases":
		return "database"
	case "apps":
		return "app"
	case "windows_desktops":
		return "windows_desktop"
	case "github_connectors":
		return "github_connector"
	case "bots":
		return "bot"
	case "tokens":
		return "token"
	case "locks":
		return "lock"
	default:
		return step
	}
}

func isSoftCollectError(err error) bool {
	if err == nil {
		return false
	}
	if trace.IsAccessDenied(err) || trace.IsNotFound(err) || trace.IsNotImplemented(err) {
		return true
	}
	if st, ok := status.FromError(trace.Unwrap(err)); ok {
		switch st.Code() {
		case codes.PermissionDenied, codes.NotFound, codes.Unimplemented:
			return true
		}
	}
	return false
}

func kubeClusterKey(name string, labels map[string]string) string {
	key := name + "|"
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		key += k + "=" + labels[k] + ";"
	}
	return key
}
