// Command gen-demo writes examples/demo.json (fictional acme-corp demo cluster).
//go:build ignore

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func main() {
	captured := time.Date(2025, 12, 28, 15, 30, 0, 0, time.UTC)
	expCarol := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	expVictor := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	botActiveExp := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	botExpired := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	tokExpired := time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)
	tokValid := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)

	s := snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta: snapshot.Meta{
			ClusterName:     "demo.telehound.local",
			ProxyAddr:       "teleport.demo.telehound.local:443",
			TeleportVersion: "17.5.4",
			CapturedAt:      captured,
			ToolVersion:     "telehound-dev",
		},
		Users: []snapshot.User{
			{Name: "admin-bot", Roles: []string{"developer"}, Bot: true, CreatedBy: "tbot"},
			{Name: "ci-bot-user", Roles: []string{"developer"}, Bot: true, CreatedBy: "tbot"},
			{Name: "deploy-bot", Roles: []string{"kube-viewer"}, Bot: true, CreatedBy: "tbot"},
			{Name: "scanner-bot", Roles: []string{"telehound-reader"}, Bot: true, CreatedBy: "tbot"},
			{Name: "alice", Roles: []string{"developer"}, Traits: map[string][]string{"logins": {"alice", "ubuntu"}, "email": {"alice@acme-corp.example"}, "team": {"eng"}}},
			{Name: "bob", Roles: []string{"sre", "access-requester"}, Traits: map[string][]string{"logins": {"bob", "root", "ubuntu"}, "email": {"bob@acme-corp.example"}, "team": {"sre"}}},
			{Name: "carol", Roles: []string{"contractor"}, Traits: map[string][]string{"logins": {"carol"}, "team": {"contractors"}}, Expires: &expCarol},
			{Name: "dave", Roles: []string{"developer", "kube-viewer"}, Traits: map[string][]string{"logins": {"dave", "ubuntu"}, "email": {"dave@acme-corp.example"}}},
			{Name: "eve", Roles: []string{"app-viewer"}, Traits: map[string][]string{"logins": {"eve"}, "email": {"eve@acme-corp.example"}}},
			{Name: "frank", Roles: []string{"db-admin"}, Traits: map[string][]string{"logins": {"frank"}, "email": {"frank@acme-corp.example"}}},
			{Name: "grace", Roles: []string{"auditor"}, Traits: map[string][]string{"logins": {"grace"}, "email": {"grace@acme-corp.example"}}},
			{Name: "heidi", Roles: []string{"windows-admin"}, Traits: map[string][]string{"logins": {"heidi"}, "email": {"heidi@acme-corp.example"}}},
			{Name: "ivan", Roles: []string{"wildcard-admin"}, Traits: map[string][]string{"logins": {"ivan"}, "email": {"ivan@acme-corp.example"}}},
			{Name: "judy", Roles: []string{"developer"}, Traits: map[string][]string{"logins": {"judy", "ubuntu"}, "email": {"judy@acme-corp.example"}, "team": {"platform"}}},
			{Name: "kevin", Roles: []string{"sre"}, Traits: map[string][]string{"logins": {"kevin", "ubuntu"}, "email": {"kevin@acme-corp.example"}}},
			{Name: "lisa", Roles: []string{"contractor"}, Traits: map[string][]string{"logins": {"lisa"}, "team": {"contractors"}}},
			{Name: "mike", Roles: []string{"app-viewer", "developer"}, Traits: map[string][]string{"logins": {"mike", "ubuntu"}, "email": {"mike@acme-corp.example"}}},
			{Name: "nina", Roles: []string{"telehound-reader"}, Traits: map[string][]string{"logins": {"nina"}, "email": {"nina@acme-corp.example"}}},
			{Name: "oscar", Roles: []string{"admin"}, Traits: map[string][]string{"logins": {"oscar", "ubuntu"}, "email": {"oscar@acme-corp.example"}}},
			{Name: "pat", Roles: []string{"developer"}, Traits: map[string][]string{"logins": {"pat", "ubuntu"}, "email": {"pat@acme-corp.example"}}},
			{Name: "quinn", Roles: []string{"kube-viewer"}, Traits: map[string][]string{"logins": {"quinn"}, "email": {"quinn@acme-corp.example"}}},
			{Name: "rachel", Roles: []string{"developer"}, Traits: map[string][]string{"logins": {"rachel", "ubuntu"}, "email": {"rachel@acme-corp.example"}}},
			{Name: "sam", Roles: []string{"sre"}, Traits: map[string][]string{"logins": {"sam", "root"}, "email": {"sam@acme-corp.example"}}},
			{Name: "tina", Roles: []string{"developer"}, Traits: map[string][]string{"logins": {"tina", "ubuntu"}, "email": {"tina@acme-corp.example"}}},
			{Name: "ursula", Roles: []string{"unused-role"}, Traits: map[string][]string{"logins": {"ursula"}}},
			{Name: "victor", Roles: []string{"contractor"}, Traits: map[string][]string{"logins": {"victor"}}, Expires: &expVictor},
			{Name: "wendy", Roles: []string{"developer"}, Traits: map[string][]string{"logins": {"wendy", "ubuntu"}, "email": {"wendy@acme-corp.example"}}},
			{Name: "orphan-user", Roles: nil, Traits: map[string][]string{"logins": {"orphan"}}},
			{Name: "xena", Roles: []string{"access-requester"}, Traits: map[string][]string{"logins": {"xena"}, "email": {"xena@acme-corp.example"}}},
			{Name: "yuri", Roles: []string{"developer"}, Traits: map[string][]string{"logins": {"yuri", "ubuntu"}, "email": {"yuri@acme-corp.example"}}},
		},
		Roles: []snapshot.Role{
			{
				Name: "access-requester", Version: "v7",
				Allow: snapshot.RoleConditions{
					Request:        snapshot.RequestConditions{Roles: []string{"sre", "developer"}},
					ReviewRequests: snapshot.ReviewConditions{Roles: []string{"sre", "developer"}},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "8h0m0s"},
			},
			{
				Name: "admin", Version: "v7",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"root", "ubuntu", "{{internal.logins}}"},
					NodeLabels: map[string][]string{"*": {"*"}},
					Rules: []snapshot.Rule{
						{Resources: []string{"role", "user", "token"}, Verbs: []string{"create", "update", "delete", "read", "list"}},
					},
					Impersonate: &snapshot.ImpersonateConditions{Users: []string{"*"}, Roles: []string{"*"}},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "12h0m0s"},
			},
			{
				Name: "auditor", Version: "v7",
				Allow: snapshot.RoleConditions{
					Rules: []snapshot.Rule{
						{Resources: []string{"event", "session", "user", "role"}, Verbs: []string{"list", "read"}},
					},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "4h0m0s"},
			},
			{
				Name: "contractor", Version: "v7",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"{{internal.logins}}"},
					NodeLabels: map[string][]string{"env": {"staging"}, "tier": {"^web$"}},
				},
				Deny: snapshot.RoleConditions{
					NodeLabels: map[string][]string{"env": {"prod"}},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "2h0m0s"},
			},
			{
				Name: "developer", Version: "v7",
				Allow: snapshot.RoleConditions{
					Logins:           []string{"{{internal.logins}}"},
					NodeLabels:       map[string][]string{"env": {"staging", "dev"}, "owner": {"{{external.team}}", "platform"}},
					KubernetesLabels: map[string][]string{"env": {"staging", "dev"}},
					KubernetesGroups: []string{"system:view"},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "8h0m0s", ForwardAgent: true},
			},
			{
				Name: "lonely-role", Version: "v7",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"nobody"},
					NodeLabels: map[string][]string{"env": {"isolated"}},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "1h0m0s"},
			},
			{
				Name: "sre", Version: "v7",
				Allow: snapshot.RoleConditions{
					Logins:           []string{"root", "ubuntu"},
					NodeLabels:       map[string][]string{"env": {"prod", "staging"}},
					KubernetesLabels: map[string][]string{"*": {"*"}},
					KubernetesGroups: []string{"system:masters"},
					DatabaseLabels:   map[string][]string{"env": {"prod", "staging"}},
					DatabaseUsers:    []string{"admin", "postgres"},
					DatabaseNames:    []string{"*"},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "12h0m0s"},
			},
			{
				Name: "telehound-reader", Version: "v7",
				Allow: snapshot.RoleConditions{
					Rules: []snapshot.Rule{
						{Resources: []string{"user", "role", "github", "node", "kube_cluster", "kube_server", "db", "db_server", "app", "app_server", "windows_desktop", "bot", "bot_instance", "cluster_auth_preference", "event"}, Verbs: []string{"list", "read"}},
					},
				},
				Deny: snapshot.RoleConditions{
					Rules: []snapshot.Rule{{Resources: []string{"*"}, Verbs: []string{"create", "update", "delete"}}},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "12h0m0s"},
			},
			{
				Name: "unused-role", Version: "v7",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"ghost"},
					NodeLabels: map[string][]string{"env": {"nonexistent"}},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "1h0m0s"},
			},
			{
				Name: "wildcard-admin", Version: "v7",
				Allow: snapshot.RoleConditions{
					Logins:           []string{"*"},
					NodeLabels:       map[string][]string{"*": {"*"}},
					KubernetesLabels: map[string][]string{"*": {"*"}},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "24h0m0s"},
			},
			{
				Name: "db-admin", Version: "v7",
				Allow: snapshot.RoleConditions{
					DatabaseLabels: map[string][]string{"engine": {"postgres", "mysql"}},
					DatabaseUsers:  []string{"*"},
					DatabaseNames:  []string{"*"},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "4h0m0s"},
			},
			{
				Name: "app-viewer", Version: "v7",
				Allow: snapshot.RoleConditions{
					AppLabels: map[string][]string{"env": {"prod", "staging"}},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "2h0m0s"},
			},
			{
				Name: "kube-viewer", Version: "v7",
				Allow: snapshot.RoleConditions{
					KubernetesLabels: map[string][]string{"env": {"staging", "dev"}},
					KubernetesGroups: []string{"system:view"},
					KubernetesUsers:  []string{"{{external.email}}"},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "4h0m0s"},
			},
			{
				Name: "windows-admin", Version: "v7",
				Allow: snapshot.RoleConditions{
					WindowsDesktopLabels: map[string][]string{"env": {"prod"}},
					WindowsDesktopLogins: []string{"Administrator", "{{internal.logins}}"},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "2h0m0s"},
			},
			{
				Name: "github-engineer", Version: "v7",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"{{external.logins}}"},
					NodeLabels: map[string][]string{"env": {"staging"}},
				},
				Options: snapshot.RoleOptions{MaxSessionTTL: "8h0m0s"},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "bastion-01", Hostname: "bastion-01.demo.telehound.local", Labels: map[string]string{"env": "prod", "tier": "bastion"}},
			{Kind: "node", Name: "prod-app-01", Hostname: "prod-app-01.demo.telehound.local", Labels: map[string]string{"env": "prod", "tier": "app"}},
			{Kind: "node", Name: "prod-app-02", Hostname: "prod-app-02.demo.telehound.local", Labels: map[string]string{"env": "prod", "tier": "app"}},
			{Kind: "node", Name: "prod-db-01", Hostname: "prod-db-01.demo.telehound.local", Labels: map[string]string{"env": "prod", "tier": "db"}},
			{Kind: "node", Name: "staging-web-01", Hostname: "staging-web-01.demo.telehound.local", Labels: map[string]string{"env": "staging", "tier": "web", "owner": "eng"}},
			{Kind: "node", Name: "staging-web-02", Hostname: "staging-web-02.demo.telehound.local", Labels: map[string]string{"env": "staging", "tier": "web", "owner": "platform"}},
			{Kind: "node", Name: "staging-api-01", Hostname: "staging-api-01.demo.telehound.local", Labels: map[string]string{"env": "staging", "tier": "api"}},
			{Kind: "node", Name: "dev-sandbox-01", Hostname: "dev-sandbox-01.demo.telehound.local", Labels: map[string]string{"env": "dev", "tier": "sandbox", "owner": "platform"}},
			{Kind: "node", Name: "dev-sandbox-02", Hostname: "dev-sandbox-02.demo.telehound.local", Labels: map[string]string{"env": "dev", "tier": "sandbox"}},
			{Kind: "node", Name: "staging-worker-01", Hostname: "staging-worker-01.demo.telehound.local", Labels: map[string]string{"env": "staging", "tier": "worker"}},
		},
		KubeClusters: []snapshot.Resource{
			{Kind: "kube_cluster", Name: "prod-gke", Labels: map[string]string{"env": "prod", "cloud": "gcp"}},
			{Kind: "kube_cluster", Name: "prod-eks", Labels: map[string]string{"env": "prod", "cloud": "aws"}},
			{Kind: "kube_cluster", Name: "staging-gke", Labels: map[string]string{"env": "staging", "cloud": "gcp"}},
			{Kind: "kube_cluster", Name: "dev-local", Labels: map[string]string{"env": "dev", "cloud": "local"}},
		},
		Databases: []snapshot.Resource{
			{Kind: "db", Name: "prod-postgres", Description: "Primary production PostgreSQL", Protocol: "postgres", URI: "prod-postgres.demo.telehound.local:5432", Labels: map[string]string{"env": "prod", "engine": "postgres"}},
			{Kind: "db", Name: "prod-mysql", Description: "Production MySQL analytics", Protocol: "mysql", URI: "prod-mysql.demo.telehound.local:3306", Labels: map[string]string{"env": "prod", "engine": "mysql"}},
			{Kind: "db", Name: "staging-postgres", Description: "Staging PostgreSQL", Protocol: "postgres", URI: "staging-postgres.demo.telehound.local:5432", Labels: map[string]string{"env": "staging", "engine": "postgres"}},
			{Kind: "db", Name: "dev-sqlite", Description: "Dev ephemeral SQLite proxy", Protocol: "sqlite", URI: "dev-sqlite.demo.telehound.local", Labels: map[string]string{"env": "dev", "engine": "sqlite"}},
		},
		Apps: []snapshot.Resource{
			{Kind: "app", Name: "grafana", Description: "Metrics dashboard", URI: "http://grafana.demo.telehound.local", Labels: map[string]string{"env": "prod", "app": "grafana"}},
			{Kind: "app", Name: "jenkins", Description: "CI controller", URI: "http://jenkins.demo.telehound.local", Labels: map[string]string{"env": "staging", "app": "jenkins"}},
			{Kind: "app", Name: "argocd", Description: "GitOps UI", URI: "https://argocd.demo.telehound.local", Labels: map[string]string{"env": "prod", "app": "argocd"}},
		},
		WindowsDesktops: []snapshot.Resource{
			{Kind: "windows_desktop", Name: "win-prod-dc-01", Hostname: "win-prod-dc-01.acme-corp.example", Labels: map[string]string{"env": "prod", "ou": "domain-controllers"}},
			{Kind: "windows_desktop", Name: "win-prod-rds-01", Hostname: "win-prod-rds-01.acme-corp.example", Labels: map[string]string{"env": "prod", "ou": "rds"}},
		},
		Bots: []snapshot.Bot{
			{Name: "ci-bot", Roles: []string{"developer"}, Status: "active", Expires: &botActiveExp},
			{Name: "expired-bot", Roles: []string{"developer"}, Status: "expired", Expires: &botExpired},
			{Name: "inactive-bot", Roles: []string{"kube-viewer"}, Status: "inactive", Expires: &botActiveExp},
		},
		Tokens: []snapshot.Token{
			{Name: "expired-join-token", Roles: []string{"Node"}, Expiry: &tokExpired, JoinMethod: "token"},
			{Name: "valid-node-token", Roles: []string{"Node"}, Expiry: &tokValid, JoinMethod: "token"},
		},
		GitHubConnectors: []snapshot.GitHubConnector{
			{
				Name: "acme-github",
				TeamsToRoles: []snapshot.TeamMapping{
					{Organization: "acme-corp", Team: "eng", Roles: []string{"developer"}},
					{Organization: "acme-corp", Team: "sre", Roles: []string{"sre"}},
					{Organization: "acme-corp", Team: "platform", Roles: []string{"github-engineer"}},
					{Organization: "acme-corp", Team: "security", Roles: []string{"auditor"}},
				},
			},
		},
	}
	s.Meta.CollectorIdentity = "scanner-bot"
	s.Activity = demoActivity(captured)

	outPath := filepath.Join("examples", "demo.json")
	if err := s.Save(outPath); err != nil {
		panic(err)
	}
	embedPath := filepath.Join("internal", "snapshot", "embed", "demo.json")
	data, _ := os.ReadFile(outPath)
	if err := os.WriteFile(embedPath, data, 0o644); err != nil {
		panic(err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]int{
		"users": len(s.Users), "roles": len(s.Roles), "nodes": len(s.Nodes),
		"kube_clusters": len(s.KubeClusters), "databases": len(s.Databases),
		"apps": len(s.Apps), "windows_desktops": len(s.WindowsDesktops),
		"bots": len(s.Bots), "tokens": len(s.Tokens),
		"activity_users": len(s.Activity.Users), "activity_resources": len(s.Activity.Resources),
	})
}

func ptrTime(t time.Time) *time.Time { return &t }

// demoActivity invents realistic usage for a subset of principals so dormant
// findings are visible without raw audit events.
func demoActivity(captured time.Time) *snapshot.Activity {
	from := captured.Add(-90 * 24 * time.Hour)
	act := &snapshot.Activity{
		Window: "90d", WindowDays: 90, From: from, To: captured, EffectiveFrom: from,
		EventsScanned: 1842, MaxEvents: 500000,
	}
	type ua struct {
		user string
		days int
		n    int
	}
	users := []ua{
		{"alice", 2, 48}, {"bob", 1, 120}, {"dave", 5, 22}, {"eve", 8, 15},
		{"frank", 3, 40}, {"heidi", 12, 9}, {"judy", 4, 18}, {"kevin", 6, 30},
		{"mike", 7, 14}, {"oscar", 2, 55}, {"rachel", 10, 11}, {"sam", 3, 44},
		{"tina", 14, 8}, {"wendy", 9, 12}, {"yuri", 4, 16}, {"ci-bot-user", 1, 200},
		{"deploy-bot", 2, 90}, {"admin-bot", 5, 35},
	}
	for _, u := range users {
		ls := captured.Add(-time.Duration(u.days) * 24 * time.Hour)
		act.Users = append(act.Users, snapshot.UserActivity{
			User: u.user, LastSeen: ptrTime(ls), LastLogin: ptrTime(ls), EventCount: u.n,
		})
	}
	// carol, lisa, victor, ursula, quinn, pat, nina, grace, xena, orphan-user: no activity → dormant

	res := []snapshot.ResourceActivity{
		{User: "alice", Kind: "node", Name: "staging-web-01", Hostname: "staging-web-01.demo.telehound.local", LastSeen: captured.Add(-2 * 24 * time.Hour), Count: 20, Logins: []string{"alice", "ubuntu"}},
		{User: "alice", Kind: "app", Name: "jenkins", LastSeen: captured.Add(-3 * 24 * time.Hour), Count: 8},
		{User: "bob", Kind: "node", Name: "prod-db-01", Hostname: "prod-db-01.demo.telehound.local", LastSeen: captured.Add(-1 * 24 * time.Hour), Count: 40, Logins: []string{"bob", "ubuntu"}},
		{User: "bob", Kind: "kube_cluster", Name: "prod-gke", LastSeen: captured.Add(-1 * 24 * time.Hour), Count: 35, Groups: []string{"system:masters"}},
		{User: "bob", Kind: "db", Name: "prod-postgres", LastSeen: captured.Add(-2 * 24 * time.Hour), Count: 12, Logins: []string{"admin"}},
		{User: "dave", Kind: "node", Name: "dev-sandbox-01", Hostname: "dev-sandbox-01.demo.telehound.local", LastSeen: captured.Add(-5 * 24 * time.Hour), Count: 10, Logins: []string{"dave"}},
		{User: "dave", Kind: "kube_cluster", Name: "dev-local", LastSeen: captured.Add(-6 * 24 * time.Hour), Count: 8, Groups: []string{"view"}},
		{User: "eve", Kind: "app", Name: "grafana", LastSeen: captured.Add(-8 * 24 * time.Hour), Count: 15},
		{User: "frank", Kind: "db", Name: "prod-postgres", LastSeen: captured.Add(-3 * 24 * time.Hour), Count: 25, Logins: []string{"admin"}},
		{User: "heidi", Kind: "windows_desktop", Name: "win-prod-rds-01", Hostname: "win-prod-rds-01.acme-corp.example", LastSeen: captured.Add(-12 * 24 * time.Hour), Count: 9, Logins: []string{"Administrator"}},
		{User: "judy", Kind: "node", Name: "staging-api-01", Hostname: "staging-api-01.demo.telehound.local", LastSeen: captured.Add(-4 * 24 * time.Hour), Count: 12, Logins: []string{"judy"}},
		{User: "kevin", Kind: "node", Name: "bastion-01", Hostname: "bastion-01.demo.telehound.local", LastSeen: captured.Add(-6 * 24 * time.Hour), Count: 18, Logins: []string{"kevin"}},
		{User: "mike", Kind: "app", Name: "argocd", LastSeen: captured.Add(-7 * 24 * time.Hour), Count: 6},
		{User: "oscar", Kind: "node", Name: "prod-app-01", Hostname: "prod-app-01.demo.telehound.local", LastSeen: captured.Add(-2 * 24 * time.Hour), Count: 22, Logins: []string{"ubuntu"}},
		{User: "rachel", Kind: "node", Name: "staging-web-02", Hostname: "staging-web-02.demo.telehound.local", LastSeen: captured.Add(-10 * 24 * time.Hour), Count: 7, Logins: []string{"rachel"}},
		{User: "sam", Kind: "node", Name: "prod-app-02", Hostname: "prod-app-02.demo.telehound.local", LastSeen: captured.Add(-3 * 24 * time.Hour), Count: 20, Logins: []string{"sam"}},
		{User: "tina", Kind: "node", Name: "dev-sandbox-02", Hostname: "dev-sandbox-02.demo.telehound.local", LastSeen: captured.Add(-14 * 24 * time.Hour), Count: 5, Logins: []string{"tina"}},
		{User: "wendy", Kind: "app", Name: "jenkins", LastSeen: captured.Add(-9 * 24 * time.Hour), Count: 8},
		{User: "yuri", Kind: "node", Name: "staging-worker-01", Hostname: "staging-worker-01.demo.telehound.local", LastSeen: captured.Add(-4 * 24 * time.Hour), Count: 9, Logins: []string{"yuri"}},
		{User: "ci-bot-user", Kind: "node", Name: "staging-web-01", Hostname: "staging-web-01.demo.telehound.local", LastSeen: captured.Add(-1 * 24 * time.Hour), Count: 120, Logins: []string{"ubuntu"}},
		{User: "deploy-bot", Kind: "kube_cluster", Name: "staging-gke", LastSeen: captured.Add(-2 * 24 * time.Hour), Count: 80, Groups: []string{"view"}},
		{User: "admin-bot", Kind: "node", Name: "prod-app-01", Hostname: "prod-app-01.demo.telehound.local", LastSeen: captured.Add(-5 * 24 * time.Hour), Count: 30, Logins: []string{"ubuntu"}},
	}
	act.Resources = res
	return act
}
