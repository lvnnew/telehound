package analyze

import (
	"strings"
	"testing"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestDangerousLoginUsesHostnameNotUUID(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users:   []snapshot.User{{Name: "alice", Roles: []string{"ssh"}, Traits: map[string][]string{"logins": {"root"}}}},
		Roles: []snapshot.Role{{
			Name: "ssh",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"root"},
				NodeLabels: map[string][]string{"*": {"*"}},
			},
		}},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "00000000-0000-4000-8000-000000000001", Hostname: "prod-node-01.example", Labels: map[string]string{"env": "prod"}},
			{Kind: "node", Name: "00000000-aaaa-4000-8000-000000000002", Hostname: "prod-node-02.example", Labels: map[string]string{"env": "prod"}},
		},
	}
	findings := FindRisks(snap, config.DefaultConfig().Risks, &rbac.Evaluator{Snap: snap})
	var found bool
	for _, f := range findings {
		if f.ID != RuleDangerousLogin {
			continue
		}
		found = true
		if strings.Contains(f.EvidenceSummary, "00000000") || strings.Contains(f.EvidenceSummary, "00000000") {
			t.Fatalf("evidence still has UUID: %s", f.EvidenceSummary)
		}
		if !strings.Contains(f.EvidenceSummary, "prod-node-01.example") {
			t.Fatalf("expected hostname in evidence: %s", f.EvidenceSummary)
		}
	}
	if !found {
		t.Fatal("expected dangerous-login finding")
	}
}

func TestShadowedRolesPresetTagOnlyOnPresetSubject(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users: []snapshot.User{
			{Name: "u1", Roles: []string{"access", "billing-db"}, Traits: map[string][]string{"logins": {"ubuntu"}, "db_users": {"ro"}}},
		},
		Roles: []snapshot.Role{
			{
				Name: "access",
				Allow: snapshot.RoleConditions{
					Logins:         []string{"{{internal.logins}}"},
					NodeLabels:     map[string][]string{"*": {"*"}},
					DatabaseLabels: map[string][]string{"*": {"*"}},
					DatabaseUsers:  []string{"{{internal.db_users}}"},
				},
			},
			{
				Name: "billing-db",
				Allow: snapshot.RoleConditions{
					DatabaseLabels: map[string][]string{"name": {"billing-db"}},
					DatabaseUsers:  []string{"ro"},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Hostname: "n1.example", Labels: map[string]string{"env": "prod"}},
		},
		Databases: []snapshot.Resource{
			{Kind: "db", Name: "billing-db", Labels: map[string]string{"name": "billing-db"}},
		},
	}
	findings := FindRisks(snap, config.DefaultConfig().Risks, &rbac.Evaluator{Snap: snap})
	var shadowed *Finding
	for i := range findings {
		if findings[i].ID == RuleShadowedRoles && findings[i].Role == "billing-db" {
			shadowed = &findings[i]
		}
	}
	if shadowed == nil {
		t.Fatal("expected shadowed-roles for billing-db")
	}
	if shadowed.HasTag(TagPreset) {
		t.Fatalf("custom shadowed role must not inherit covering preset tag: %+v", shadowed.Tags)
	}
}

func TestUnusedRoleSkipsRulesOnlyPresetsAndBots(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"editor", "auditor", "bot-ci-runner", "bad-labels", "access-requester"}},
		},
		Roles: []snapshot.Role{
			{Name: "editor", Allow: snapshot.RoleConditions{
				Rules: []snapshot.Rule{{Resources: []string{"role"}, Verbs: []string{"create", "update", "delete", "read"}}},
			}},
			{Name: "auditor", Allow: snapshot.RoleConditions{
				Rules: []snapshot.Rule{{Resources: []string{"event", "session"}, Verbs: []string{"list", "read"}}},
			}},
			{Name: "bot-ci-runner", Allow: snapshot.RoleConditions{
				Logins:     []string{"runner"},
				NodeLabels: map[string][]string{"nomatch": {"x"}},
			}},
			{Name: "access-requester", Allow: snapshot.RoleConditions{
				Request: snapshot.RequestConditions{Roles: []string{"access"}},
			}},
			{Name: "bad-labels", Allow: snapshot.RoleConditions{
				NodeLabels: map[string][]string{"nomatch": {"yes"}},
				Logins:     []string{"ubuntu"},
			}},
			{Name: "telehound-reader", Allow: snapshot.RoleConditions{
				Rules: []snapshot.Rule{{Resources: []string{"node", "app"}, Verbs: []string{"list", "read"}}},
			}},
		},
		Nodes: []snapshot.Resource{{Kind: "node", Name: "n1", Labels: map[string]string{"env": "prod"}}},
	}
	// assign telehound-reader
	snap.Users[0].Roles = append(snap.Users[0].Roles, "telehound-reader")

	findings := FindOrphans(snap, &rbac.Evaluator{Snap: snap})
	unused := map[string]Finding{}
	for _, f := range findings {
		if f.ID == RuleUnusedRole {
			unused[f.Role] = f
			if f.Fix == "" {
				t.Fatalf("unused-role %s missing Fix", f.Role)
			}
		}
	}
	for _, role := range []string{"editor", "auditor", "bot-ci-runner", "access-requester", "telehound-reader"} {
		if _, ok := unused[role]; ok {
			t.Fatalf("%s must not be unused-role", role)
		}
	}
	got, ok := unused["bad-labels"]
	if !ok {
		t.Fatal("bad-labels with non-matching selectors should be unused-role")
	}
	if !strings.Contains(got.EvidenceSummary, "no nodes match") || !strings.Contains(got.EvidenceSummary, "nomatch=yes") {
		t.Fatalf("unused-role evidence should show selector, got %q", got.EvidenceSummary)
	}
}

func TestRankBroadestRolesSkipsListReadOnly(t *testing.T) {
	snap := snapshot.ScaleCluster()
	ev := &rbac.Evaluator{Snap: snap}
	// Inject telehound-reader style inventory role that matches everything via labels.
	snap.Roles = append(snap.Roles, snapshot.Role{
		Name: "telehound-reader",
		Allow: snapshot.RoleConditions{
			NodeLabels:           map[string][]string{"*": {"*"}},
			AppLabels:            map[string][]string{"*": {"*"}},
			KubernetesLabels:     map[string][]string{"*": {"*"}},
			DatabaseLabels:       map[string][]string{"*": {"*"}},
			WindowsDesktopLabels: map[string][]string{"*": {"*"}},
			Rules: []snapshot.Rule{{
				Resources: []string{"node", "app", "db", "kube_cluster", "windows_desktop", "user", "role"},
				Verbs:     []string{"list", "read"},
			}},
		},
	})
	snap.Users = append(snap.Users, snapshot.User{Name: "reader", Roles: []string{"telehound-reader"}})
	grants := ev.AccessMatrix()
	ranked := RankBroadestRoles(snap, grants)
	for _, r := range ranked {
		if r.Role == "telehound-reader" {
			t.Fatalf("list/read-only telehound-reader must not rank in broadest roles: %+v", r)
		}
	}
	if len(ranked) == 0 {
		t.Fatal("expected interactive roles in ranking")
	}
}

func TestDangerousLoginCollapsedByRoleLogin(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users: []snapshot.User{
			{Name: "a", Roles: []string{"access"}, Traits: map[string][]string{"logins": {"root"}}},
			{Name: "b", Roles: []string{"access"}, Traits: map[string][]string{"logins": {"root"}}},
			{Name: "c", Roles: []string{"access"}, Traits: map[string][]string{"logins": {"root"}}},
			{Name: "d", Roles: []string{"access"}, Traits: map[string][]string{"logins": {"root"}}},
		},
		Roles: []snapshot.Role{{
			Name: "access",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"{{internal.logins}}"},
				NodeLabels: map[string][]string{"*": {"*"}},
			},
		}},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "uuid-1", Hostname: "n1.example", Labels: map[string]string{"x": "y"}},
			{Kind: "node", Name: "uuid-2", Hostname: "n2.example", Labels: map[string]string{"x": "y"}},
		},
	}
	findings := FindRisks(snap, config.DefaultConfig().Risks, &rbac.Evaluator{Snap: snap})
	var dl []Finding
	for _, f := range findings {
		if f.ID == RuleDangerousLogin {
			dl = append(dl, f)
		}
	}
	if len(dl) != 1 {
		t.Fatalf("want 1 collapsed dangerous-login, got %d", len(dl))
	}
	if dl[0].Count != 4 {
		t.Fatalf("count=%d want 4 users", dl[0].Count)
	}
	if !strings.Contains(dl[0].EvidenceSummary, "for 4 users") {
		t.Fatalf("evidence %q", dl[0].EvidenceSummary)
	}
	if !strings.Contains(dl[0].EvidenceSummary, "+1") {
		t.Fatalf("expected +N users truncation: %q", dl[0].EvidenceSummary)
	}
}
