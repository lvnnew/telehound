package analyze

import (
	"testing"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func riskTestSnap() *snapshot.Snapshot {
	return &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta: snapshot.Meta{
			ClusterName: "test",
		},
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"ssh-root"}, Traits: map[string][]string{"logins": {"root"}}},
			{Name: "bob", Roles: []string{"kube-admin"}},
		},
		Roles: []snapshot.Role{
			{
				Name: "ssh-root",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"{{internal.logins}}"},
					NodeLabels: map[string][]string{"env": {"prod"}},
				},
			},
			{
				Name: "kube-admin",
				Allow: snapshot.RoleConditions{
					KubernetesLabels: map[string][]string{"*": {"*"}},
					KubernetesGroups: []string{"system:masters"},
				},
			},
			{
				Name: "editor",
				Allow: snapshot.RoleConditions{
					Rules: []snapshot.Rule{
						{Resources: []string{"role"}, Verbs: []string{"create", "read"}},
					},
				},
			},
			{
				Name: "approver",
				Allow: snapshot.RoleConditions{
					Request: snapshot.RequestConditions{
						Roles: []string{"access", "editor"},
					},
					ReviewRequests: snapshot.ReviewConditions{
						Roles: []string{"editor"},
					},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "prod-1", Labels: map[string]string{"env": "prod"}},
		},
		KubeClusters: []snapshot.Resource{
			{Kind: "kube_cluster", Name: "main", Labels: map[string]string{"region": "us"}},
		},
	}
}

func TestFindRisksDangerousLogin(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	cfg := config.DefaultConfig().Risks
	// Exclude wildcard '*' so only root is dangerous for this test.
	cfg.DangerousLogins = []string{"root"}

	findings := FindRisks(snap, cfg, ev)
	var found bool
	for _, f := range findings {
		if f.ID == RuleDangerousLogin && f.User == "alice" {
			found = true
			if f.Role != "ssh-root" {
				t.Fatalf("role %q", f.Role)
			}
		}
	}
	if !found {
		t.Fatalf("findings %v", findings)
	}
}

func TestFindRisksSystemMasters(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	findings := FindRisks(snap, config.RiskConfig{}, ev)
	var found bool
	for _, f := range findings {
		if f.ID == RuleSystemMasters && f.Role == "kube-admin" {
			found = true
		}
	}
	if !found {
		t.Fatalf("findings %v", findings)
	}
}

func TestFindRisksPrivEscalation(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	findings := FindRisks(snap, config.RiskConfig{}, ev)
	var found bool
	for _, f := range findings {
		if f.ID == RulePrivEscalation && f.Role == "editor" {
			found = true
		}
	}
	if !found {
		t.Fatalf("findings %v", findings)
	}
}

func TestFindRisksSelfApproval(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	findings := FindRisks(snap, config.RiskConfig{}, ev)
	var found bool
	for _, f := range findings {
		if f.ID == RuleSelfApproval && f.Role == "approver" {
			found = true
			if f.Evidence["roles"] != "editor" {
				t.Fatalf("evidence %v", f.Evidence)
			}
		}
	}
	if !found {
		t.Fatalf("findings %v", findings)
	}
}

func TestFindRisksIgnore(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	cfg := config.DefaultConfig().Risks
	cfg.DangerousLogins = []string{"root"}
	cfg.Ignore = []config.IgnoreRule{
		{ID: RuleDangerousLogin, User: "alice"},
	}

	findings := FindRisks(snap, cfg, ev)
	for _, f := range findings {
		if f.ID == RuleDangerousLogin && f.User == "alice" {
			t.Fatalf("expected ignore, got %v", f)
		}
	}
}

func TestFindRisksDisabledRule(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	cfg := config.RiskConfig{DisabledRules: []string{RuleSelfApproval}}

	findings := FindRisks(snap, cfg, ev)
	for _, f := range findings {
		if f.ID == RuleSelfApproval {
			t.Fatal("self-approval should be disabled")
		}
	}
}
