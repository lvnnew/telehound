package rbac

import (
	"testing"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func testSnapshot() *snapshot.Snapshot {
	return &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"access", "deny-root"}, Traits: map[string][]string{"logins": {"ubuntu", "root"}}},
			{Name: "bob", Roles: []string{"kube-admin"}, Traits: map[string][]string{}},
			{Name: "carol", Roles: []string{"app-only"}, Traits: map[string][]string{}},
		},
		Roles: []snapshot.Role{
			{
				Name: "access",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"{{internal.logins}}", "deploy"},
					NodeLabels: map[string][]string{"env": {"prod"}},
				},
			},
			{
				Name: "deny-root",
				Deny: snapshot.RoleConditions{
					Logins: []string{"root"},
				},
			},
			{
				Name: "deny-prod-and-root",
				Deny: snapshot.RoleConditions{
					Logins:     []string{"root"},
					NodeLabels: map[string][]string{"env": {"prod"}},
				},
			},
			{
				Name: "kube-admin",
				Allow: snapshot.RoleConditions{
					KubernetesLabels: map[string][]string{"*": {"*"}},
					KubernetesGroups: []string{"system:masters"},
					KubernetesUsers:  []string{"admin"},
				},
			},
			{
				Name: "block-prod",
				Deny: snapshot.RoleConditions{
					NodeLabels: map[string][]string{"env": {"^prod$"}},
				},
			},
			{
				Name: "app-only",
				Allow: snapshot.RoleConditions{
					AppLabels: map[string][]string{"app": {"web"}},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "prod-1", Labels: map[string]string{"env": "prod"}},
			{Kind: "node", Name: "dev-1", Labels: map[string]string{"env": "dev"}},
		},
		KubeClusters: []snapshot.Resource{
			{Kind: "kube_cluster", Name: "main", Labels: map[string]string{"region": "us"}},
		},
		Apps: []snapshot.Resource{
			{Kind: "app", Name: "dashboard", Labels: map[string]string{"app": "web"}},
		},
	}
}

func TestEvaluatorDenyLabelsPlusLoginsOR(t *testing.T) {
	// Teleport OR semantics: deny with node_labels=prod AND logins=root
	// fully blocks prod (labels match) — not login-filtered access.
	snap := testSnapshot()
	snap.Users = append(snap.Users, snapshot.User{Name: "priya", Roles: []string{"access", "deny-prod-and-root"}, Traits: map[string][]string{"logins": {"ubuntu", "root"}}})
	ev := &Evaluator{Snap: snap}
	result := ev.CanAccess("priya", snap.Nodes[0])
	if result.Allowed {
		t.Fatalf("expected deny from labels+logins deny block, grants=%v", result.Grants)
	}
	if len(result.DeniedBy) == 0 {
		t.Fatal("expected DeniedBy")
	}
}

func TestEvaluatorDenyLoginsOnlyFilters(t *testing.T) {
	ev := &Evaluator{Snap: testSnapshot()}
	result := ev.CanAccess("alice", ev.Snap.Nodes[0])
	if !result.Allowed {
		t.Fatalf("expected allowed with login filter, denied by %v", result.DeniedBy)
	}
	var hasUbuntu bool
	for _, g := range result.Grants {
		for _, l := range g.Logins {
			if l == "ubuntu" {
				hasUbuntu = true
			}
			if l == "root" {
				t.Fatal("root login should be denied globally")
			}
		}
	}
	if !hasUbuntu {
		t.Fatalf("grants %v", result.Grants)
	}
}

func TestEvaluatorLabelsExpressionAllow(t *testing.T) {
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{{Name: "gabe", Roles: []string{"expr-auth"}}},
		Roles: []snapshot.Role{{
			Name: "expr-auth",
			Allow: snapshot.RoleConditions{
				Logins:               []string{"ubuntu"},
				NodeLabelsExpression: `labels["env"] == "lab" && labels["tier"] == "auth"`,
			},
		}},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "auth", Labels: map[string]string{"env": "lab", "tier": "auth"}},
			{Kind: "node", Name: "web", Labels: map[string]string{"env": "lab", "tier": "web"}},
		},
	}
	ev := &Evaluator{Snap: snap}
	if !ev.CanAccess("gabe", snap.Nodes[0]).Allowed {
		t.Fatal("expression should allow auth node")
	}
	if ev.CanAccess("gabe", snap.Nodes[1]).Allowed {
		t.Fatal("expression should not allow web node")
	}
}

func TestEvaluatorDenyDBUsersFiltered(t *testing.T) {
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{{Name: "nix", Roles: []string{"db-allow", "db-deny-ro"}}},
		Roles: []snapshot.Role{
			{
				Name: "db-allow",
				Allow: snapshot.RoleConditions{
					DatabaseLabels: map[string][]string{"*": {"*"}},
					DatabaseUsers:  []string{"readonly", "aurora"},
					DatabaseNames:  []string{"app"},
				},
			},
			{
				Name: "db-deny-ro",
				Deny: snapshot.RoleConditions{
					DatabaseUsers: []string{"readonly"},
				},
			},
		},
		Databases: []snapshot.Resource{{Kind: "db", Name: "pg", Labels: map[string]string{"env": "lab"}}},
	}
	ev := &Evaluator{Snap: snap}
	res := ev.CanAccess("nix", snap.Databases[0])
	if !res.Allowed {
		t.Fatal("expected allow with aurora remaining")
	}
	for _, g := range res.Grants {
		for _, u := range g.DatabaseUsers {
			if u == "readonly" {
				t.Fatal("readonly should be subtracted")
			}
		}
	}
}

func TestEvaluatorUnevaluableDenyWarns(t *testing.T) {
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{{Name: "u", Roles: []string{"access", "bad-deny"}}},
		Roles: []snapshot.Role{
			{Name: "access", Allow: snapshot.RoleConditions{Logins: []string{"ubuntu"}, NodeLabels: map[string][]string{"*": {"*"}}}},
			{Name: "bad-deny", Deny: snapshot.RoleConditions{NodeLabelsExpression: `labels["env"] ???`}},
		},
		Nodes: []snapshot.Resource{{Kind: "node", Name: "n1", Labels: map[string]string{"env": "prod"}}},
	}
	ev := &Evaluator{Snap: snap}
	res := ev.CanAccess("u", snap.Nodes[0])
	if res.Allowed {
		t.Fatal("unevaluable deny must not be allowed")
	}
	if !res.Uncertain || len(res.Grants) == 0 {
		t.Fatal("unevaluable deny must surface uncertain grants")
	}
	if len(ev.Warnings) == 0 {
		t.Fatal("expected loud warning")
	}
}

func TestEvaluatorLabelDeny(t *testing.T) {
	snap := testSnapshot()
	snap.Users = append(snap.Users, snapshot.User{Name: "dave", Roles: []string{"access", "block-prod"}})
	ev := &Evaluator{Snap: snap}
	result := ev.CanAccess("dave", snap.Nodes[0])
	if result.Allowed {
		t.Fatal("expected deny from block-prod")
	}
	if len(result.DeniedBy) == 0 {
		t.Fatal("expected DeniedBy roles")
	}
}

func TestEvaluatorNoMatch(t *testing.T) {
	ev := &Evaluator{Snap: testSnapshot()}
	result := ev.CanAccess("alice", ev.Snap.Nodes[1])
	if result.Allowed {
		t.Fatal("dev node should not match prod labels")
	}
}

func TestEvaluatorKubeSystemMasters(t *testing.T) {
	ev := &Evaluator{Snap: testSnapshot()}
	res := ev.Snap.KubeClusters[0]
	result := ev.CanAccess("bob", res)
	if !result.Allowed {
		t.Fatal("bob should access kube")
	}
	found := false
	for _, g := range result.Grants {
		for _, grp := range g.KubernetesGroups {
			if grp == "system:masters" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("grants %v", result.Grants)
	}
}

func TestEvaluatorAppLabelOnly(t *testing.T) {
	ev := &Evaluator{Snap: testSnapshot()}
	res := ev.Snap.Apps[0]
	result := ev.CanAccess("carol", res)
	if !result.Allowed {
		t.Fatal("carol should access app")
	}
}

func TestWhoCan(t *testing.T) {
	ev := &Evaluator{Snap: testSnapshot()}
	grants := ev.WhoCan(ResourceNode, "prod-1")
	if len(grants) == 0 {
		t.Fatal("expected grants")
	}
}

func TestAccessMatrix(t *testing.T) {
	ev := &Evaluator{Snap: testSnapshot()}
	m := ev.AccessMatrix()
	if len(m) == 0 {
		t.Fatal("empty matrix")
	}
}

func TestEffectiveRoles(t *testing.T) {
	ev := &Evaluator{Snap: testSnapshot()}
	user := ev.Snap.Users[0]
	roles := ev.EffectiveRoles(user)
	if len(roles) != 2 {
		t.Fatalf("want 2 roles, got %d", len(roles))
	}
	if roles[0].Allow.Logins[0] != "ubuntu" && roles[0].Allow.Logins[0] != "root" {
		// first role access should have expanded logins
		found := false
		for _, r := range roles {
			if r.Name == "access" {
				for _, l := range r.Allow.Logins {
					if l == "ubuntu" {
						found = true
					}
				}
			}
		}
		if !found {
			t.Fatalf("roles %+v", roles)
		}
	}
}
