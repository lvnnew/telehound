//go:build e2e

package e2e_test

import (
	"testing"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

// TestQAAccessMatrix encodes the independent QA fail cases as offline
// regression coverage (Teleport CE 17/18 deny OR + labels_expression + db deny).
func TestQAAccessMatrix(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users: []snapshot.User{
			{Name: "priya-nair", Roles: []string{"e2e-deny-prod"}, Traits: map[string][]string{"logins": {"ubuntu", "root"}}},
			{Name: "gabriel-costa", Roles: []string{"e2e-label-expression"}},
			{Name: "dbcombo-nix", Roles: []string{"e2e-db-allow", "e2e-db-deny-ro"}},
			{Name: "sam-carver", Roles: []string{"e2e-traits-owner"}, Traits: map[string][]string{"logins": {"ubuntu"}, "team": {"data"}}},
			{Name: "pam-contains", Roles: []string{"e2e-fn-contains"}},
			{Name: "rae-re", Roles: []string{"e2e-fn-regexp"}},
			{Name: "sid-traits", Roles: []string{"e2e-fn-traits"}, Traits: map[string][]string{"team": {"platform"}}},
			{Name: "ora-equals", Roles: []string{"e2e-fn-equals"}},
			{Name: "lea-uneval-deny", Roles: []string{"e2e-uneval-deny"}},
		},
		Roles: []snapshot.Role{
			{
				Name: "e2e-deny-prod",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"ubuntu"},
					NodeLabels: map[string][]string{"*": {"*"}},
				},
				Deny: snapshot.RoleConditions{
					Logins:     []string{"root"},
					NodeLabels: map[string][]string{"env": {"prod"}},
				},
			},
			{
				Name: "e2e-label-expression",
				Allow: snapshot.RoleConditions{
					Logins:               []string{"ubuntu"},
					NodeLabelsExpression: `labels["env"] == "lab" && labels["tier"] == "auth"`,
				},
			},
			{
				Name: "e2e-fn-contains",
				Allow: snapshot.RoleConditions{
					Logins:               []string{"ubuntu"},
					NodeLabelsExpression: `contains(labels["env"], "lab")`,
				},
			},
			{
				Name: "e2e-fn-regexp",
				Allow: snapshot.RoleConditions{
					Logins:               []string{"ubuntu"},
					NodeLabelsExpression: `regexp.match(labels["env"], "^lab$")`,
				},
			},
			{
				Name: "e2e-fn-traits",
				Allow: snapshot.RoleConditions{
					Logins:               []string{"ubuntu"},
					NodeLabelsExpression: `contains(user.spec.traits["team"], labels["team"])`,
				},
			},
			{
				Name: "e2e-fn-equals",
				Allow: snapshot.RoleConditions{
					Logins:               []string{"ubuntu"},
					NodeLabelsExpression: `equals(labels["env"], "lab")`,
				},
			},
			{
				Name: "e2e-uneval-deny",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"ubuntu"},
					NodeLabels: map[string][]string{"*": {"*"}},
				},
				Deny: snapshot.RoleConditions{
					NodeLabelsExpression: `equals(labels["env"], "lab")`,
				},
			},
			{
				Name: "e2e-db-allow",
				Allow: snapshot.RoleConditions{
					DatabaseLabels: map[string][]string{"*": {"*"}},
					DatabaseUsers:  []string{"readonly", "aurora"},
					DatabaseNames:  []string{"app"},
				},
			},
			{
				Name: "e2e-db-deny-ro",
				Deny: snapshot.RoleConditions{DatabaseUsers: []string{"readonly"}},
			},
			{
				Name: "e2e-traits-owner",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"{{internal.logins}}"},
					NodeLabels: map[string][]string{"team": {"{{external.team}}"}},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "prod-web", Labels: map[string]string{"env": "prod"}},
			{Kind: "node", Name: "lab-auth", Labels: map[string]string{"env": "lab", "tier": "auth", "team": "platform"}},
			{Kind: "node", Name: "data-1", Labels: map[string]string{"team": "data"}},
		},
		Databases: []snapshot.Resource{
			{Kind: "db", Name: "pg-lab", Labels: map[string]string{"env": "lab"}},
		},
	}
	ev := &rbac.Evaluator{Snap: snap}

	if ev.CanAccess("priya-nair", snap.Nodes[0]).Allowed {
		t.Fatal("priya: deny labels+logins must hide prod (Teleport OR)")
	}
	if !ev.CanAccess("gabriel-costa", snap.Nodes[1]).Allowed {
		t.Fatal("gabriel: labels_expression must allow lab/auth")
	}
	if ev.CanAccess("gabriel-costa", snap.Nodes[0]).Allowed {
		t.Fatal("gabriel: expression must not allow prod")
	}
	if !ev.CanAccess("pam-contains", snap.Nodes[1]).Allowed {
		t.Fatal("pam: contains() must allow lab")
	}
	if !ev.CanAccess("rae-re", snap.Nodes[1]).Allowed {
		t.Fatal("rae: regexp.match must allow lab")
	}
	if !ev.CanAccess("sid-traits", snap.Nodes[1]).Allowed {
		t.Fatal("sid: contains(traits, label) must allow")
	}
	if ev.CanAccess("ora-equals", snap.Nodes[1]).Allowed {
		t.Fatal("ora: equals() is rejected by Teleport — must not grant")
	}
	uneval := ev.CanAccess("lea-uneval-deny", snap.Nodes[1])
	if uneval.Allowed {
		t.Fatal("lea: unevaluable deny must not count as allowed")
	}
	if !uneval.Uncertain {
		t.Fatal("lea: unevaluable deny must mark uncertain")
	}
	if len(uneval.Grants) == 0 {
		t.Fatal("lea: uncertain access must still surface grants")
	}
	for _, g := range uneval.Grants {
		if !g.Uncertain || g.DenyReason == "" {
			t.Fatalf("lea grant must be uncertain with reason: %+v", g)
		}
		if g.DenyReason == "unevaluable deny expression (fail-closed)" {
			t.Fatal("deny reason must not use fail-closed wording")
		}
	}
	db := ev.CanAccess("dbcombo-nix", snap.Databases[0])
	if !db.Allowed {
		t.Fatal("dbcombo: expect grant after subtracting readonly")
	}
	for _, g := range db.Grants {
		for _, u := range g.DatabaseUsers {
			if u == "readonly" {
				t.Fatal("dbcombo: denied db_users must be subtracted")
			}
		}
	}
	if !ev.CanAccess("sam-carver", snap.Nodes[2]).Allowed {
		t.Fatal("sam: trait-expanded team selector must match")
	}
	for _, f := range analyze.FindOrphans(snap, ev) {
		if f.ID == analyze.RuleUnusedRole && f.Role == "e2e-traits-owner" {
			t.Fatal("unused-role false positive on trait-templated selector")
		}
		if f.ID == analyze.RuleUnusedRole && f.Role == "e2e-fn-equals" {
			t.Fatal("unused-role must not flag unevaluable allow-expression roles")
		}
	}
	ev.ProbeExpressionWarnings()
	if len(ev.Warnings) == 0 {
		t.Fatal("expected expression warnings for equals roles")
	}
}
