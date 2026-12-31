package analyze

import (
	"testing"

	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestUnusedRoleEmailLocalPerHolder(t *testing.T) {
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{
			{
				Name:  "r2-email-ivy",
				Roles: []string{"role-r2-email-local"},
				Traits: map[string][]string{
					"email": {"alice@example.com"},
				},
			},
			{
				Name:  "r2-email-miss",
				Roles: []string{"role-r2-email-local"},
				Traits: map[string][]string{
					"email": {"bob@example.com"},
				},
			},
		},
		Roles: []snapshot.Role{
			{
				Name: "role-r2-email-local",
				Allow: snapshot.RoleConditions{
					Logins:               []string{"ubuntu"},
					NodeLabelsExpression: `contains(email.local(user.spec.traits["email"]), "alice") && labels["env"] == "lab"`,
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "aurora-auth", Labels: map[string]string{"env": "lab"}},
		},
	}
	ev := &rbac.Evaluator{Snap: snap}
	if !ev.CanAccess("r2-email-ivy", snap.Nodes[0]).Allowed {
		t.Fatal("ivy should match via email.local")
	}
	if ev.CanAccess("r2-email-miss", snap.Nodes[0]).Allowed {
		t.Fatal("miss should not match")
	}
	for _, f := range FindOrphans(snap, ev) {
		if f.ID == RuleUnusedRole && f.Role == "role-r2-email-local" {
			t.Fatalf("unused-role false positive on trait-dependent expression: %+v", f)
		}
	}
}
