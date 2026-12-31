package analyze

import (
	"testing"

	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestUnusedRoleTraitTemplatedSelectors(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users: []snapshot.User{
			{
				Name:   "sam",
				Roles:  []string{"traits-owner"},
				Traits: map[string][]string{"team": {"data"}},
			},
		},
		Roles: []snapshot.Role{
			{
				Name: "traits-owner",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"ubuntu"},
					NodeLabels: map[string][]string{"team": {"{{external.team}}"}},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "data-1", Labels: map[string]string{"team": "data"}},
		},
	}
	findings := FindOrphans(snap, &rbac.Evaluator{Snap: snap})
	for _, f := range findings {
		if f.ID == RuleUnusedRole && f.Role == "traits-owner" {
			t.Fatalf("trait-templated role should match holder resources, got %+v", f)
		}
	}
}
