package analyze

import (
	"testing"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestSystemMastersAccountsForDeny(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users:   []snapshot.User{{Name: "lea", Roles: []string{"role-deny-kube"}}},
		Roles: []snapshot.Role{{
			Name: "role-deny-kube",
			Allow: snapshot.RoleConditions{
				KubernetesLabels: map[string][]string{"*": {"*"}},
				KubernetesGroups: []string{"system:masters", "system:view"},
			},
			Deny: snapshot.RoleConditions{
				KubernetesGroups: []string{"system:masters"},
			},
		}},
		KubeClusters: []snapshot.Resource{
			{Kind: "kube_cluster", Name: "lab", Labels: map[string]string{"env": "lab"}},
		},
	}
	ev := &rbac.Evaluator{Snap: snap}
	for _, f := range FindRisks(snap, config.DefaultConfig().Risks, ev) {
		if f.ID == RuleSystemMasters && f.Role == "role-deny-kube" {
			t.Fatalf("system-masters must not fire when deny subtracts it: %+v", f)
		}
	}
	// Still grant system:view
	res := ev.CanAccess("lea", snap.KubeClusters[0])
	if !res.Allowed {
		t.Fatal("expected kube grant after subtracting system:masters")
	}
	for _, g := range res.Grants {
		for _, grp := range g.KubernetesGroups {
			if grp == "system:masters" {
				t.Fatal("system:masters must be subtracted from grants")
			}
		}
	}
}
