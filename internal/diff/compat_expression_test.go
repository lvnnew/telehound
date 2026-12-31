package diff

import (
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestOldSnapshotIgnoresNewExpressions(t *testing.T) {
	base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	oldSnap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{ClusterName: "lab", CapturedAt: base, ToolVersion: "0.2.2"},
		Users:   []snapshot.User{{Name: "gabe", Roles: []string{"expr"}}},
		Roles: []snapshot.Role{{
			Name: "expr",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"ubuntu"},
				NodeLabels: map[string][]string{"env": {"lab"}},
			},
		}},
		Nodes: []snapshot.Resource{{Kind: "node", Name: "n1", Labels: map[string]string{"env": "lab", "tier": "auth"}}},
	}
	newSnap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{ClusterName: "lab", CapturedAt: base.Add(time.Hour), ToolVersion: "0.3.0"},
		Users:   []snapshot.User{{Name: "gabe", Roles: []string{"expr"}}},
		Roles: []snapshot.Role{{
			Name: "expr",
			Allow: snapshot.RoleConditions{
				Logins:               []string{"ubuntu"},
				NodeLabels:           map[string][]string{"env": {"lab"}},
				NodeLabelsExpression: `labels["tier"] == "auth"`,
			},
		}},
		Nodes: []snapshot.Resource{{Kind: "node", Name: "n1", Labels: map[string]string{"env": "lab", "tier": "auth"}}},
	}
	res, err := Compare(oldSnap, newSnap, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Changes {
		if c.Kind == KindRoleChanged {
			t.Fatalf("expression-only upgrade should not flood role_changed: %+v", c)
		}
	}
	foundCompat := false
	for _, w := range res.Warnings {
		if w != "" {
			foundCompat = true
		}
	}
	if !foundCompat {
		t.Fatal("expected compat warning about labels_expression")
	}
}
