package diff

import (
	"strings"
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestOldSnapshotIgnoresNewLocks(t *testing.T) {
	base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	oldSnap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{ClusterName: "lab", CapturedAt: base, ToolVersion: "0.2.2"},
		Users:   []snapshot.User{{Name: "gabe", Roles: []string{"access"}}},
		Roles:   []snapshot.Role{{Name: "access", Allow: snapshot.RoleConditions{Logins: []string{"ubuntu"}, NodeLabels: map[string][]string{"*": {"*"}}}}},
		Nodes:   []snapshot.Resource{{Kind: "node", Name: "n1", Labels: map[string]string{"env": "lab"}}},
	}
	newSnap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{ClusterName: "lab", CapturedAt: base.Add(time.Hour), ToolVersion: "0.3.0"},
		Users:   []snapshot.User{{Name: "gabe", Roles: []string{"access"}}},
		Roles:   []snapshot.Role{{Name: "access", Allow: snapshot.RoleConditions{Logins: []string{"ubuntu"}, NodeLabels: map[string][]string{"*": {"*"}}}}},
		Nodes:   []snapshot.Resource{{Kind: "node", Name: "n1", Labels: map[string]string{"env": "lab"}}},
		Locks: []snapshot.Lock{{
			Name:    "lock-1",
			Targets: snapshot.LockTarget{User: "gabe"},
			Message: "hold",
		}},
	}
	res, err := Compare(oldSnap, newSnap, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Changes {
		if c.Kind == KindLockAdded || c.Kind == KindLockRemoved || c.Kind == KindLockChanged {
			t.Fatalf("old→new must not flood lock changes: %+v", c)
		}
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "locks") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected locks compat warning, got %v", res.Warnings)
	}
}
