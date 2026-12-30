package diff

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func baseSnap() *snapshot.Snapshot {
	return &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta: snapshot.Meta{
			ClusterName: "demo.telehound.local",
			CapturedAt:  time.Date(2025, 12, 1, 12, 0, 0, 0, time.UTC),
			ToolVersion: "old",
		},
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"developer"}, Traits: map[string][]string{"logins": {"alice"}}},
			{Name: "bob", Roles: []string{"sre"}, Traits: map[string][]string{"logins": {"bob", "root"}}},
		},
		Roles: []snapshot.Role{
			{
				Name: "developer",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"{{internal.logins}}", "ubuntu"},
					NodeLabels: map[string][]string{"env": {"dev"}},
					AppLabels:  map[string][]string{"team": {"eng"}},
				},
			},
			{
				Name: "sre",
				Allow: snapshot.RoleConditions{
					Logins:           []string{"root", "ubuntu"},
					NodeLabels:       map[string][]string{"*": {"*"}},
					KubernetesLabels: map[string][]string{"*": {"*"}},
					KubernetesGroups: []string{"system:masters"},
					Rules: []snapshot.Rule{
						{Resources: []string{"role", "user"}, Verbs: []string{"create", "update", "delete"}},
					},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "uuid-old-1", Hostname: "bastion-01", Labels: map[string]string{"env": "prod"}},
			{Kind: "node", Name: "uuid-dev-1", Hostname: "dev-box", Labels: map[string]string{"env": "dev"}},
		},
		KubeClusters: []snapshot.Resource{
			{Kind: "kube_cluster", Name: "prod-gke", Labels: map[string]string{"env": "prod"}},
		},
		Apps: []snapshot.Resource{
			{Kind: "app", Name: "grafana", Labels: map[string]string{"team": "eng"}},
		},
	}
}

func TestCompareResourceAddedGrouped(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = time.Date(2025, 12, 28, 12, 0, 0, 0, time.UTC)
	newSnap.Apps = append(newSnap.Apps, snapshot.Resource{
		Kind: "app", Name: "pagerduty", Labels: map[string]string{"team": "eng"},
	})

	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, c := range res.Changes {
		if c.Kind == KindResourceAdded && strings.Contains(c.Title, "pagerduty") {
			found = true
		}
		if c.Cause == CauseResourceAdded && strings.Contains(c.Title, "pagerduty") {
			if c.Count < 1 {
				t.Fatalf("expected grouped users, got %+v", c)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("expected pagerduty resource/access change, got %#v", titles(res))
	}
}

func TestCompareNodeUUIDRecreation(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(24 * time.Hour)
	// Same hostname, new UUID — should not show as remove+add
	newSnap.Nodes[0].Name = "uuid-new-999"
	res, err := Compare(old, newSnap, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Changes {
		if (c.Kind == KindResourceAdded || c.Kind == KindResourceRemoved) && strings.Contains(c.Title, "bastion") {
			t.Fatalf("node UUID recreate should be stable: %s", c.Title)
		}
	}
}

func TestCompareClusterMismatch(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.ClusterName = "other"
	_, err := Compare(old, newSnap, Options{})
	if err == nil {
		t.Fatal("expected cluster mismatch error")
	}
	res, err := Compare(old, newSnap, Options{Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected warning")
	}
}

func TestCompareRoleAssignPrivileged(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	// Assign sre to alice — privileged gain
	for i := range newSnap.Users {
		if newSnap.Users[i].Name == "alice" {
			newSnap.Users[i].Roles = append(newSnap.Users[i].Roles, "sre")
		}
	}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	var priv bool
	for _, c := range res.Changes {
		if c.Privileged && c.Kind == KindAccessGained {
			priv = true
			if !strings.Contains(c.Title, "sre") {
				t.Fatalf("title: %s", c.Title)
			}
		}
	}
	if !priv {
		t.Fatalf("expected privileged access gain, got %v", titles(res))
	}
	if res.Summary.PrivilegedGained < 1 {
		t.Fatalf("summary %+v", res.Summary)
	}
}

func TestCompareIgnoresActivityAndOrdering(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.ToolVersion = "brand-new"
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	newSnap.Activity = &snapshot.Activity{Window: "90d", WindowDays: 90}
	// Reverse user order
	newSnap.Users[0], newSnap.Users[1] = newSnap.Users[1], newSnap.Users[0]
	res, err := Compare(old, newSnap, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.HasChange {
		t.Fatalf("expected no changes, got %v", titles(res))
	}
}

func TestSnapshotDirLatestAndPrune(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"telehound-20250101-000000.json",
		"telehound-20250102-000000.json",
		"telehound-20250103-000000.json",
		"notes.txt",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(`{}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldP, newP, err := LatestPair(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(oldP, "20250102-000000.json") || !strings.HasSuffix(newP, "20250103-000000.json") {
		t.Fatalf("pair %s %s", oldP, newP)
	}
	n, err := PruneSnapshotDir(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("pruned %d", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal("non-matching file should remain")
	}
	if _, err := os.Stat(filepath.Join(dir, "telehound-20250101-000000.json")); !os.IsNotExist(err) {
		t.Fatal("oldest should be pruned")
	}
}

func TestDeterministicOutput(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	newSnap.Users = append(newSnap.Users, snapshot.User{Name: "carol", Roles: []string{"developer"}})
	newSnap.Apps = append(newSnap.Apps, snapshot.Resource{Kind: "app", Name: "newapp", Labels: map[string]string{"team": "eng"}})
	a, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Changes) != len(b.Changes) {
		t.Fatal("length drift")
	}
	for i := range a.Changes {
		if a.Changes[i].Title != b.Changes[i].Title {
			t.Fatalf("order drift at %d: %q vs %q", i, a.Changes[i].Title, b.Changes[i].Title)
		}
	}
}

func titles(res Result) []string {
	out := make([]string, len(res.Changes))
	for i, c := range res.Changes {
		out[i] = c.Title
	}
	return out
}
