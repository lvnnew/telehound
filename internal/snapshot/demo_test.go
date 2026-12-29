package snapshot_test

import (
	"path/filepath"
	"testing"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestDemoSnapshotLoads(t *testing.T) {
	t.Parallel()
	path := filepath.Join("..", "..", "examples", "demo.json")
	s, err := snapshot.Load(path)
	if err != nil {
		t.Fatalf("load demo.json: %v", err)
	}
	if err := s.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(s.Users) == 0 {
		t.Fatal("expected users")
	}
	if len(s.Roles) == 0 {
		t.Fatal("expected roles")
	}
	if len(s.Nodes) == 0 {
		t.Fatal("expected nodes")
	}
	if s.Meta.ClusterName == "" {
		t.Fatal("expected cluster_name in meta")
	}
}
