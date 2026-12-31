package snapshot

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadSnapshotWithoutLocks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "old.json")
	raw := []byte(`{
		"version": "1",
		"meta": {"cluster_name": "compat.example", "captured_at": "2026-01-01T00:00:00Z"},
		"users": [{"name": "mira-solano", "roles": ["ops-reader"]}],
		"roles": [],
		"nodes": [],
		"kube_clusters": []
	}`)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(s.Locks) != 0 {
		t.Fatalf("old snapshot should load with no locks, got %d", len(s.Locks))
	}
}

func TestLockJSONNestedAndFlatTargets(t *testing.T) {
	t.Parallel()
	nested := []byte(`{"name":"hold-mira","message":"incident","targets":{"user":"mira-solano","role":"ops-reader"}}`)
	var a Lock
	if err := json.Unmarshal(nested, &a); err != nil {
		t.Fatal(err)
	}
	if a.Targets.User != "mira-solano" || a.Targets.Role != "ops-reader" {
		t.Fatalf("nested targets: %+v", a.Targets)
	}

	flat := []byte(`{"name":"hold-jonas","user":"jonas-okonkwo","node":"harbor-node-7","mfa_device":"mfa-1"}`)
	var b Lock
	if err := json.Unmarshal(flat, &b); err != nil {
		t.Fatal(err)
	}
	if b.Targets.User != "jonas-okonkwo" || b.Targets.Node != "harbor-node-7" || b.Targets.MFADevice != "mfa-1" {
		t.Fatalf("flat targets: %+v", b.Targets)
	}
}

func TestLockInForceAndSummary(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	open := Lock{Name: "open"}
	if !open.InForce(now) {
		t.Fatal("nil expiry should be in force")
	}
	expired := Lock{Name: "old", Expires: &past}
	if expired.InForce(now) {
		t.Fatal("past expiry should not be in force")
	}
	live := Lock{Name: "live", Expires: &future, Targets: LockTarget{User: "priya-natarajan", Login: "deploy"}}
	if !live.InForce(now) {
		t.Fatal("future expiry should be in force")
	}
	if got := live.Targets.Summary(); got != "user=priya-natarajan login=deploy" {
		t.Fatalf("summary=%q", got)
	}
}
