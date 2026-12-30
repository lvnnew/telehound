package snapshot

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeBotMigratesUserNameFromStatus(t *testing.T) {
	t.Parallel()
	got := NormalizeBot(Bot{Name: "ci", Status: "bot-ci", Roles: []string{"access"}})
	if got.UserName != "bot-ci" {
		t.Fatalf("UserName=%q", got.UserName)
	}
	if got.Status != "" {
		t.Fatalf("Status should be cleared after migrate, got %q", got.Status)
	}
	kept := NormalizeBot(Bot{Name: "off", Status: "inactive"})
	if kept.Status != "inactive" || kept.UserName != "" {
		t.Fatalf("lifecycle status must stay: %+v", kept)
	}
}

func TestLoadOldBotSnapshotCompat(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "old.json")
	raw := []byte(`{
		"version": "1",
		"meta": {"cluster_name": "compat.example", "captured_at": "2026-01-01T00:00:00Z"},
		"users": [],
		"roles": [],
		"nodes": [],
		"kube_clusters": [],
		"bots": [{"name": "ci", "roles": ["access"], "status": "bot-ci"}]
	}`)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Bots) != 1 {
		t.Fatalf("bots=%d", len(s.Bots))
	}
	if s.Bots[0].UserName != "bot-ci" {
		t.Fatalf("UserName=%q", s.Bots[0].UserName)
	}
	if s.Bots[0].PrincipalName() != "bot-ci" {
		t.Fatalf("principal=%q", s.Bots[0].PrincipalName())
	}
	if !s.HasPrincipal("bot-ci") || !s.HasPrincipal("ci") {
		t.Fatal("HasPrincipal should accept bot name and user name")
	}
}

func TestBotJSONOmitsEmptyUserName(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(Bot{Name: "ci", Roles: []string{"access"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) == "" || json.Valid(b) == false {
		t.Fatal("invalid json")
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["user_name"]; ok {
		t.Fatalf("empty user_name should be omitted: %s", b)
	}
}
