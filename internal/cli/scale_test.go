package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/output"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestSummaryCardsMatchAcrossCommands(t *testing.T) {
	snap, err := snapshot.Load(filepath.Join("..", "..", "examples", "demo.json"))
	if err != nil {
		t.Fatal(err)
	}
	eval := &rbac.Evaluator{Snap: snap}
	all, err := clusterFindings(snap, eval)
	if err != nil {
		t.Fatal(err)
	}
	risks := analyze.FindRisks(snap, config.DefaultConfig().Risks, eval)
	orphans := analyze.FindOrphans(snap, eval)
	if len(all) != len(risks)+len(orphans) {
		t.Fatalf("clusterFindings %d != risks %d + orphans %d", len(all), len(risks), len(orphans))
	}
	if len(orphans) == 0 {
		t.Fatal("expected demo orphans so the card mismatch is observable")
	}
}

func TestWhoCanHostnameAndUUID(t *testing.T) {
	snap := snapshot.ScaleCluster()
	node := snap.Nodes[0]
	if node.Hostname == "" || node.Name == node.Hostname {
		t.Fatal("fixture node needs distinct UUID and hostname")
	}
	byHost := snap.LookupResources("node", node.Hostname)
	byUUID := snap.LookupResources("node", node.Name)
	if len(byHost) != 1 || len(byUUID) != 1 {
		t.Fatalf("lookup host=%d uuid=%d", len(byHost), len(byUUID))
	}
	eval := &rbac.Evaluator{Snap: snap}
	gh := eval.WhoCan("node", node.Hostname)
	gu := eval.WhoCan("node", node.Name)
	if len(gh) == 0 || len(gh) != len(gu) {
		t.Fatalf("who-can hostname %d uuid %d", len(gh), len(gu))
	}
}

func TestScaleWhatCanCompactGolden(t *testing.T) {
	snap := snapshot.ScaleCluster()
	eval := &rbac.Evaluator{Snap: snap}
	user := "user-01"
	grants := eval.WhatCan(user)
	if len(grants) < 300 {
		t.Fatalf("expected large grant set, got %d", len(grants))
	}

	var buf bytes.Buffer
	output.PrintWhatCanCompact(
		output.Options{Writer: &buf, NoColor: true},
		output.GrantQuery{By: "role", Snap: snap},
		user,
		grants,
		"What "+user+" can access",
	)
	got := buf.String()
	if strings.Contains(got, snap.Nodes[0].Name) {
		t.Fatalf("compact output leaked node UUID %s", snap.Nodes[0].Name)
	}
	if !strings.Contains(got, "prod-node-") {
		t.Fatalf("expected hostname in compact output:\n%s", got)
	}
	if !strings.Contains(got, "Effective access") {
		t.Fatalf("missing effective access:\n%s", got)
	}
	if !strings.Contains(got, "role access") {
		t.Fatalf("missing access role summary:\n%s", got)
	}
	if !strings.Contains(got, "+") {
		t.Fatalf("expected +N more truncation:\n%s", got)
	}
	if strings.Contains(got, "via:") {
		t.Fatalf("compact output should not repeat via lines:\n%s", got)
	}

	golden := filepath.Join("testdata", "scale_whatcan.golden.txt")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		_ = os.MkdirAll(filepath.Dir(golden), 0o755)
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (run UPDATE_GOLDEN=1 go test): %v\n--- got ---\n%s", err, got)
	}
	if got != string(want) {
		t.Fatalf("golden mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func TestScaleWhoCanCompactGolden(t *testing.T) {
	snap := snapshot.ScaleCluster()
	eval := &rbac.Evaluator{Snap: snap}
	node := snap.Nodes[0]
	grants := eval.WhoCan(rbac.ResourceNode, node.Hostname)
	if len(grants) == 0 {
		t.Fatal("expected who-can grants via hostname")
	}
	var buf bytes.Buffer
	output.PrintWhoCanCompact(
		output.Options{Writer: &buf, NoColor: true},
		output.GrantQuery{By: "role", Snap: snap, WhoCan: true},
		grants,
		"Who can access node/"+node.Hostname,
	)
	got := buf.String()
	golden := filepath.Join("testdata", "scale_whocan.golden.txt")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		_ = os.MkdirAll(filepath.Dir(golden), 0o755)
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden: %v\n--- got ---\n%s", err, got)
	}
	if got != string(want) {
		t.Fatalf("golden mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func TestScalePerformance(t *testing.T) {
	snap := snapshot.ScaleCluster()
	eval := &rbac.Evaluator{Snap: snap}
	matrix := eval.AccessMatrix()
	if len(matrix) < 3000 {
		t.Fatalf("expected 3000+ edges, got %d", len(matrix))
	}
	findings := analyze.FindRisks(snap, config.DefaultConfig().Risks, eval)
	var shadowed, broad bool
	for _, f := range findings {
		if f.ID == analyze.RuleShadowedRoles {
			shadowed = true
		}
		if f.ID == analyze.RuleBroadPrivilegedGrant && f.Role == "access" {
			broad = true
		}
	}
	if !shadowed {
		t.Fatal("expected shadowed-roles on scale fixture")
	}
	if !broad {
		t.Fatal("expected broad-privileged-grant on access")
	}
}
