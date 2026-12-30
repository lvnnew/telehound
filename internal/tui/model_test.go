package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestNewDoesNotPanic(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{ClusterName: "test"},
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"access"}},
		},
		Roles: []snapshot.Role{
			{Name: "access", Allow: snapshot.RoleConditions{Logins: []string{"{{internal.logins}}"}}},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Labels: map[string]string{"env": "dev"}},
		},
	}
	_ = rbac.Evaluator{Snap: snap}
	m := New(snap, config.DefaultConfig())
	if m.snap == nil {
		t.Fatal("nil snap in model")
	}
	m.layout()
	_ = m.View()
}

func TestUpdateQuit(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users:   []snapshot.User{{Name: "alice", Roles: []string{"access"}}},
		Roles:   []snapshot.Role{{Name: "access"}},
	}
	m := New(snap, config.DefaultConfig())
	m.width = 120
	m.height = 40
	m.layout()
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	m2 := next.(Model)
	if !m2.quitting {
		t.Fatal("expected quitting after q")
	}
}

func TestDormantPaneAndLastUsed(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.AddDate(0, 0, -90)
	last := now.AddDate(0, 0, -2)
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{ClusterName: "lab", CollectorIdentity: "scanner-bot"},
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"dev"}},
			{Name: "carol", Roles: []string{"dev"}},
		},
		Roles: []snapshot.Role{{
			Name: "dev",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"ubuntu"},
				NodeLabels: map[string][]string{"env": {"dev"}},
			},
		}},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "uuid-dev-1", Hostname: "dev-1", Labels: map[string]string{"env": "dev"}},
		},
		Activity: &snapshot.Activity{
			Window: "90d", WindowDays: 90, From: from, To: now, EffectiveFrom: from,
			Users: []snapshot.UserActivity{
				{User: "alice", LastSeen: &last, EventCount: 3},
			},
			Resources: []snapshot.ResourceActivity{
				{User: "alice", Kind: "node", Name: "uuid-dev-1", Hostname: "dev-1", LastSeen: last, Count: 3},
			},
		},
	}
	m := New(snap, config.DefaultConfig())
	if !m.dormant.HasActivity {
		t.Fatal("expected dormant activity")
	}
	m.switchPane(paneDormant)
	if m.list.Title == "" || !strings.Contains(m.list.Title, "Dormant") {
		t.Fatalf("dormant title %q", m.list.Title)
	}
	if len(m.list.Items()) == 0 {
		t.Fatal("expected dormant list items")
	}
	view := m.View()
	_ = view
	detail := renderUserDetail(snap, m.eval, "alice")
	if !strings.Contains(detail, "Last used:") {
		t.Fatalf("user detail missing last used:\n%s", detail)
	}
	resDetail := renderResourceDetail(m.eval, rbac.ResourceNode, "uuid-dev-1")
	if !strings.Contains(resDetail, "Last used:") {
		t.Fatalf("resource detail missing last used:\n%s", resDetail)
	}
}

func TestDormantPaneNoActivity(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users:   []snapshot.User{{Name: "alice", Roles: []string{"access"}}},
		Roles:   []snapshot.Role{{Name: "access"}},
	}
	m := New(snap, config.DefaultConfig())
	m.switchPane(paneDormant)
	items := m.list.Items()
	if len(items) == 0 {
		t.Fatal("expected hint item")
	}
	got := items[0].(listItem).title
	if got != "No activity data" {
		t.Fatalf("title %q", got)
	}
	detail := renderDormantDetail(m.dormant, nil)
	if !strings.Contains(detail, "scan --activity") {
		t.Fatalf("detail missing collect hint:\n%s", detail)
	}
}

func TestRenderFindingDetailFixAndTags(t *testing.T) {
	f := analyze.Finding{
		ID:              "shadowed-roles",
		Severity:        analyze.SeverityMedium,
		Title:           "Shadowed role",
		Role:            "access",
		EvidenceSummary: "role access is redundant",
		Fix:             "remove the redundant role from users who already hold the covering role",
		Tags:            []string{"preset", "unassigned"},
	}
	got := renderFindingDetail(&f)
	for _, want := range []string{
		"Fix: remove the redundant role from users who already hold the covering role",
		"[preset]",
		"[unassigned]",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("detail missing %q:\n%s", want, got)
		}
	}
}
