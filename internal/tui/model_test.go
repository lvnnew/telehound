package tui

import (
	"strings"
	"testing"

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
