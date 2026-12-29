package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"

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
