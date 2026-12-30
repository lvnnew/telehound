package analyze

import (
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestFindOrphans(t *testing.T) {
	expired := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	captured := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{CapturedAt: captured},
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"used"}},
			{Name: "empty", Roles: nil},
		},
		Roles: []snapshot.Role{
			{
				Name: "orphan",
				Allow: snapshot.RoleConditions{
					NodeLabels: map[string][]string{"x": {"y"}},
				},
			},
			{
				Name: "used",
				Allow: snapshot.RoleConditions{
					NodeLabels: map[string][]string{"env": {"prod"}},
					Logins:     []string{"ubuntu"},
				},
			},
			{
				Name: "dead",
				Allow: snapshot.RoleConditions{
					NodeLabels: map[string][]string{"nomatch": {"yes"}},
					Logins:     []string{"ubuntu"},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Labels: map[string]string{"env": "prod"}},
		},
		Bots: []snapshot.Bot{
			{Name: "old-bot", Expires: &expired},
			{Name: "off-bot", Status: "inactive"},
		},
		Tokens: []snapshot.Token{
			{Name: "join", Expiry: &expired},
		},
	}
	// dead is assigned to alice... assign dead to user
	snap.Users = append(snap.Users, snapshot.User{Name: "dave", Roles: []string{"dead"}})

	ev := &rbac.Evaluator{Snap: snap}
	findings := FindOrphans(snap, ev)

	want := map[string]bool{
		RuleOrphanRole:   false,
		RuleUnusedRole:   false,
		RuleRolelessUser: false,
		RuleStaleBot:     false,
		RuleExpiredToken: false,
	}

	for _, f := range findings {
		switch f.ID {
		case RuleOrphanRole:
			if f.Role == "orphan" {
				want[RuleOrphanRole] = true
			}
		case RuleUnusedRole:
			if f.Role == "dead" {
				want[RuleUnusedRole] = true
				if f.Fix == "" {
					t.Fatal("unused-role missing Fix")
				}
			}
		case RuleRolelessUser:
			if f.User == "empty" {
				want[RuleRolelessUser] = true
			}
		case RuleStaleBot:
			if f.User == "old-bot" || f.User == "off-bot" {
				want[RuleStaleBot] = true
			}
		case RuleExpiredToken:
			if f.Resource == "join" {
				want[RuleExpiredToken] = true
			}
		}
	}

	for id, ok := range want {
		if !ok {
			t.Errorf("missing finding %s in %v", id, findings)
		}
	}
}
