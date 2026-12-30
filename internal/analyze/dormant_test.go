package analyze

import (
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestParseWindow(t *testing.T) {
	d, norm, err := snapshot.ParseWindow("90d")
	if err != nil || norm != "90d" || d != 90*24*time.Hour {
		t.Fatalf("90d: d=%v norm=%q err=%v", d, norm, err)
	}
	d, norm, err = snapshot.ParseWindow("12w")
	if err != nil || norm != "12w" || d != 12*7*24*time.Hour {
		t.Fatalf("12w: d=%v norm=%q err=%v", d, norm, err)
	}
	d, norm, err = snapshot.ParseWindow("720h")
	if err != nil || norm != "720h" || d != 720*time.Hour {
		t.Fatalf("720h: d=%v norm=%q err=%v", d, norm, err)
	}
	if _, _, err := snapshot.ParseWindow("bogus"); err == nil {
		t.Fatal("expected error for bogus window")
	}
}

func TestFindDormantNoActivity(t *testing.T) {
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{{Name: "alice", Roles: []string{"dev"}}},
		Roles: []snapshot.Role{{
			Name: "dev",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"alice"},
				NodeLabels: map[string][]string{"env": {"dev"}},
			},
		}},
		Nodes: []snapshot.Resource{{Kind: "node", Name: "dev-1", Hostname: "dev-1", Labels: map[string]string{"env": "dev"}}},
	}
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig())
	if res.HasActivity {
		t.Fatal("expected HasActivity=false")
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected no findings, got %d", len(res.Findings))
	}
}

func TestFindDormantUserAndRole(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-90 * 24 * time.Hour)
	last := now.Add(-2 * 24 * time.Hour)
	snap := &snapshot.Snapshot{
		Meta: snapshot.Meta{CapturedAt: now, CollectorIdentity: "scanner-bot"},
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"dev"}},
			{Name: "carol", Roles: []string{"dev"}}, // dormant
			{Name: "scanner-bot", Roles: []string{"dev"}, Bot: true},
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
				{User: "alice", Kind: "node", Name: "uuid-dev-1", Hostname: "dev-1", LastSeen: last, Count: 3, Logins: []string{"ubuntu"}},
			},
		},
	}
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig())
	if !res.HasActivity {
		t.Fatal("expected activity")
	}
	var sawUser, sawRole bool
	for _, f := range res.Findings {
		switch f.ID {
		case RuleDormantUser:
			if f.User == "carol" {
				sawUser = true
			}
			if f.User == "scanner-bot" {
				t.Fatalf("collector identity must be skipped: %+v", f)
			}
			if f.User == "alice" {
				t.Fatalf("active alice must not be dormant-user: %+v", f)
			}
		case RuleDormantRole:
			if f.Role == "dev" && f.Count >= 1 {
				sawRole = true
			}
		}
	}
	if !sawUser {
		t.Fatal("expected dormant-user carol")
	}
	if !sawRole {
		t.Fatal("expected dormant-role for unused holders")
	}
}

func TestFindDormantPrivilege(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-30 * 24 * time.Hour)
	last := now.Add(-1 * 24 * time.Hour)
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{{Name: "bob", Roles: []string{"sre"}}},
		Roles: []snapshot.Role{{
			Name: "sre",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"bob", "root"},
				NodeLabels: map[string][]string{"*": {"*"}},
			},
		}},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Hostname: "n1", Labels: map[string]string{"env": "prod"}},
		},
		Activity: &snapshot.Activity{
			Window: "30d", WindowDays: 30, From: from, To: now, EffectiveFrom: from,
			Users: []snapshot.UserActivity{{User: "bob", LastSeen: &last, EventCount: 2}},
			Resources: []snapshot.ResourceActivity{
				{User: "bob", Kind: "node", Name: "n1", Hostname: "n1", LastSeen: last, Count: 2, Logins: []string{"bob"}},
			},
		},
	}
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig())
	found := false
	for _, f := range res.Findings {
		if f.ID == RuleDormantPrivilege && f.User == "bob" && f.Evidence["login"] == "root" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected dormant-privilege root for bob, got %+v", res.Findings)
	}
}

func TestFindDormantLowConfidence(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-90 * 24 * time.Hour)
	eff := now.Add(-10 * 24 * time.Hour) // log shorter than window
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{{Name: "carol", Roles: []string{"dev"}}},
		Roles: []snapshot.Role{{
			Name: "dev",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"carol"},
				NodeLabels: map[string][]string{"env": {"dev"}},
			},
		}},
		Nodes: []snapshot.Resource{{Kind: "node", Name: "n1", Hostname: "n1", Labels: map[string]string{"env": "dev"}}},
		Activity: &snapshot.Activity{
			Window: "90d", WindowDays: 90, From: from, To: now, EffectiveFrom: eff,
			CoverageNote: "audit log starts later than window",
		},
	}
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig())
	if !res.CoverageShort {
		t.Fatal("expected CoverageShort")
	}
	for _, f := range res.Findings {
		if f.Severity != SeverityInfo {
			t.Fatalf("low confidence must be info, got %s for %+v", f.Severity, f)
		}
	}
}

func TestFindDormantEmptyEventsNoClaims(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-90 * 24 * time.Hour)
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{{Name: "carol", Roles: []string{"dev"}}},
		Roles: []snapshot.Role{{
			Name: "dev",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"carol"},
				NodeLabels: map[string][]string{"env": {"dev"}},
			},
		}},
		Nodes: []snapshot.Resource{{Kind: "node", Name: "n1", Hostname: "n1", Labels: map[string]string{"env": "dev"}}},
		Activity: &snapshot.Activity{
			Window: "90d", WindowDays: 90, From: from, To: now, EffectiveFrom: now,
			EventsScanned: 0, CoverageNote: "no matching audit events in window",
		},
	}
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig())
	if !res.HasActivity {
		t.Fatal("expected HasActivity")
	}
	if len(res.Findings) != 0 {
		t.Fatalf("zero events must not claim dormancy, got %+v", res.Findings)
	}
}

func TestHostnameFallbackDoesNotCrossKind(t *testing.T) {
	idx := snapshot.IndexActivity(&snapshot.Activity{
		Resources: []snapshot.ResourceActivity{
			{User: "alice", Kind: "node", Name: "uuid", Hostname: "shared-name", LastSeen: time.Now(), Count: 1},
		},
	})
	if _, ok := idx.LastSeenFor("alice", "app", "shared-name", ""); ok {
		t.Fatal("hostname must not match across kinds")
	}
	if _, ok := idx.LastSeenFor("alice", "db", "x", "shared-name"); ok {
		t.Fatal("db must not use node hostname fallback")
	}
	if _, ok := idx.LastSeenFor("alice", "node", "other", "shared-name"); !ok {
		t.Fatal("node hostname fallback should work")
	}
}

func TestHostnameFallback(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-30 * 24 * time.Hour)
	last := now.Add(-3 * 24 * time.Hour)
	// Resource recreated with new id; activity still keyed by old id but hostname matches.
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{{Name: "alice", Roles: []string{"dev"}}},
		Roles: []snapshot.Role{{
			Name: "dev",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"ubuntu"},
				NodeLabels: map[string][]string{"env": {"dev"}},
			},
		}},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "new-uuid", Hostname: "dev-1", Labels: map[string]string{"env": "dev"}},
		},
		Activity: &snapshot.Activity{
			Window: "30d", WindowDays: 30, From: from, To: now, EffectiveFrom: from,
			Users: []snapshot.UserActivity{{User: "alice", LastSeen: &last, EventCount: 1}},
			Resources: []snapshot.ResourceActivity{
				{User: "alice", Kind: "node", Name: "old-uuid", Hostname: "dev-1", LastSeen: last, Count: 1, Logins: []string{"ubuntu"}},
			},
		},
	}
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig())
	for _, f := range res.Findings {
		if f.ID == RuleDormantUser && f.User == "alice" {
			t.Fatalf("hostname fallback should mark alice active: %+v", f)
		}
		if f.ID == RuleDormantRole && f.Role == "dev" {
			for _, ex := range f.Examples {
				if ex == "alice" {
					t.Fatalf("alice should not be unused holder after hostname match: %+v", f)
				}
			}
		}
	}
}
