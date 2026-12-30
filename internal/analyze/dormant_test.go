package analyze

import (
	"strings"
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
			{Name: "dave", Roles: []string{"dev"}},  // active elsewhere, unused role
			{Name: "carol", Roles: []string{"dev"}}, // fully dormant
			{Name: "scanner-bot", Roles: []string{"dev"}, Bot: true},
			{Name: "ci-bot-user", Roles: []string{"dev"}, Bot: true},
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
			Window: "90d", WindowDays: 90, From: from, To: now, EffectiveFrom: from, LogAvailableFrom: from,
			Users: []snapshot.UserActivity{
				{User: "alice", LastSeen: &last, EventCount: 3},
				{User: "dave", LastSeen: &last, EventCount: 1}, // login only / other resource
			},
			Resources: []snapshot.ResourceActivity{
				{User: "alice", Kind: "node", Name: "uuid-dev-1", Hostname: "dev-1", LastSeen: last, Count: 3, Logins: []string{"ubuntu"}},
				{User: "dave", Kind: "app", Name: "grafana", LastSeen: last, Count: 1},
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
			if f.User == "scanner-bot" || f.User == "ci-bot-user" {
				t.Fatalf("bots must be skipped by default: %+v", f)
			}
			if f.User == "alice" || f.User == "dave" {
				t.Fatalf("active user must not be dormant-user: %+v", f)
			}
		case RuleDormantRole:
			if f.Role == "dev" {
				sawRole = true
				joined := strings.Join(f.Examples, ",")
				if !strings.Contains(joined, "dave") {
					t.Fatalf("expected dave in unused holders: %+v", f)
				}
				if strings.Contains(joined, "carol") {
					t.Fatalf("fully dormant carol must not appear in dormant-role: %+v", f)
				}
				if !strings.Contains(f.EvidenceSummary, "dave") {
					t.Fatalf("holder names should appear in evidence: %s", f.EvidenceSummary)
				}
			}
		}
	}
	if !sawUser {
		t.Fatal("expected dormant-user carol")
	}
	if !sawRole {
		t.Fatal("expected dormant-role for unused active holders")
	}
}

func TestFindDormantIncludeBots(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-30 * 24 * time.Hour)
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{
			{Name: "ci-bot-user", Roles: []string{"dev"}, Bot: true},
		},
		Roles: []snapshot.Role{{
			Name: "dev",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"ubuntu"},
				NodeLabels: map[string][]string{"env": {"dev"}},
			},
		}},
		Nodes: []snapshot.Resource{{Kind: "node", Name: "n1", Hostname: "n1", Labels: map[string]string{"env": "dev"}}},
		Activity: &snapshot.Activity{
			Window: "30d", WindowDays: 30, From: from, To: now, EffectiveFrom: from, LogAvailableFrom: from,
			Users: []snapshot.UserActivity{{User: "alice", EventCount: 1}}, // someone else's activity so not empty
			Resources: []snapshot.ResourceActivity{
				{User: "alice", Kind: "app", Name: "x", LastSeen: now, Count: 1},
			},
		},
	}
	cfg := config.DefaultConfig()
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, cfg)
	for _, f := range res.Findings {
		if f.User == "ci-bot-user" {
			t.Fatalf("bot excluded by default: %+v", f)
		}
	}
	res = FindDormantOpts(snap, &rbac.Evaluator{Snap: snap}, cfg, DormantOptions{IncludeBots: true})
	found := false
	for _, f := range res.Findings {
		if f.ID == RuleDormantUser && f.User == "ci-bot-user" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected dormant-user bot with IncludeBots, got %+v", res.Findings)
	}
}

func TestFindDormantPrivilege(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-30 * 24 * time.Hour)
	last := now.Add(-1 * 24 * time.Hour)
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{
			{Name: "bob", Roles: []string{"sre", "ops"}},
			{Name: "eve", Roles: []string{"sre"}},
		},
		Roles: []snapshot.Role{
			{
				Name: "sre",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"bob", "root"},
					NodeLabels: map[string][]string{"*": {"*"}},
				},
			},
			{
				Name: "ops",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"root"},
					NodeLabels: map[string][]string{"*": {"*"}},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Hostname: "n1", Labels: map[string]string{"env": "prod"}},
		},
		Activity: &snapshot.Activity{
			Window: "30d", WindowDays: 30, From: from, To: now, EffectiveFrom: from, LogAvailableFrom: from,
			Users: []snapshot.UserActivity{
				{User: "bob", LastSeen: &last, EventCount: 2},
				{User: "eve", LastSeen: &last, EventCount: 1},
			},
			Resources: []snapshot.ResourceActivity{
				{User: "bob", Kind: "node", Name: "n1", Hostname: "n1", LastSeen: last, Count: 2, Logins: []string{"bob"}},
				{User: "eve", Kind: "node", Name: "n1", Hostname: "n1", LastSeen: last, Count: 1, Logins: []string{"bob"}},
			},
		},
	}
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig())
	// Expect role+login aggregation: sre/root and ops/root both listed (every granting role).
	rolesWithRoot := map[string]bool{}
	for _, f := range res.Findings {
		if f.ID == RuleDormantPrivilege && f.Evidence["login"] == "root" {
			rolesWithRoot[f.Role] = true
			if f.Title != "Unused privileged access" {
				t.Fatalf("title: %q", f.Title)
			}
			if strings.Contains(f.EvidenceSummary, "holder(s)") {
				t.Fatalf("must use proper plural, got %q", f.EvidenceSummary)
			}
			if !strings.Contains(strings.Join(f.Examples, ","), "bob") {
				t.Fatalf("bob should be unused holder: %+v", f)
			}
		}
	}
	if !rolesWithRoot["sre"] || !rolesWithRoot["ops"] {
		t.Fatalf("expected root unused on every granting role, got %v findings=%+v", rolesWithRoot, res.Findings)
	}
}

func TestFindDormantPrivilegeKubeReframe(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-30 * 24 * time.Hour)
	last := now.Add(-1 * 24 * time.Hour)
	// bob used staging so the role is not dormant-role; prod remains unused privilege.
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{{Name: "bob", Roles: []string{"k8s-admin"}}},
		Roles: []snapshot.Role{{
			Name: "k8s-admin",
			Allow: snapshot.RoleConditions{
				KubernetesGroups: []string{"system:masters"},
				KubernetesLabels: map[string][]string{"*": {"*"}},
			},
		}},
		KubeClusters: []snapshot.Resource{
			{Kind: "kube_cluster", Name: "prod-gke", Labels: map[string]string{"env": "prod"}},
			{Kind: "kube_cluster", Name: "staging-gke", Labels: map[string]string{"env": "staging"}},
			{Kind: "kube_cluster", Name: "dev-local", Labels: map[string]string{"env": "dev"}},
		},
		Activity: &snapshot.Activity{
			Window: "30d", WindowDays: 30, From: from, To: now, EffectiveFrom: from, LogAvailableFrom: from,
			Users: []snapshot.UserActivity{{User: "bob", LastSeen: &last, EventCount: 2}},
			Resources: []snapshot.ResourceActivity{
				{User: "bob", Kind: "kube_cluster", Name: "staging-gke", LastSeen: last, Count: 2},
			},
		},
	}
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig())
	found := false
	for _, f := range res.Findings {
		if f.ID == RuleDormantPrivilege && f.Role == "k8s-admin" && f.ResourceKind == "kube_cluster" {
			found = true
			if !strings.Contains(f.EvidenceSummary, "privileged kube access unused on 2 clusters") {
				t.Fatalf("expected collapsed kube wording: %s", f.EvidenceSummary)
			}
			if strings.Contains(f.EvidenceSummary, "holder(s)") {
				t.Fatalf("must use proper plural: %s", f.EvidenceSummary)
			}
			full := FindDormantOpts(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig(), DormantOptions{Full: true})
			for _, ff := range full.Findings {
				if ff.ID == RuleDormantPrivilege && ff.Role == "k8s-admin" {
					if !strings.Contains(ff.EvidenceSummary, "dev-local") || !strings.Contains(ff.EvidenceSummary, "prod-gke") {
						t.Fatalf("--full should list clusters: %s", ff.EvidenceSummary)
					}
				}
			}
		}
		if f.ID == RuleDormantPrivilege && f.Evidence["group"] != "" {
			t.Fatalf("must not report unused kube group from events: %+v", f)
		}
	}
	if !found {
		t.Fatalf("expected unused privileged kube access collapsed per role, got %+v", res.Findings)
	}
}

func TestDormantFindingOrder(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-30 * 24 * time.Hour)
	last := now.Add(-1 * 24 * time.Hour)
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{
			{Name: "bob", Roles: []string{"sre"}},
			{Name: "carol", Roles: []string{"sre"}},
			{Name: "dave", Roles: []string{"sre"}},
		},
		Roles: []snapshot.Role{{
			Name: "sre",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"bob", "root"},
				NodeLabels: map[string][]string{"*": {"*"}},
			},
		}},
		Nodes: []snapshot.Resource{{Kind: "node", Name: "n1", Hostname: "n1", Labels: map[string]string{"env": "prod"}}},
		Activity: &snapshot.Activity{
			Window: "30d", WindowDays: 30, From: from, To: now, EffectiveFrom: from, LogAvailableFrom: from,
			Users: []snapshot.UserActivity{
				{User: "bob", LastSeen: &last, EventCount: 2},
				{User: "dave", LastSeen: &last, EventCount: 1},
			},
			Resources: []snapshot.ResourceActivity{
				{User: "bob", Kind: "node", Name: "n1", Hostname: "n1", LastSeen: last, Count: 2, Logins: []string{"bob"}},
				{User: "dave", Kind: "app", Name: "grafana", LastSeen: last, Count: 1},
			},
		},
	}
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig())
	var ids []string
	for _, f := range res.Findings {
		if len(ids) == 0 || ids[len(ids)-1] != f.ID {
			ids = append(ids, f.ID)
		}
	}
	wantOrder := []string{RuleDormantUser, RuleDormantRole, RuleDormantPrivilege}
	// Filter want to those present
	var present []string
	have := map[string]bool{}
	for _, id := range ids {
		have[id] = true
	}
	for _, id := range wantOrder {
		if have[id] {
			present = append(present, id)
		}
	}
	if strings.Join(ids, ",") != strings.Join(present, ",") {
		t.Fatalf("order got %v want prefix of %v", ids, wantOrder)
	}
	// dave is dormant-role for sre (active but unused role) — privilege for dave/sre must be skipped
	for _, f := range res.Findings {
		if f.ID == RuleDormantPrivilege && f.Role == "sre" {
			for _, ex := range f.Examples {
				if ex == "dave" {
					t.Fatalf("dave already dormant-role must not appear in privilege: %+v", f)
				}
			}
		}
	}
}

func TestFindDormantPrivilegeLoginScoped(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-30 * 24 * time.Hour)
	last := now.Add(-1 * 24 * time.Hour)
	// bob used ubuntu on prod (role used) but never root there; root on out-of-scope
	// dev must not clear restricted privilege.
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{{Name: "bob", Roles: []string{"restricted", "broad"}}},
		Roles: []snapshot.Role{
			{
				Name: "restricted",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"ubuntu", "root"},
					NodeLabels: map[string][]string{"env": {"prod"}},
				},
			},
			{
				Name: "broad",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"ubuntu"},
					NodeLabels: map[string][]string{"env": {"dev"}},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "prod-1", Hostname: "prod-1", Labels: map[string]string{"env": "prod"}},
			{Kind: "node", Name: "dev-1", Hostname: "dev-1", Labels: map[string]string{"env": "dev"}},
		},
		Activity: &snapshot.Activity{
			Window: "30d", WindowDays: 30, From: from, To: now, EffectiveFrom: from, LogAvailableFrom: from,
			Users: []snapshot.UserActivity{{User: "bob", LastSeen: &last, EventCount: 2}},
			Resources: []snapshot.ResourceActivity{
				{User: "bob", Kind: "node", Name: "prod-1", Hostname: "prod-1", LastSeen: last, Count: 1, Logins: []string{"ubuntu"}},
				{User: "bob", Kind: "node", Name: "dev-1", Hostname: "dev-1", LastSeen: last, Count: 2, Logins: []string{"root", "ubuntu"}},
			},
		},
	}
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig())
	found := false
	for _, f := range res.Findings {
		if f.ID == RuleDormantPrivilege && f.Role == "restricted" && f.Evidence["login"] == "root" {
			found = true
		}
	}
	if !found {
		t.Fatalf("root on out-of-scope node must not clear restricted role privilege: %+v", res.Findings)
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
			Window: "90d", WindowDays: 90, From: from, To: now, EffectiveFrom: eff, LogAvailableFrom: eff,
			CoverageNote:  "audit log starts later than window",
			Users:         []snapshot.UserActivity{},
			Resources:     []snapshot.ResourceActivity{},
			EventsScanned: 1, // probe/other noise so we still evaluate
		},
	}
	// Need non-empty aggregates to evaluate findings — use a sentinel user activity for coverage path.
	snap.Activity.EventsScanned = 5
	snap.Activity.Users = []snapshot.UserActivity{{User: "other", EventCount: 1}}
	res := FindDormant(snap, &rbac.Evaluator{Snap: snap}, config.DefaultConfig())
	if !res.CoverageShort {
		t.Fatal("expected CoverageShort from LogAvailableFrom")
	}
	for _, f := range res.Findings {
		if f.Severity != SeverityInfo {
			t.Fatalf("low confidence must be info, got %s for %+v", f.Severity, f)
		}
	}
}

func TestCoverageQuietStartNotShort(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-90 * 24 * time.Hour)
	// Log available from window start, but first usage is recent.
	act := &snapshot.Activity{
		Window: "90d", From: from, To: now,
		LogAvailableFrom: from,
		EffectiveFrom:    now.Add(-5 * 24 * time.Hour), // oldest usage — must not imply short
	}
	if act.CoverageShort() {
		t.Fatal("quiet start of window must not mark CoverageShort when log is available")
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
			Window: "30d", WindowDays: 30, From: from, To: now, EffectiveFrom: from, LogAvailableFrom: from,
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

func TestFormatHolderList(t *testing.T) {
	names := []string{"a", "b", "c", "d", "e", "f", "g"}
	got := formatHolderList(names, false)
	if got != "a, b, c, d, e +2" {
		t.Fatalf("got %q", got)
	}
	if formatHolderList(names, true) != strings.Join(names, ", ") {
		t.Fatal("full should list all")
	}
}
