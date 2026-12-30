package diff

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestFindingStableIdentityNoDoubleCount(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	for i := range newSnap.Users {
		if newSnap.Users[i].Name == "alice" {
			newSnap.Users[i].Roles = append(newSnap.Users[i].Roles, "sre")
		}
	}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	var newF, resolved, changed int
	for _, c := range res.Changes {
		switch c.Kind {
		case KindFindingNew:
			newF++
		case KindFindingResolved:
			resolved++
		case KindFindingChanged:
			changed++
		}
	}
	// Same underlying dangerous-login / broad-privileged-grant should not appear as
	// both new and resolved solely because holder counts changed.
	if newF > 0 && resolved > 0 {
		// If both exist, they must be different stable keys — check titles don't pair the same rule+role as new+resolved from count-only drift.
		keysNew := map[string]bool{}
		for _, c := range res.Changes {
			if c.Kind == KindFindingNew {
				keysNew[c.Role+"|"+c.Kind] = true
			}
		}
		for _, c := range res.Changes {
			if c.Kind == KindFindingResolved && keysNew[c.Role+"|"+KindFindingNew] {
				// same role having new+resolved for privileged rules is the bug if evidence-only
				if c.Role == "sre" && (strings.Contains(c.Title, "dangerous-login") || strings.Contains(c.Title, "broad-privileged")) {
					t.Fatalf("count-only finding churn: new+resolved for %s", c.Title)
				}
			}
		}
	}
	privFindings := 0
	for _, c := range res.Changes {
		if c.Kind == KindFindingNew && c.Privileged {
			privFindings++
		}
	}
	if newF > 0 && resolved > 0 && changed == 0 {
		t.Fatalf("holder-count drift should be finding_changed, not new+resolved (new=%d resolved=%d)", newF, resolved)
	}
	if changed < 1 && newF == 0 {
		t.Fatalf("expected holder-count change as finding_changed or at least a new finding: %v", titles(res))
	}
	// Privileged access gain for sre assign should exist; findings should not also be privileged.
	hasPrivAccess := false
	for _, c := range res.Changes {
		if c.Kind == KindAccessGained && c.Privileged && c.Role == "sre" {
			hasPrivAccess = true
		}
	}
	if hasPrivAccess && privFindings > 0 {
		t.Fatalf("findings double-counted as privileged gains alongside access: privFindings=%d summary=%+v", privFindings, res.Summary)
	}
}

func TestDenyRemovalWidensPrivileged(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	// Add deny root on sre in OLD; remove it in NEW → privileged gain
	for i := range old.Roles {
		if old.Roles[i].Name == "sre" {
			old.Roles[i].Deny.Logins = []string{"root"}
		}
	}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range res.Changes {
		if c.Privileged && (strings.Contains(c.Title, "deny login root") ||
			(c.Kind == KindAccessGained && strings.Contains(c.Title, "login root"))) {
			found = true
		}
		if c.Kind == KindRoleChanged && c.Privileged && strings.Contains(c.Title, "deny login root") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected privileged gain from deny root removal: %v", titles(res))
	}
}

func TestRequestableAndImpersonatePrivileged(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	for i := range newSnap.Roles {
		if newSnap.Roles[i].Name == "developer" {
			newSnap.Roles[i].Allow.Request.Roles = []string{"sre"}
			newSnap.Roles[i].Allow.Impersonate = &snapshot.ImpersonateConditions{Roles: []string{"sre"}}
		}
	}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	var req, imp bool
	for _, c := range res.Changes {
		if c.Kind == KindRoleChanged && c.Role == "developer" && c.Privileged {
			if strings.Contains(c.Title, "requestable role sre") {
				req = true
			}
			if strings.Contains(c.Title, "impersonate") {
				imp = true
			}
		}
	}
	if !req || !imp {
		t.Fatalf("expected requestable+impersonate privileged: req=%v imp=%v titles=%v", req, imp, titles(res))
	}
}

func TestResourceMultiRoleOneLine(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	newSnap.Apps = append(newSnap.Apps, snapshot.Resource{
		Kind: "app", Name: "shared-app", Labels: map[string]string{"team": "eng", "env": "prod"},
	})
	// Make sre also match via wildcard app labels
	for i := range newSnap.Roles {
		if newSnap.Roles[i].Name == "sre" {
			newSnap.Roles[i].Allow.AppLabels = map[string][]string{"*": {"*"}}
		}
	}
	for i := range old.Roles {
		if old.Roles[i].Name == "sre" {
			old.Roles[i].Allow.AppLabels = map[string][]string{"*": {"*"}}
		}
	}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range res.Changes {
		if c.Cause == CauseResourceAdded && strings.Contains(c.Title, "shared-app") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("expected 1 grouped resource line, got %d: %v", n, titles(res))
	}
}

func TestAtomicSnapshotDirNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	p1, _, err := WriteTimestamped(dir, []byte(`{"a":1}`), 0)
	if err != nil {
		t.Fatal(err)
	}
	p2, _, err := WriteTimestamped(dir, []byte(`{"a":2}`), 0)
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 {
		t.Fatal("same-second write should not overwrite")
	}
	fi, err := os.Stat(p2)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("perms %v", fi.Mode().Perm())
	}
	b, _ := os.ReadFile(p1)
	if string(b) != `{"a":1}` {
		t.Fatalf("first file overwritten: %s", b)
	}
}

func TestBotRoleDetails(t *testing.T) {
	old := baseSnap()
	old.Bots = []snapshot.Bot{{Name: "ci", Roles: []string{"developer"}}}
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	newSnap.Bots = []snapshot.Bot{{Name: "ci", Roles: []string{"developer", "sre"}}}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range res.Changes {
		// Privileged bot role assign surfaces as access_gained (folded from bot_changed).
		if c.Privileged && c.Role == "sre" && (c.Kind == KindAccessGained || c.Kind == KindBotChanged) {
			found = true
		}
		if c.Kind == KindBotChanged && strings.Contains(c.Title, "roles +sre") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected bot role detail: %v", titles(res))
	}
}

func TestToolVersionWarningAndNormalize(t *testing.T) {
	old := baseSnap()
	old.Meta.ToolVersion = "0.2.0"
	old.Bots = []snapshot.Bot{{Name: "x"}} // missing user_name/status
	newSnap := baseSnap()
	newSnap.Meta.ToolVersion = "0.3.0"
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	newSnap.Bots = []snapshot.Bot{{Name: "x", UserName: "x", Status: "unknown"}}
	res, err := Compare(old, newSnap, Options{})
	if err != nil {
		t.Fatal(err)
	}
	warned := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "tool versions differ") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("expected tool version warning: %v", res.Warnings)
	}
	// Normalized bots should not show as changed solely for missing fields
	for _, c := range res.Changes {
		if c.Kind == KindBotChanged {
			t.Fatalf("unexpected bot change after normalize: %s", c.Title)
		}
	}
}

func TestFindingKeyIgnoresEvidence(t *testing.T) {
	a := analyze.Finding{ID: "dangerous-login", Role: "sre", Evidence: map[string]string{"login": "root"}, EvidenceSummary: "2 users"}
	b := analyze.Finding{ID: "dangerous-login", Role: "sre", Evidence: map[string]string{"login": "root"}, EvidenceSummary: "3 users"}
	if findingKey(a) != findingKey(b) {
		t.Fatal("evidence text must not affect key")
	}
}

func TestSnapshotDirKeepStillWorks(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		// force distinct names via WriteTimestamped disambiguation
		_, _, err := WriteTimestamped(dir, []byte(`{}`), 0)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	n, err := PruneSnapshotDir(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatalf("expected prune, got %d files left in %v", n, mustList(dir))
	}
}

func mustList(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestPreviousSnapshot(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "telehound-20250101-000000.json")
	b := filepath.Join(dir, "telehound-20250102-000000.json")
	_ = os.WriteFile(a, []byte(`{}`), 0o600)
	_ = os.WriteFile(b, []byte(`{}`), 0o600)
	prev, err := PreviousSnapshot(dir, b)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(prev, "20250101-000000.json") {
		t.Fatalf("prev=%s", prev)
	}
}

func TestRulesOnlyAdminRoleAssignIsPrivilegedGain(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	newSnap.Roles = append(newSnap.Roles, snapshot.Role{
		Name: "ops-admin",
		Allow: snapshot.RoleConditions{
			Rules: []snapshot.Rule{
				{Resources: []string{"role", "user"}, Verbs: []string{"create", "update", "delete"}},
			},
		},
	})
	old.Roles = append(old.Roles, newSnap.Roles[len(newSnap.Roles)-1]) // role exists in both
	for i := range newSnap.Users {
		if newSnap.Users[i].Name == "alice" {
			newSnap.Users[i].Roles = append(newSnap.Users[i].Roles, "ops-admin")
		}
	}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range res.Changes {
		if c.Kind == KindAccessGained && c.Privileged && c.Role == "ops-admin" &&
			strings.Contains(c.Title, "privilege-escalation") && strings.Contains(c.Title, "alice") {
			found = true
		}
		if c.Kind == KindUserChanged && strings.Contains(c.Title, "ops-admin") {
			t.Fatalf("expected rules-only assign as access, not bare user change: %s", c.Title)
		}
	}
	if !found {
		t.Fatalf("expected privileged access gain for ops-admin: %v summary=%+v", titles(res), res.Summary)
	}
	if res.Summary.PrivilegedGained < 1 {
		t.Fatalf("fail-on-privileged would miss this: %+v", res.Summary)
	}
}

func TestEditorPresetAssignIsAccessChange(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	editor := snapshot.Role{
		Name: "editor",
		Allow: snapshot.RoleConditions{
			Rules: []snapshot.Rule{
				{Resources: []string{"*"}, Verbs: []string{"read", "list"}},
			},
		},
	}
	old.Roles = append(old.Roles, editor)
	newSnap.Roles = append(newSnap.Roles, editor)
	for i := range newSnap.Users {
		if newSnap.Users[i].Name == "alice" {
			newSnap.Users[i].Roles = append(newSnap.Users[i].Roles, "editor")
		}
	}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range res.Changes {
		if c.Cause == CauseRoleAssigned && c.Role == "editor" && strings.Contains(c.Title, "alice") {
			found = true
		}
		if c.Kind == KindUserChanged && strings.Contains(c.Title, "editor") {
			t.Fatalf("editor assign should not be bare user change: %s", c.Title)
		}
	}
	if !found {
		t.Fatalf("expected access change for editor assign: %v", titles(res))
	}
}

func TestRoleAcquiresPrivEscWhileAssigned(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	for i := range newSnap.Roles {
		if newSnap.Roles[i].Name == "developer" {
			newSnap.Roles[i].Allow.Rules = []snapshot.Rule{
				{Resources: []string{"role"}, Verbs: []string{"create", "update"}},
			}
		}
	}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range res.Changes {
		if c.Kind == KindRoleChanged && c.Privileged && c.Role == "developer" &&
			strings.Contains(c.Title, "privilege-escalation") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected privileged role_changed for developer: %v", titles(res))
	}
}

func TestBotPrivilegedRoleAndHeaderTotals(t *testing.T) {
	old := baseSnap()
	old.Bots = []snapshot.Bot{{Name: "ci", Roles: []string{"developer"}}}
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	newSnap.Bots = []snapshot.Bot{{Name: "ci", Roles: []string{"developer", "sre"}}}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	priv := false
	for _, c := range res.Changes {
		if c.Privileged && (c.Kind == KindAccessGained || c.Kind == KindBotChanged) &&
			(strings.Contains(c.Title, "sre") || c.Role == "sre") {
			priv = true
		}
	}
	if !priv {
		t.Fatalf("expected privileged bot role gain: %v summary=%+v", titles(res), res.Summary)
	}
	if res.Summary.PrivilegedGained < 1 {
		t.Fatalf("privileged_gained=0: %+v", res.Summary)
	}
	line := summaryLine(res.Summary)
	if line == "no changes" {
		t.Fatalf("header said no changes while listing %d changes: %v", res.Summary.Total, titles(res))
	}
	if res.Summary.Total != len(res.Changes) {
		t.Fatalf("total %d != listed %d", res.Summary.Total, len(res.Changes))
	}
}

func TestBotAddedWithPrivilegedRole(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	newSnap.Bots = []snapshot.Bot{{Name: "deploy", Roles: []string{"sre"}}}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.PrivilegedGained < 1 {
		t.Fatalf("new bot with sre must be privileged: %v %+v", titles(res), res.Summary)
	}
}

func TestSnapshotSortSameSecondSuffix(t *testing.T) {
	dir := t.TempDir()
	names := []string{
		"telehound-20250101-120000.json",
		"telehound-20250101-120000-2.json",
		"telehound-20250101-120000-10.json",
		"telehound-20250101-120001.json",
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := ListSnapshotFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, len(files))
	for i, p := range files {
		got[i] = filepath.Base(p)
	}
	want := []string{
		"telehound-20250101-120001.json",
		"telehound-20250101-120000-10.json",
		"telehound-20250101-120000-2.json",
		"telehound-20250101-120000.json",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order=%v want %v", got, want)
	}
	oldP, newP, err := LatestPair(dir)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(newP) != "telehound-20250101-120001.json" || filepath.Base(oldP) != "telehound-20250101-120000-10.json" {
		t.Fatalf("latest pair old=%s new=%s", oldP, newP)
	}
}

func TestNextSnapshotSeqMaxPlusOne(t *testing.T) {
	dir := t.TempDir()
	stamp := "20250101-120000"
	_ = os.WriteFile(filepath.Join(dir, "telehound-"+stamp+".json"), []byte(`{}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "telehound-"+stamp+"-2.json"), []byte(`{}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "telehound-"+stamp+"-10.json"), []byte(`{}`), 0o600)
	if got := nextSnapshotSeq(dir, stamp); got != 11 {
		t.Fatalf("next seq=%d want 11", got)
	}
}

func TestTruncateAtWord(t *testing.T) {
	s := "login root on 8/10 nodes for 3 users (bob, kevin, sam); resources: bastion prod-db"
	got := truncateAtWord(s, 40)
	if strings.Contains(got, "reso…") && !strings.HasSuffix(got, "…") {
		t.Fatalf("bad truncate: %q", got)
	}
	if len([]rune(got)) > 40 {
		t.Fatalf("too long: %q (%d)", got, len([]rune(got)))
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("expected ellipsis: %q", got)
	}
	// Should not cut mid-word when a boundary exists.
	if strings.Contains(got, "resourc…") {
		t.Fatalf("cut mid-word: %q", got)
	}
}
