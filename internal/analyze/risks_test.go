package analyze

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func riskTestSnap() *snapshot.Snapshot {
	return &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta: snapshot.Meta{
			ClusterName: "test",
		},
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"ssh-root"}, Traits: map[string][]string{"logins": {"root"}}},
			{Name: "bob", Roles: []string{"kube-admin"}},
		},
		Roles: []snapshot.Role{
			{
				Name: "ssh-root",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"{{internal.logins}}"},
					NodeLabels: map[string][]string{"env": {"prod"}},
				},
			},
			{
				Name: "kube-admin",
				Allow: snapshot.RoleConditions{
					KubernetesLabels: map[string][]string{"*": {"*"}},
					KubernetesGroups: []string{"system:masters"},
				},
			},
			{
				Name: "editor",
				Allow: snapshot.RoleConditions{
					Rules: []snapshot.Rule{
						{Resources: []string{"role"}, Verbs: []string{"create", "read"}},
					},
				},
			},
			{
				Name: "approver",
				Allow: snapshot.RoleConditions{
					Request: snapshot.RequestConditions{
						Roles: []string{"access", "editor"},
					},
					ReviewRequests: snapshot.ReviewConditions{
						Roles: []string{"editor"},
					},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "prod-1", Labels: map[string]string{"env": "prod"}},
		},
		KubeClusters: []snapshot.Resource{
			{Kind: "kube_cluster", Name: "main", Labels: map[string]string{"region": "us"}},
		},
	}
}

func TestFindRisksDangerousLogin(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	cfg := config.DefaultConfig().Risks
	cfg.DangerousLogins = []string{"root"}

	findings := FindRisks(snap, cfg, ev)
	var found bool
	for _, f := range findings {
		if f.ID == RuleDangerousLogin && f.Role == "ssh-root" {
			found = true
			if !strings.Contains(f.EvidenceSummary, "root") {
				t.Fatalf("evidence %q", f.EvidenceSummary)
			}
			if !strings.Contains(f.EvidenceSummary, "alice") {
				t.Fatalf("expected user in evidence %q", f.EvidenceSummary)
			}
		}
	}
	if !found {
		t.Fatalf("findings %v", findings)
	}
}

func TestFindRisksSystemMasters(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	findings := FindRisks(snap, config.RiskConfig{}, ev)
	var found bool
	for _, f := range findings {
		if f.ID == RuleSystemMasters && f.Role == "kube-admin" {
			found = true
		}
	}
	if !found {
		t.Fatalf("findings %v", findings)
	}
}

func TestFindRisksPrivEscalation(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	findings := FindRisks(snap, config.RiskConfig{}, ev)
	var found bool
	for _, f := range findings {
		if f.ID == RulePrivEscalation && f.Role == "editor" {
			found = true
			if !f.HasTag(TagPreset) {
				t.Fatal("editor should be tagged preset")
			}
			if !strings.Contains(f.EvidenceSummary, "role") {
				t.Fatalf("evidence %q", f.EvidenceSummary)
			}
		}
	}
	if !found {
		t.Fatalf("findings %v", findings)
	}
}

func TestFindRisksSelfApproval(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	findings := FindRisks(snap, config.RiskConfig{}, ev)
	var found bool
	for _, f := range findings {
		if f.ID == RuleSelfApproval && f.Role == "approver" {
			found = true
			if f.Evidence["roles"] != "editor" {
				t.Fatalf("evidence %v", f.Evidence)
			}
		}
	}
	if !found {
		t.Fatalf("findings %v", findings)
	}
}

func TestFindRisksIgnore(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	cfg := config.DefaultConfig().Risks
	cfg.DangerousLogins = []string{"root"}
	cfg.Ignore = []config.IgnoreRule{
		{ID: RuleDangerousLogin, User: "alice"},
	}

	findings := FindRisks(snap, cfg, ev)
	for _, f := range findings {
		if f.ID == RuleDangerousLogin && f.User == "alice" {
			t.Fatalf("expected ignore, got %v", f)
		}
	}
}

func TestFindRisksDisabledRule(t *testing.T) {
	snap := riskTestSnap()
	ev := &rbac.Evaluator{Snap: snap}
	cfg := config.RiskConfig{DisabledRules: []string{RuleSelfApproval}}

	findings := FindRisks(snap, cfg, ev)
	for _, f := range findings {
		if f.ID == RuleSelfApproval {
			t.Fatal("self-approval should be disabled")
		}
	}
}

func TestPrivEscalationIgnoresListReadOnly(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{ClusterName: "t"},
		Roles: []snapshot.Role{
			{
				Name: "metrics-reader",
				Allow: snapshot.RoleConditions{
					Rules: []snapshot.Rule{
						{Resources: []string{"role", "user", "token", "*"}, Verbs: []string{"list", "read"}},
					},
				},
			},
		},
	}
	findings := FindRisks(snap, config.DefaultConfig().Risks, &rbac.Evaluator{Snap: snap})
	for _, f := range findings {
		if f.ID == RulePrivEscalation {
			t.Fatalf("list/read-only role must not escalate: %+v", f)
		}
	}
}

func loadNoiseFixture(t *testing.T) *snapshot.Snapshot {
	t.Helper()
	path := filepath.Join("testdata", "noise_cluster.json")
	snap, err := snapshot.Load(path)
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	return snap
}

func TestNoiseFixtureAggregationAndFP(t *testing.T) {
	snap := loadNoiseFixture(t)
	ev := &rbac.Evaluator{Snap: snap}
	findings := FindRisks(snap, config.DefaultConfig().Risks, ev)

	// dangerous-login: one row per (role, login); alice appears via sre + break-glass
	var dlRoles []string
	for _, f := range findings {
		if f.ID != RuleDangerousLogin {
			continue
		}
		dlRoles = append(dlRoles, f.Role)
		if f.Count < 1 {
			t.Fatalf("expected users in count: %q", f.EvidenceSummary)
		}
		if !strings.Contains(f.EvidenceSummary, "root") || !strings.Contains(f.EvidenceSummary, "alice") {
			t.Fatalf("evidence missing detail: %q", f.EvidenceSummary)
		}
		if f.Fix == "" {
			t.Fatal("expected fix hint")
		}
	}
	if len(dlRoles) != 2 {
		t.Fatalf("want 2 dangerous-login rows (sre, break-glass), got %v", dlRoles)
	}

	// editor: one priv-escalation row, preset tagged
	var editorPE int
	for _, f := range findings {
		if f.ID == RulePrivEscalation && f.Role == "editor" {
			editorPE++
			if !f.HasTag(TagPreset) {
				t.Fatal("editor should be preset")
			}
			if f.Count < 2 {
				t.Fatalf("editor should aggregate multiple rules, count=%d", f.Count)
			}
			if !strings.Contains(f.EvidenceSummary, "role") {
				t.Fatalf("evidence %q", f.EvidenceSummary)
			}
		}
	}
	if editorPE != 1 {
		t.Fatalf("want 1 priv-escalation for editor, got %d", editorPE)
	}

	// app-reader list/read only: no priv-escalation
	for _, f := range findings {
		if f.ID == RulePrivEscalation && f.Role == "app-reader" {
			t.Fatalf("app-reader must not priv-escalate: %+v", f)
		}
	}

	// telehound-reader: wildcard-labels suppressed by built-in ignore
	for _, f := range findings {
		if f.ID == RuleWildcardLabels && f.Role == "telehound-reader" {
			t.Fatalf("telehound-reader wildcard should be ignored: %+v", f)
		}
	}

	// access preset wildcard: info, not high
	var accessWL *Finding
	for i := range findings {
		if findings[i].ID == RuleWildcardLabels && findings[i].Role == "access" {
			accessWL = &findings[i]
		}
	}
	if accessWL == nil {
		t.Fatal("expected wildcard-labels on access preset")
	}
	if accessWL.Severity != SeverityInfo {
		t.Fatalf("access wildcard severity %s, want info", accessWL.Severity)
	}
	if !accessWL.HasTag(TagPreset) {
		t.Fatal("access should be tagged preset")
	}

	// list-access-request-resources: info + preset
	var listAR *Finding
	for i := range findings {
		if findings[i].ID == RuleWildcardLabels && findings[i].Role == "list-access-request-resources" {
			listAR = &findings[i]
		}
	}
	if listAR == nil {
		t.Fatal("expected wildcard on list-access-request-resources")
	}
	if listAR.Severity != SeverityInfo || !listAR.HasTag(TagPreset) {
		t.Fatalf("list-access-request-resources: sev=%s tags=%v", listAR.Severity, listAR.Tags)
	}

	// app-reader wildcard without interactive grants: info
	var appReaderWL *Finding
	for i := range findings {
		if findings[i].ID == RuleWildcardLabels && findings[i].Role == "app-reader" {
			appReaderWL = &findings[i]
		}
	}
	if appReaderWL == nil {
		t.Fatal("expected wildcard on app-reader")
	}
	if appReaderWL.Severity != SeverityInfo {
		t.Fatalf("app-reader wildcard sev %s want info", appReaderWL.Severity)
	}

	// bot-deploy in-scope impersonate suppressed; bot-wild flagged
	for _, f := range findings {
		if f.ID == RuleImpersonate && f.Role == "bot-deploy" {
			t.Fatalf("in-scope bot impersonate should be suppressed: %+v", f)
		}
	}
	var wild *Finding
	for i := range findings {
		if findings[i].ID == RuleImpersonate && findings[i].Role == "bot-wild" {
			wild = &findings[i]
		}
	}
	if wild == nil {
		t.Fatal("bot-wild wildcard impersonate should be flagged")
	}
	if !wild.HasTag(TagBot) {
		t.Fatal("bot-wild should have bot tag")
	}

	// terraform-provider: priv-escalation with preset tag
	var tf *Finding
	for i := range findings {
		if findings[i].ID == RulePrivEscalation && findings[i].Role == "terraform-provider" {
			tf = &findings[i]
		}
	}
	if tf == nil || !tf.HasTag(TagPreset) {
		t.Fatalf("terraform-provider priv-escalation preset missing: %+v", tf)
	}
	if tf.Severity != SeverityInfo || !tf.HasTag(TagUnassigned) {
		t.Fatalf("unassigned terraform-provider should be info+unassigned: sev=%s tags=%v", tf.Severity, tf.Tags)
	}

	for _, f := range findings {
		if f.ID == RuleBroadPrivilegedGrant && (f.ResourceKind == "node" || f.ResourceKind == "windows_desktop") {
			t.Fatalf("node/desktop BPG should fold into dangerous-login: %+v", f)
		}
	}
}

func TestNoiseFixtureGolden(t *testing.T) {
	snap := loadNoiseFixture(t)
	findings := FindRisks(snap, config.DefaultConfig().Risks, &rbac.Evaluator{Snap: snap})
	var b strings.Builder
	for _, f := range findings {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", f.Severity, f.ID, f.Subject(), f.EvidenceSummary)
	}
	got := b.String()
	wantPath := filepath.Join("testdata", "noise_risks.golden.txt")
	wantBytes, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	want := string(wantBytes)
	if got != want {
		t.Fatalf("golden mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func TestIgnorePresets(t *testing.T) {
	snap := loadNoiseFixture(t)
	cfg := config.DefaultConfig().Risks
	cfg.IgnorePresets = true
	findings := FindRisks(snap, cfg, &rbac.Evaluator{Snap: snap})
	for _, f := range findings {
		if f.HasTag(TagPreset) {
			t.Fatalf("ignore_presets left %s on %s", f.ID, f.Subject())
		}
	}
}

func TestFilterAndSummarize(t *testing.T) {
	snap := loadNoiseFixture(t)
	findings := FindRisks(snap, config.DefaultConfig().Risks, &rbac.Evaluator{Snap: snap})
	filtered := FilterFindings(findings, RuleDangerousLogin, "alice")
	if len(filtered) != 2 {
		t.Fatalf("filter got %d, want 2 role rows mentioning alice", len(filtered))
	}
	sum := SummarizeByRule(findings)
	if len(sum) == 0 {
		t.Fatal("empty summary")
	}
}
