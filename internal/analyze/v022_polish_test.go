package analyze

import (
	"strings"
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestSortFindingsImpactThenName(t *testing.T) {
	findings := []Finding{
		{ID: RuleDangerousLogin, Severity: SeverityCritical, Role: "zeta", Count: 1, EvidenceSummary: "zeta"},
		{ID: RuleDangerousLogin, Severity: SeverityCritical, Role: "alpha", Count: 4, EvidenceSummary: "alpha-many"},
		{ID: RuleDangerousLogin, Severity: SeverityCritical, Role: "beta", Count: 4, EvidenceSummary: "beta"},
		{ID: RuleWildcardLabels, Severity: SeverityHigh, Role: "wide", Count: 1},
		{ID: RuleDangerousLogin, Severity: SeverityCritical, Role: "alpha", Count: 2, EvidenceSummary: "alpha-few"},
	}
	SortFindings(findings)
	got := make([]string, len(findings))
	for i, f := range findings {
		got[i] = f.ID + "/" + f.Role + "/" + f.EvidenceSummary
	}
	want := []string{
		RuleDangerousLogin + "/alpha/alpha-many",
		RuleDangerousLogin + "/beta/beta",
		RuleDangerousLogin + "/alpha/alpha-few",
		RuleDangerousLogin + "/zeta/zeta",
		RuleWildcardLabels + "/wide/",
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order %v, want %v", got, want)
		}
	}
	// Deterministic: second sort is identical.
	again := append([]Finding(nil), findings...)
	SortFindings(again)
	for i := range findings {
		if findings[i].Role != again[i].Role || findings[i].EvidenceSummary != again[i].EvidenceSummary {
			t.Fatalf("sort not deterministic")
		}
	}
}

func TestPresetByLabelAndExtendedNames(t *testing.T) {
	if !IsTeleportPreset("access-plugin") || !IsTeleportPreset("mcp-user") ||
		!IsTeleportPreset("device-admin") || !IsTeleportPreset("wildcard-workload-identity-issuer") ||
		!IsTeleportPreset("okta-requester") || !IsTeleportPreset("automatic-access-approver") {
		t.Fatal("expected extended preset names")
	}
	labeled := snapshot.Role{
		Name:   "cloud-custom-preset",
		Labels: map[string]string{"teleport.internal/resource-type": "preset"},
	}
	if !IsPresetRole(labeled) {
		t.Fatal("label teleport.internal/resource-type=preset should mark preset")
	}
	if IsPresetRole(snapshot.Role{Name: "billing-db-ro"}) {
		t.Fatal("custom role must not be preset")
	}

	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Roles: []snapshot.Role{
			labeled,
			{Name: "access-plugin", Allow: snapshot.RoleConditions{
				Rules: []snapshot.Rule{{Resources: []string{"role"}, Verbs: []string{"update"}}},
			}},
			{Name: "billing-db-ro", Allow: snapshot.RoleConditions{
				DatabaseLabels: map[string][]string{"name": {"billing-db"}},
				DatabaseUsers:  []string{"readonly"},
			}},
		},
	}
	findings := FindRisks(snap, config.DefaultConfig().Risks, &rbac.Evaluator{Snap: snap})
	var plugin, labeledFinding *Finding
	for i := range findings {
		if findings[i].Role == "access-plugin" && findings[i].ID == RulePrivEscalation {
			plugin = &findings[i]
		}
		if findings[i].Role == "cloud-custom-preset" {
			labeledFinding = &findings[i]
		}
	}
	if plugin == nil || !plugin.HasTag(TagPreset) {
		t.Fatalf("access-plugin should be tagged preset: %+v", plugin)
	}
	_ = labeledFinding
}

func TestUnassignedPresetNotOrphanAndRequestableNotOrphan(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"requester"}},
		},
		Roles: []snapshot.Role{
			{Name: "terraform-provider", Allow: snapshot.RoleConditions{
				Rules: []snapshot.Rule{{Resources: []string{"role"}, Verbs: []string{"create"}}},
			}},
			{Name: "requester", Allow: snapshot.RoleConditions{
				Request: snapshot.RequestConditions{Roles: []string{"shop-k8s-view"}},
			}},
			{Name: "shop-k8s-view", Allow: snapshot.RoleConditions{
				KubernetesLabels: map[string][]string{"app": {"shop"}},
				KubernetesGroups: []string{"view"},
			}},
			{Name: "billing-db-ro", Allow: snapshot.RoleConditions{
				DatabaseLabels: map[string][]string{"name": {"billing-db"}},
				DatabaseUsers:  []string{"readonly"},
			}},
			{
				Name:   "labeled-preset",
				Labels: map[string]string{"teleport.internal/resource-type": "preset"},
			},
		},
	}
	findings := FindOrphans(snap, &rbac.Evaluator{Snap: snap})
	orphans := map[string]bool{}
	for _, f := range findings {
		if f.ID == RuleOrphanRole {
			orphans[f.Role] = true
		}
	}
	for _, name := range []string{"terraform-provider", "shop-k8s-view", "labeled-preset"} {
		if orphans[name] {
			t.Fatalf("%s must not be orphan-role", name)
		}
	}
	if !orphans["billing-db-ro"] {
		t.Fatal("unassigned custom role billing-db-ro should be orphan-role")
	}
}

func TestPrivEscalationSubtractsUnconditionalDeny(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users:   []snapshot.User{{Name: "alice", Roles: []string{"mutate", "partial", "cond"}}},
		Roles: []snapshot.Role{
			{
				Name: "mutate",
				Allow: snapshot.RoleConditions{
					Rules: []snapshot.Rule{{Resources: []string{"role"}, Verbs: []string{"create", "update", "delete"}}},
				},
				Deny: snapshot.RoleConditions{
					Rules: []snapshot.Rule{{Resources: []string{"role"}, Verbs: []string{"create", "update", "delete"}}},
				},
			},
			{
				Name: "partial",
				Allow: snapshot.RoleConditions{
					Rules: []snapshot.Rule{{Resources: []string{"role"}, Verbs: []string{"create", "update"}}},
				},
				Deny: snapshot.RoleConditions{
					Rules: []snapshot.Rule{{Resources: []string{"role"}, Verbs: []string{"create"}}},
				},
			},
			{
				Name: "cond",
				Allow: snapshot.RoleConditions{
					Rules: []snapshot.Rule{{Resources: []string{"user"}, Verbs: []string{"delete"}}},
				},
				Deny: snapshot.RoleConditions{
					Rules: []snapshot.Rule{{Resources: []string{"user"}, Verbs: []string{"delete"}, Where: "true"}},
				},
			},
		},
	}
	findings := FindRisks(snap, config.DefaultConfig().Risks, &rbac.Evaluator{Snap: snap})
	got := map[string]Finding{}
	for _, f := range findings {
		if f.ID == RulePrivEscalation {
			got[f.Role] = f
		}
	}
	if _, ok := got["mutate"]; ok {
		t.Fatal("unconditional deny of all escalation verbs must cancel priv-escalation")
	}
	partial, ok := got["partial"]
	if !ok {
		t.Fatal("partial deny should leave remaining verbs")
	}
	if strings.Contains(partial.EvidenceSummary, "create") {
		t.Fatalf("denied verb create should be subtracted: %s", partial.EvidenceSummary)
	}
	if !strings.Contains(partial.EvidenceSummary, "update") {
		t.Fatalf("update should remain: %s", partial.EvidenceSummary)
	}
	if _, ok := got["cond"]; !ok {
		t.Fatal("conditional deny with where must not cancel priv-escalation")
	}
}

func TestUnassignedPresetRiskDropsToInfo(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users:   []snapshot.User{{Name: "alice", Roles: []string{"ssh-prod-web"}}},
		Roles: []snapshot.Role{
			{Name: "ssh-prod-web", Allow: snapshot.RoleConditions{
				Logins:     []string{"ubuntu"},
				NodeLabels: map[string][]string{"tier": {"web"}},
			}},
			{Name: "terraform-provider", Allow: snapshot.RoleConditions{
				Rules: []snapshot.Rule{{Resources: []string{"role", "user", "token"}, Verbs: []string{"create", "update", "delete"}}},
			}},
			{Name: "custom-admin", Allow: snapshot.RoleConditions{
				Rules: []snapshot.Rule{{Resources: []string{"role"}, Verbs: []string{"update"}}},
			}},
			{Name: "requester", Allow: snapshot.RoleConditions{
				Request: snapshot.RequestConditions{Roles: []string{"requestable-admin"}},
			}},
			{Name: "requestable-admin", Allow: snapshot.RoleConditions{
				Rules: []snapshot.Rule{{Resources: []string{"user"}, Verbs: []string{"delete"}}},
			}},
		},
		Nodes: []snapshot.Resource{{Kind: "node", Name: "n1", Labels: map[string]string{"tier": "web"}}},
	}
	snap.Users[0].Roles = append(snap.Users[0].Roles, "requester")
	findings := FindRisks(snap, config.DefaultConfig().Risks, &rbac.Evaluator{Snap: snap})
	var tf, custom, req *Finding
	for i := range findings {
		if findings[i].ID != RulePrivEscalation {
			continue
		}
		switch findings[i].Role {
		case "terraform-provider":
			tf = &findings[i]
		case "custom-admin":
			custom = &findings[i]
		case "requestable-admin":
			req = &findings[i]
		}
	}
	if tf == nil {
		t.Fatal("expected terraform-provider priv-escalation")
	}
	if tf.Severity != SeverityInfo || !tf.HasTag(TagUnassigned) || !tf.HasTag(TagPreset) {
		t.Fatalf("unassigned preset: sev=%s tags=%v", tf.Severity, tf.Tags)
	}
	if custom == nil {
		t.Fatal("expected custom-admin priv-escalation")
	}
	if custom.Severity != SeverityCritical {
		t.Fatalf("custom unassigned severity %s, want critical", custom.Severity)
	}
	if !custom.HasTag(TagUnassigned) {
		t.Fatal("custom unassigned role should be tagged unassigned")
	}
	if req == nil {
		t.Fatal("expected requestable-admin finding")
	}
	if req.HasTag(TagUnassigned) {
		t.Fatal("requestable role must not be tagged unassigned")
	}
}

func TestDangerousLoginFoldsBroadPrivilegedGrant(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"sre"}, Traits: map[string][]string{"logins": {"root"}}},
		},
		Roles: []snapshot.Role{
			{
				Name: "sre",
				Allow: snapshot.RoleConditions{
					Logins:           []string{"root"},
					NodeLabels:       map[string][]string{"*": {"*"}},
					KubernetesLabels: map[string][]string{"*": {"*"}},
					KubernetesGroups: []string{"system:masters"},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Hostname: "n1.example", Labels: map[string]string{"env": "prod"}},
			{Kind: "node", Name: "n2", Hostname: "n2.example", Labels: map[string]string{"env": "prod"}},
		},
		KubeClusters: []snapshot.Resource{
			{Kind: "kube_cluster", Name: "kube-1", Labels: map[string]string{"env": "prod"}},
		},
	}
	findings := FindRisks(snap, config.DefaultConfig().Risks, &rbac.Evaluator{Snap: snap})
	var dl, bpgNode, bpgKube int
	var dlFinding Finding
	for _, f := range findings {
		switch f.ID {
		case RuleDangerousLogin:
			dl++
			dlFinding = f
		case RuleBroadPrivilegedGrant:
			if f.ResourceKind == "node" {
				bpgNode++
			}
			if f.ResourceKind == "kube_cluster" {
				bpgKube++
			}
		}
	}
	if dl != 1 {
		t.Fatalf("want 1 dangerous-login, got %d", dl)
	}
	if bpgNode != 0 {
		t.Fatalf("overlapping node broad-privileged-grant should be folded, got %d", bpgNode)
	}
	if bpgKube != 1 {
		t.Fatalf("kube broad-privileged-grant should remain, got %d", bpgKube)
	}
	if dlFinding.Severity != SeverityCritical {
		t.Fatalf("kept finding severity %s", dlFinding.Severity)
	}
	if !strings.Contains(dlFinding.EvidenceSummary, "2/2") {
		t.Fatalf("expected coverage folded into evidence: %s", dlFinding.EvidenceSummary)
	}
}

func TestUnusedRoleEvidenceShowsSelector(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users:   []snapshot.User{{Name: "alice", Roles: []string{"web-dev"}}},
		Roles: []snapshot.Role{{
			Name: "web-dev",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"ubuntu"},
				NodeLabels: map[string][]string{"env": {"dev"}, "tier": {"web"}},
			},
		}},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Labels: map[string]string{"env": "prod", "tier": "web"}},
		},
	}
	findings := FindOrphans(snap, &rbac.Evaluator{Snap: snap})
	var unused *Finding
	for i := range findings {
		if findings[i].ID == RuleUnusedRole && findings[i].Role == "web-dev" {
			unused = &findings[i]
		}
	}
	if unused == nil {
		t.Fatal("expected unused-role")
	}
	if unused.EvidenceSummary != "no nodes match env=dev, tier=web" {
		t.Fatalf("evidence %q", unused.EvidenceSummary)
	}
}

func TestStaleBotIgnoresMigratedUserNameInStatus(t *testing.T) {
	captured := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{CapturedAt: captured},
		Bots: []snapshot.Bot{
			{Name: "ci", Status: "bot-ci"},
			{Name: "off", Status: "inactive"},
		},
	}
	snap.NormalizeBots()
	if snap.Bots[0].UserName != "bot-ci" || snap.Bots[0].Status != "" {
		t.Fatalf("compat migrate: %+v", snap.Bots[0])
	}
	findings := FindOrphans(snap, &rbac.Evaluator{Snap: snap})
	for _, f := range findings {
		if f.ID == RuleStaleBot && f.User == "ci" {
			t.Fatalf("user name in Status must not count as inactive: %+v", f)
		}
	}
	var inactive bool
	for _, f := range findings {
		if f.ID == RuleStaleBot && f.User == "off" {
			inactive = true
		}
	}
	if !inactive {
		t.Fatal("expected stale-bot for inactive status")
	}
}

func TestBotAccessDoesNotInflateRiskFindings(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"ssh-prod-web"}, Traits: map[string][]string{"logins": {"ubuntu"}}},
		},
		Roles: []snapshot.Role{
			{Name: "ssh-prod-web", Allow: snapshot.RoleConditions{
				Logins:     []string{"ubuntu"},
				NodeLabels: map[string][]string{"tier": {"web"}},
			}},
			{Name: "root-all", Allow: snapshot.RoleConditions{
				Logins:     []string{"root"},
				NodeLabels: map[string][]string{"*": {"*"}},
			}},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Hostname: "n1.example", Labels: map[string]string{"tier": "web"}},
		},
		Bots: []snapshot.Bot{
			{Name: "ci", UserName: "bot-ci", Roles: []string{"root-all"}},
		},
	}
	eval := &rbac.Evaluator{Snap: snap}
	findings := FindRisks(snap, config.DefaultConfig().Risks, eval)
	for _, f := range findings {
		if f.ID == RuleDangerousLogin && f.Role == "root-all" {
			t.Fatalf("bot-only grants must not create dangerous-login findings: %+v", f)
		}
	}
	grants := eval.WhatCan("bot-ci")
	if len(grants) == 0 {
		t.Fatal("what-can should evaluate bot roles")
	}
	foundVia := false
	for _, g := range grants {
		if strings.Contains(g.Via, "via bot impersonation") {
			foundVia = true
		}
	}
	if !foundVia {
		t.Fatalf("bot grants should be marked via bot impersonation: %+v", grants)
	}
}

func TestDangerousLoginCoverageInline(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Roles: []snapshot.Role{{
			Name: "break-glass",
			Allow: snapshot.RoleConditions{
				Logins:     []string{"root"},
				NodeLabels: map[string][]string{"*": {"*"}},
			},
		}},
		Users: []snapshot.User{{Name: "alice", Roles: []string{"break-glass"}, Traits: map[string][]string{"logins": {"root"}}}},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Hostname: "n1.example", Labels: map[string]string{"env": "prod"}},
			{Kind: "node", Name: "n2", Hostname: "n2.example", Labels: map[string]string{"env": "prod"}},
		},
	}
	eval := &rbac.Evaluator{Snap: snap}
	findings := FindRisks(snap, config.DefaultConfig().Risks, eval)
	var dl *Finding
	for i := range findings {
		if findings[i].ID == RuleDangerousLogin {
			dl = &findings[i]
			break
		}
	}
	if dl == nil {
		t.Fatal("expected dangerous-login")
	}
	if !strings.Contains(dl.EvidenceSummary, "login root on 2/2 nodes") {
		t.Fatalf("want inline coverage up front, got %q", dl.EvidenceSummary)
	}
	if strings.Contains(dl.EvidenceSummary, "; coverage ") {
		t.Fatalf("trailing coverage suffix should be gone: %q", dl.EvidenceSummary)
	}
}
