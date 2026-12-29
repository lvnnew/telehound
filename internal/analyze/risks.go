package analyze

import (
	"strings"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

const (
	RuleDangerousLogin     = "dangerous-login"
	RuleSystemMasters      = "system-masters"
	RuleDangerousKubeGroup = "dangerous-kube-group"
	RulePrivEscalation     = "priv-escalation"
	RuleImpersonate        = "impersonate"
	RuleSelfApproval       = "self-approval"
	RuleWildcardLabels     = "wildcard-labels"
	RuleWildcardDBUsers    = "wildcard-db-users"
	RuleWildcardLogin      = "wildcard-login"
)

type riskContext struct {
	cfg       effectiveRiskConfig
	disabled  map[string]struct{}
	ignore    []config.IgnoreRule
	overrides map[string]Severity
}

type effectiveRiskConfig struct {
	dangerousLogins        []string
	dangerousKubeGroups    []string
	escalationResources    map[string]struct{}
	escalationVerbs        map[string]struct{}
	wildcardLabelsSeverity Severity
}

// FindRisks scans the snapshot for configured security risks.
func FindRisks(snap *snapshot.Snapshot, cfg config.RiskConfig, eval *rbac.Evaluator) []Finding {
	if snap == nil {
		return nil
	}
	if eval == nil {
		eval = &rbac.Evaluator{Snap: snap}
	}
	ctx := newRiskContext(cfg)
	var out []Finding
	out = append(out, findDangerousLogins(ctx, eval)...)
	out = append(out, findDangerousKubeGroups(ctx, snap)...)
	out = append(out, findPrivEscalation(ctx, snap)...)
	out = append(out, findImpersonate(ctx, snap)...)
	out = append(out, findSelfApproval(ctx, snap)...)
	out = append(out, findWildcardLabels(ctx, snap)...)
	out = append(out, findWildcardDBUsers(ctx, snap)...)
	out = append(out, findWildcardLogins(ctx, snap)...)

	var filtered []Finding
	for _, f := range out {
		if ctx.isDisabled(f.ID) {
			continue
		}
		if ctx.isIgnored(f) {
			continue
		}
		f.Severity = ctx.applySeverity(f.ID, f.Severity)
		filtered = append(filtered, f)
	}
	SortFindings(filtered)
	return filtered
}

func newRiskContext(cfg config.RiskConfig) riskContext {
	def := config.DefaultConfig().Risks
	ctx := riskContext{
		cfg: effectiveRiskConfig{
			dangerousLogins:        coalesceSlice(cfg.DangerousLogins, def.DangerousLogins),
			dangerousKubeGroups:    coalesceSlice(cfg.DangerousKubeGroups, def.DangerousKubeGroups),
			wildcardLabelsSeverity: SeverityHigh,
		},
		disabled:  stringSet(cfg.DisabledRules),
		ignore:    cfg.Ignore,
		overrides: map[string]Severity{},
	}
	ctx.cfg.escalationResources = stringSet(coalesceSlice(cfg.EscalationResources, def.EscalationResources))
	ctx.cfg.escalationVerbs = stringSet(coalesceSlice(cfg.EscalationVerbs, def.EscalationVerbs))
	ws := cfg.WildcardLabelsSeverity
	if ws == "" {
		ws = def.WildcardLabelsSeverity
	}
	if sev, ok := parseSeverity(ws); ok {
		ctx.cfg.wildcardLabelsSeverity = sev
	}
	for id, s := range cfg.SeverityOverrides {
		if sev, ok := parseSeverity(s); ok {
			ctx.overrides[id] = sev
		}
	}
	return ctx
}

func coalesceSlice(a, def []string) []string {
	if len(a) > 0 {
		return a
	}
	return def
}

func stringSet(ss []string) map[string]struct{} {
	m := make(map[string]struct{}, len(ss))
	for _, s := range ss {
		m[strings.ToLower(s)] = struct{}{}
	}
	return m
}

func (ctx riskContext) isDisabled(id string) bool {
	_, ok := ctx.disabled[id]
	return ok
}

func (ctx riskContext) isIgnored(f Finding) bool {
	for _, rule := range ctx.ignore {
		if rule.ID != "" && rule.ID != f.ID {
			continue
		}
		if rule.User != "" && rule.User != f.User {
			continue
		}
		if rule.Role != "" && rule.Role != f.Role {
			continue
		}
		if rule.ID == "" && rule.User == "" && rule.Role == "" {
			continue
		}
		return true
	}
	return false
}

func (ctx riskContext) applySeverity(id string, def Severity) Severity {
	if o, ok := ctx.overrides[id]; ok {
		return o
	}
	return def
}

func findDangerousLogins(ctx riskContext, eval *rbac.Evaluator) []Finding {
	var out []Finding
	seen := make(map[string]struct{})
	for _, g := range eval.AccessMatrix() {
		for _, login := range g.Logins {
			if !matchesAnyPattern(login, ctx.cfg.dangerousLogins) {
				continue
			}
			key := g.User + "\x00" + g.Role + "\x00" + login + "\x00" + string(g.ResourceKind)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, Finding{
				ID:           RuleDangerousLogin,
				Severity:     SeverityCritical,
				Title:        "Dangerous login granted",
				Description:  "User may access a resource using a login considered high risk.",
				User:         g.User,
				Role:         g.Role,
				Resource:     g.ResourceName,
				ResourceKind: string(g.ResourceKind),
				Evidence: map[string]string{
					"login": login,
					"via":   g.Via,
				},
			})
		}
	}
	return out
}

func findDangerousKubeGroups(ctx riskContext, snap *snapshot.Snapshot) []Finding {
	var out []Finding
	seen := make(map[string]struct{})
	for _, role := range snap.Roles {
		for _, grp := range role.Allow.KubernetesGroups {
			if !matchesAnyPattern(grp, ctx.cfg.dangerousKubeGroups) {
				continue
			}
			key := role.Name + "\x00" + grp
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			id := RuleDangerousKubeGroup
			if grp == "system:masters" {
				id = RuleSystemMasters
			}
			out = append(out, Finding{
				ID:          id,
				Severity:    SeverityCritical,
				Title:       "Dangerous Kubernetes group in role",
				Description: "Role grants membership in a Kubernetes group considered cluster-admin equivalent.",
				Role:        role.Name,
				Evidence:    map[string]string{"kubernetes_group": grp},
			})
		}
	}
	return out
}

func findPrivEscalation(ctx riskContext, snap *snapshot.Snapshot) []Finding {
	var out []Finding
	for _, role := range snap.Roles {
		for _, rule := range role.Allow.Rules {
			if !ruleEscalates(rule, ctx.cfg.escalationResources, ctx.cfg.escalationVerbs) {
				continue
			}
			out = append(out, Finding{
				ID:          RulePrivEscalation,
				Severity:    SeverityCritical,
				Title:       "Privilege escalation rule",
				Description: "Role allow rule can modify Teleport resources that grant or change access.",
				Role:        role.Name,
				Evidence: map[string]string{
					"resources": strings.Join(rule.Resources, ","),
					"verbs":     strings.Join(rule.Verbs, ","),
				},
			})
		}
	}
	return out
}

func ruleEscalates(rule snapshot.Rule, resources, verbs map[string]struct{}) bool {
	if len(rule.Resources) == 0 || len(rule.Verbs) == 0 {
		return false
	}
	resMatch := false
	for _, r := range rule.Resources {
		if _, ok := resources[strings.ToLower(r)]; ok {
			resMatch = true
			break
		}
		if r == "*" {
			resMatch = true
			break
		}
	}
	if !resMatch {
		return false
	}
	for _, v := range rule.Verbs {
		vl := strings.ToLower(v)
		if _, ok := verbs[vl]; ok {
			return true
		}
		if v == "*" {
			return true
		}
	}
	return false
}

func findImpersonate(ctx riskContext, snap *snapshot.Snapshot) []Finding {
	var out []Finding
	for _, role := range snap.Roles {
		imp := role.Allow.Impersonate
		if imp == nil {
			continue
		}
		if len(imp.Users) == 0 && len(imp.Roles) == 0 {
			continue
		}
		ev := map[string]string{}
		if len(imp.Users) > 0 {
			ev["users"] = strings.Join(imp.Users, ",")
		}
		if len(imp.Roles) > 0 {
			ev["roles"] = strings.Join(imp.Roles, ",")
		}
		out = append(out, Finding{
			ID:          RuleImpersonate,
			Severity:    SeverityCritical,
			Title:       "Impersonation allowed",
			Description: "Role may impersonate other users or roles.",
			Role:        role.Name,
			Evidence:    ev,
		})
	}
	return out
}

func findSelfApproval(ctx riskContext, snap *snapshot.Snapshot) []Finding {
	var out []Finding
	for _, role := range snap.Roles {
		requested := collectRequestRoles(role.Allow.Request)
		reviewable := stringSet(role.Allow.ReviewRequests.Roles)
		if len(requested) == 0 || len(reviewable) == 0 {
			continue
		}
		var overlap []string
		for _, r := range requested {
			if _, ok := reviewable[strings.ToLower(r)]; ok {
				overlap = append(overlap, r)
			}
		}
		if len(overlap) == 0 {
			continue
		}
		out = append(out, Finding{
			ID:          RuleSelfApproval,
			Severity:    SeverityHigh,
			Title:       "Self-approval of access requests",
			Description: "Role can both request and approve the same target roles.",
			Role:        role.Name,
			Evidence: map[string]string{
				"roles": strings.Join(overlap, ","),
			},
		})
	}
	return out
}

func collectRequestRoles(req snapshot.RequestConditions) []string {
	var out []string
	out = append(out, req.Roles...)
	for _, m := range req.ClaimsToRoles {
		out = append(out, m.Roles...)
	}
	return out
}

func findWildcardLabels(ctx riskContext, snap *snapshot.Snapshot) []Finding {
	var out []Finding
	for _, role := range snap.Roles {
		checks := []struct {
			kind string
			sel  map[string][]string
		}{
			{"node", role.Allow.NodeLabels},
			{"kube_cluster", role.Allow.KubernetesLabels},
			{"db", role.Allow.DatabaseLabels},
			{"app", role.Allow.AppLabels},
		}
		for _, c := range checks {
			if !isWildcardSelector(c.sel) {
				continue
			}
			out = append(out, Finding{
				ID:           RuleWildcardLabels,
				Severity:     ctx.cfg.wildcardLabelsSeverity,
				Title:        "Wildcard label selector",
				Description:  "Role allow block matches all resources of a kind via *:* label selector.",
				Role:         role.Name,
				ResourceKind: c.kind,
				Evidence:     map[string]string{"selector": "*:*"},
			})
		}
	}
	return out
}

func isWildcardSelector(sel map[string][]string) bool {
	if len(sel) != 1 {
		return false
	}
	for k, vals := range sel {
		if k == "*" && len(vals) == 1 && vals[0] == "*" {
			return true
		}
	}
	return false
}

func findWildcardDBUsers(ctx riskContext, snap *snapshot.Snapshot) []Finding {
	var out []Finding
	for _, role := range snap.Roles {
		for _, u := range role.Allow.DatabaseUsers {
			if u == "*" {
				out = append(out, Finding{
					ID:          RuleWildcardDBUsers,
					Severity:    SeverityHigh,
					Title:       "Wildcard database user",
					Description: "Role allows any database user name.",
					Role:        role.Name,
					Evidence:    map[string]string{"db_users": "*"},
				})
				break
			}
		}
	}
	return out
}

func findWildcardLogins(ctx riskContext, snap *snapshot.Snapshot) []Finding {
	var out []Finding
	for _, role := range snap.Roles {
		if sliceContainsStar(role.Allow.Logins) || sliceContainsStar(role.Allow.WindowsDesktopLogins) {
			out = append(out, Finding{
				ID:          RuleWildcardLogin,
				Severity:    SeverityHigh,
				Title:       "Wildcard login",
				Description: "Role allows any SSH or Windows desktop login.",
				Role:        role.Name,
			})
		}
	}
	return out
}

func sliceContainsStar(ss []string) bool {
	for _, s := range ss {
		if s == "*" {
			return true
		}
	}
	return false
}

func matchesAnyPattern(value string, patterns []string) bool {
	for _, p := range patterns {
		if equalFoldLogin(p, value) {
			return true
		}
	}
	return false
}

// equalFoldLogin matches dangerous login/group names exactly.
// A pattern of "*" means the literal login "*", not "any login"
// (wildcard logins are covered by RuleWildcardLogin).
func equalFoldLogin(pattern, value string) bool {
	if pattern == "*" || value == "*" {
		return pattern == value
	}
	return strings.EqualFold(pattern, value)
}
