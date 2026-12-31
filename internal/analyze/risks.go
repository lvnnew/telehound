package analyze

import (
	"fmt"
	"sort"
	"strconv"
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
	snap          *snapshot.Snapshot
	cfg           effectiveRiskConfig
	disabled      map[string]struct{}
	ignore        []config.IgnoreRule
	overrides     map[string]Severity
	ignorePresets bool
	bots          map[string]botInfo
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
	ctx := newRiskContext(cfg, snap)
	var out []Finding
	out = append(out, findDangerousLogins(ctx, eval)...)
	out = append(out, findDangerousKubeGroups(ctx, snap)...)
	out = append(out, findPrivEscalation(ctx, snap)...)
	out = append(out, findImpersonate(ctx, snap)...)
	out = append(out, findSelfApproval(ctx, snap)...)
	out = append(out, findWildcardLabels(ctx, snap)...)
	out = append(out, findWildcardDBUsers(ctx, snap)...)
	out = append(out, findWildcardLogins(ctx, snap)...)
	out = append(out, findShadowedRoles(ctx, snap, eval)...)
	out = append(out, findBroadPrivilegedGrant(ctx, snap, eval)...)

	var filtered []Finding
	for _, f := range out {
		if ctx.isDisabled(f.ID) {
			continue
		}
		if ctx.isIgnored(f) {
			continue
		}
		if ctx.ignorePresets && f.HasTag(TagPreset) {
			continue
		}
		f.Severity = ctx.applySeverity(f.ID, f.Severity)
		if f.Fix == "" {
			f.Fix = fixFor(f.ID)
		}
		filtered = append(filtered, f)
	}
	filtered = collapseDangerousLoginDuplicates(filtered)
	filtered = applyUnassignedRoleTags(ctx, snap, filtered)
	SortFindings(filtered)
	return filtered
}

func newRiskContext(cfg config.RiskConfig, snap *snapshot.Snapshot) riskContext {
	def := config.DefaultConfig().Risks
	ctx := riskContext{
		snap: snap,
		cfg: effectiveRiskConfig{
			dangerousLogins:        coalesceSlice(cfg.DangerousLogins, def.DangerousLogins),
			dangerousKubeGroups:    coalesceSlice(cfg.DangerousKubeGroups, def.DangerousKubeGroups),
			wildcardLabelsSeverity: SeverityHigh,
		},
		disabled:      stringSet(cfg.DisabledRules),
		ignore:        append(builtinIgnoreRules(), cfg.Ignore...),
		overrides:     map[string]Severity{},
		ignorePresets: cfg.IgnorePresets,
		bots:          indexBots(snap),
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

func builtinIgnoreRules() []config.IgnoreRule {
	return []config.IgnoreRule{
		{ID: RuleWildcardLabels, Role: "telehound-reader"},
	}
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

func applyUnassignedRoleTags(ctx riskContext, snap *snapshot.Snapshot, findings []Finding) []Finding {
	if snap == nil {
		return findings
	}
	assigned := rolesAssigned(snap)
	requestable := rolesRequestable(snap)
	roleByName := map[string]snapshot.Role{}
	for _, r := range snap.Roles {
		roleByName[r.Name] = r
	}
	for i, f := range findings {
		if f.Role == "" {
			continue
		}
		if assigned[f.Role] || requestable[f.Role] {
			continue
		}
		role, ok := roleByName[f.Role]
		preset := f.HasTag(TagPreset) || (ok && IsPresetRole(role)) || IsTeleportPreset(f.Role)
		findings[i].Tags = withTag(findings[i].Tags, TagUnassigned)
		if preset && isRuleBasedRisk(f.ID) {
			// Rule-based risks on unused cluster presets are informational.
			findings[i].Severity = SeverityInfo
		}
	}
	_ = ctx
	return findings
}

func isRuleBasedRisk(id string) bool {
	switch id {
	case RulePrivEscalation:
		return true
	default:
		return false
	}
}

func findDangerousLogins(ctx riskContext, eval *rbac.Evaluator) []Finding {
	type groupKey struct{ role, login, kind string }
	type agg struct {
		users map[string]struct{}
		res   map[string]struct{}
	}
	groups := map[groupKey]*agg{}
	var order []groupKey
	seen := make(map[string]struct{})
	eval.EachAssignedGrant(func(g rbac.Grant) bool {
		if g.Denied || g.Uncertain {
			return true
		}
		for _, login := range g.Logins {
			if !matchesAnyPattern(login, ctx.cfg.dangerousLogins) {
				continue
			}
			dedupe := g.User + "\x00" + g.Role + "\x00" + login + "\x00" + string(g.ResourceKind) + "\x00" + g.ResourceName
			if _, ok := seen[dedupe]; ok {
				continue
			}
			seen[dedupe] = struct{}{}
			k := groupKey{role: g.Role, login: login, kind: string(g.ResourceKind)}
			a, ok := groups[k]
			if !ok {
				a = &agg{users: map[string]struct{}{}, res: map[string]struct{}{}}
				groups[k] = a
				order = append(order, k)
			}
			a.users[g.User] = struct{}{}
			a.res[g.ResourceName] = struct{}{}
		}
		return true
	})

	var out []Finding
	for _, k := range order {
		a := groups[k]
		users := uniqueSorted(keys(a.users))
		resNames := uniqueSorted(keys(a.res))
		display := make([]string, len(resNames))
		for i, name := range resNames {
			if ctx.snap != nil {
				display[i] = ctx.snap.DisplayNameFor(k.kind, name)
			} else {
				display[i] = name
			}
		}
		userWord := "users"
		if len(users) == 1 {
			userWord = "user"
		}
		total := resourceKindTotal(ctx.snap, k.kind)
		scope := fmt.Sprintf("%d %s", len(resNames), kindPlural(k.kind, len(resNames)))
		if total > 0 {
			scope = fmt.Sprintf("%d/%d %s", len(resNames), total, kindPlural(k.kind, total))
		}
		summary := fmt.Sprintf("role %s: login %s on %s for %d %s (%s)",
			k.role, k.login, scope, len(users), userWord, summarizeNames(users, exampleTopN))
		if len(display) > 0 {
			summary += "; resources: " + summarizeNames(display, resourceExampleN)
		}
		examples := append([]string(nil), users...)
		if len(examples) > exampleTopN {
			examples = examples[:exampleTopN]
		}
		ev := map[string]string{
			"summary": summary,
			"login":   k.login,
			"role":    k.role,
			"users":   strings.Join(users, ","),
			"count":   strconv.Itoa(len(users)),
			"covered": strconv.Itoa(len(resNames)),
		}
		if total > 0 {
			ev["total"] = strconv.Itoa(total)
			ev["coverage"] = fmt.Sprintf("%d/%d %s", len(resNames), total, kindPlural(k.kind, total))
		}
		out = append(out, Finding{
			ID:              RuleDangerousLogin,
			Severity:        SeverityCritical,
			Title:           "Dangerous login granted",
			Description:     "Users may access resources using a login considered high risk via the same role.",
			Role:            k.role,
			ResourceKind:    k.kind,
			Tags:            tagsForRoleName(ctx.snap, k.role),
			EvidenceSummary: summary,
			Fix:             fixFor(RuleDangerousLogin),
			Count:           len(users),
			Examples:        examples,
			Evidence:        ev,
		})
	}
	return out
}

func resourceKindTotal(snap *snapshot.Snapshot, kind string) int {
	if snap == nil {
		return 0
	}
	switch kind {
	case "node":
		return len(snap.Nodes)
	case "windows_desktop":
		return len(snap.WindowsDesktops)
	case "kube_cluster":
		return len(snap.KubeClusters)
	case "db":
		return len(snap.Databases)
	case "app":
		return len(snap.Apps)
	default:
		return 0
	}
}

func keys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func findDangerousKubeGroups(ctx riskContext, snap *snapshot.Snapshot) []Finding {
	var out []Finding
	seen := make(map[string]struct{})
	for _, role := range snap.Roles {
		// Subtract the same role's deny kubernetes_groups (Teleport deny OR /
		// attribute subtraction). A role that allows system:masters but denies
		// it must not fire system-masters / dangerous-kube-group.
		groups := rbac.FilterPrincipals(role.Allow.KubernetesGroups, role.Deny.KubernetesGroups)
		for _, grp := range groups {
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
			summary := fmt.Sprintf("kubernetes_groups includes %s", grp)
			out = append(out, Finding{
				ID:              id,
				Severity:        SeverityCritical,
				Title:           "Dangerous Kubernetes group in role",
				Description:     "Role grants membership in a Kubernetes group considered cluster-admin equivalent.",
				Role:            role.Name,
				Tags:            tagsForRole(role),
				EvidenceSummary: summary,
				Fix:             fixFor(id),
				Count:           1,
				Examples:        []string{summary},
				Evidence:        map[string]string{"kubernetes_group": grp, "summary": summary},
			})
		}
	}
	return out
}

type privEscHit struct {
	resources []string
	verbs     []string
}

func findPrivEscalation(ctx riskContext, snap *snapshot.Snapshot) []Finding {
	var out []Finding
	for _, role := range snap.Roles {
		var hits []privEscHit
		resSet := map[string]struct{}{}
		verbSet := map[string]struct{}{}
		for _, rule := range role.Allow.Rules {
			matchedRes, matchedVerbs := ruleEscalationMatches(rule, ctx.cfg.escalationResources, ctx.cfg.escalationVerbs)
			if len(matchedRes) == 0 || len(matchedVerbs) == 0 {
				continue
			}
			matchedRes, matchedVerbs = subtractUnconditionalDeny(matchedRes, matchedVerbs, role.Deny.Rules)
			if len(matchedRes) == 0 || len(matchedVerbs) == 0 {
				continue
			}
			hits = append(hits, privEscHit{resources: matchedRes, verbs: matchedVerbs})
			for _, r := range matchedRes {
				resSet[r] = struct{}{}
			}
			for _, v := range matchedVerbs {
				verbSet[v] = struct{}{}
			}
		}
		if len(hits) == 0 {
			continue
		}
		resources := uniqueSorted(keys(resSet))
		verbs := uniqueSorted(keys(verbSet))
		summary := fmt.Sprintf("can %s: %s", strings.Join(verbs, "/"), strings.Join(resources, ", "))
		examples := make([]string, 0, len(hits))
		for _, h := range hits {
			ex := fmt.Sprintf("%s on %s", strings.Join(h.verbs, "/"), strings.Join(h.resources, ", "))
			examples = append(examples, ex)
			if len(examples) >= exampleTopN {
				break
			}
		}
		out = append(out, Finding{
			ID:              RulePrivEscalation,
			Severity:        SeverityCritical,
			Title:           "Privilege escalation rule",
			Description:     "Role allow rule can modify Teleport resources that grant or change access.",
			Role:            role.Name,
			Tags:            tagsForRole(role),
			EvidenceSummary: summary,
			Fix:             fixFor(RulePrivEscalation),
			Count:           len(hits),
			Examples:        examples,
			Evidence: map[string]string{
				"summary":   summary,
				"resources": strings.Join(resources, ","),
				"verbs":     strings.Join(verbs, ","),
				"rules":     strconv.Itoa(len(hits)),
			},
		})
	}
	return out
}

func ruleEscalationMatches(rule snapshot.Rule, resources, verbs map[string]struct{}) (matchedRes, matchedVerbs []string) {
	if len(rule.Resources) == 0 || len(rule.Verbs) == 0 {
		return nil, nil
	}
	write := false
	for _, v := range rule.Verbs {
		vl := strings.ToLower(v)
		if v == "*" {
			write = true
			for k := range verbs {
				if k != "*" {
					matchedVerbs = append(matchedVerbs, k)
				}
			}
			if len(matchedVerbs) == 0 {
				matchedVerbs = append(matchedVerbs, "*")
			}
			continue
		}
		if _, ok := verbs[vl]; ok {
			write = true
			matchedVerbs = append(matchedVerbs, vl)
		}
	}
	if !write {
		return nil, nil
	}
	matchedVerbs = uniqueSorted(matchedVerbs)
	for _, r := range rule.Resources {
		rl := strings.ToLower(r)
		if r == "*" {
			for k := range resources {
				matchedRes = append(matchedRes, k)
			}
			continue
		}
		if _, ok := resources[rl]; ok {
			matchedRes = append(matchedRes, rl)
		}
	}
	matchedRes = uniqueSorted(matchedRes)
	return matchedRes, matchedVerbs
}

// subtractUnconditionalDeny drops resource/verb pairs cancelled by the same
// role's deny rules that have no `where` condition. Conditional denies are ignored.
func subtractUnconditionalDeny(resources, verbs []string, denies []snapshot.Rule) ([]string, []string) {
	if len(denies) == 0 || len(resources) == 0 || len(verbs) == 0 {
		return resources, verbs
	}
	resLeft := map[string]struct{}{}
	verbLeft := map[string]struct{}{}
	for _, res := range resources {
		for _, verb := range verbs {
			if deniedUnconditionally(res, verb, denies) {
				continue
			}
			resLeft[res] = struct{}{}
			verbLeft[verb] = struct{}{}
		}
	}
	return uniqueSorted(keys(resLeft)), uniqueSorted(keys(verbLeft))
}

func deniedUnconditionally(resource, verb string, denies []snapshot.Rule) bool {
	for _, deny := range denies {
		if strings.TrimSpace(deny.Where) != "" {
			continue
		}
		if !ruleCoversToken(deny.Resources, resource) {
			continue
		}
		if !ruleCoversToken(deny.Verbs, verb) {
			continue
		}
		return true
	}
	return false
}

func ruleCoversToken(list []string, want string) bool {
	want = strings.ToLower(want)
	for _, item := range list {
		if item == "*" || strings.EqualFold(item, want) {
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
		tags := tagsForRole(role)
		if bot, ok := botInfoForRole(role, ctx.bots); ok {
			tags = withTag(tags, TagBot)
			if impersonateWithinBotScope(role, imp, bot) {
				continue
			}
		}
		ev := map[string]string{}
		var parts []string
		if len(imp.Users) > 0 {
			ev["users"] = strings.Join(imp.Users, ",")
			parts = append(parts, "users "+summarizeNames(imp.Users, exampleTopN))
		}
		if len(imp.Roles) > 0 {
			ev["roles"] = strings.Join(imp.Roles, ",")
			parts = append(parts, "roles "+summarizeNames(imp.Roles, exampleTopN))
		}
		summary := "impersonate " + strings.Join(parts, "; ")
		ev["summary"] = summary
		out = append(out, Finding{
			ID:              RuleImpersonate,
			Severity:        SeverityCritical,
			Title:           "Impersonation allowed",
			Description:     "Role may impersonate other users or roles.",
			Role:            role.Name,
			Tags:            tags,
			EvidenceSummary: summary,
			Fix:             fixFor(RuleImpersonate),
			Count:           1,
			Examples:        []string{summary},
			Evidence:        ev,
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
		overlap = uniqueSorted(overlap)
		summary := fmt.Sprintf("can request and review: %s", strings.Join(overlap, ", "))
		out = append(out, Finding{
			ID:              RuleSelfApproval,
			Severity:        SeverityHigh,
			Title:           "Self-approval of access requests",
			Description:     "Role can both request and approve the same target roles.",
			Role:            role.Name,
			Tags:            tagsForRole(role),
			EvidenceSummary: summary,
			Fix:             fixFor(RuleSelfApproval),
			Count:           len(overlap),
			Examples:        overlap,
			Evidence: map[string]string{
				"roles":   strings.Join(overlap, ","),
				"summary": summary,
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
			{"windows_desktop", role.Allow.WindowsDesktopLabels},
		}
		var kinds []string
		dangerous := false
		for _, c := range checks {
			if !isWildcardSelector(c.sel) {
				continue
			}
			kinds = append(kinds, c.kind)
			if roleHasDangerousWildcardGrant(role, c.kind) {
				dangerous = true
			}
		}
		if len(kinds) == 0 {
			continue
		}
		sev := wildcardLabelSeverity(role, dangerous, ctx.cfg.wildcardLabelsSeverity)
		summary := fmt.Sprintf("*:* on %s", strings.Join(kinds, ", "))
		if dangerous {
			summary += " with interactive grants (logins/k8s/db)"
		} else if roleIsListReadOnly(role) {
			summary += " (list/read or request-search only)"
		}
		out = append(out, Finding{
			ID:              RuleWildcardLabels,
			Severity:        sev,
			Title:           "Wildcard label selector",
			Description:     "Role allow block matches all resources of a kind via *:* label selector.",
			Role:            role.Name,
			ResourceKind:    strings.Join(kinds, ","),
			Tags:            tagsForRole(role),
			EvidenceSummary: summary,
			Fix:             fixFor(RuleWildcardLabels),
			Count:           len(kinds),
			Examples:        kinds,
			Evidence: map[string]string{
				"selector": "*:*",
				"kinds":    strings.Join(kinds, ","),
				"summary":  summary,
			},
		})
	}
	return out
}

func wildcardLabelSeverity(role snapshot.Role, dangerous bool, configured Severity) Severity {
	if IsPresetRole(role) {
		return SeverityInfo
	}
	if dangerous {
		return configured
	}
	return SeverityInfo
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
				summary := "db_users includes *"
				out = append(out, Finding{
					ID:              RuleWildcardDBUsers,
					Severity:        SeverityHigh,
					Title:           "Wildcard database user",
					Description:     "Role allows any database user name.",
					Role:            role.Name,
					Tags:            tagsForRole(role),
					EvidenceSummary: summary,
					Fix:             fixFor(RuleWildcardDBUsers),
					Count:           1,
					Examples:        []string{summary},
					Evidence:        map[string]string{"db_users": "*", "summary": summary},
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
		var parts []string
		if sliceContainsStar(role.Allow.Logins) {
			parts = append(parts, "logins")
		}
		if sliceContainsStar(role.Allow.WindowsDesktopLogins) {
			parts = append(parts, "windows_desktop_logins")
		}
		if len(parts) == 0 {
			continue
		}
		summary := fmt.Sprintf("%s includes *", strings.Join(parts, " and "))
		out = append(out, Finding{
			ID:              RuleWildcardLogin,
			Severity:        SeverityHigh,
			Title:           "Wildcard login",
			Description:     "Role allows any SSH or Windows desktop login.",
			Role:            role.Name,
			Tags:            tagsForRole(role),
			EvidenceSummary: summary,
			Fix:             fixFor(RuleWildcardLogin),
			Count:           1,
			Examples:        []string{summary},
			Evidence:        map[string]string{"summary": summary, "fields": strings.Join(parts, ",")},
		})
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

// FilterFindings keeps findings matching optional rule id and/or subject substring.
func FilterFindings(findings []Finding, rule, subject string) []Finding {
	rule = strings.TrimSpace(rule)
	subject = strings.TrimSpace(subject)
	if rule == "" && subject == "" {
		return findings
	}
	subjLower := strings.ToLower(subject)
	var out []Finding
	for _, f := range findings {
		if rule != "" && f.ID != rule {
			continue
		}
		if subjLower != "" {
			s := strings.ToLower(f.Subject())
			hay := s + "\n" + strings.ToLower(f.User) + "\n" + strings.ToLower(f.Role) + "\n" + strings.ToLower(f.EvidenceSummary)
			for _, ex := range f.Examples {
				hay += "\n" + strings.ToLower(ex)
			}
			if !strings.Contains(hay, subjLower) {
				continue
			}
		}
		out = append(out, f)
	}
	return out
}

// SummarizeByRule returns rule id -> count, sorted by count desc then id.
func SummarizeByRule(findings []Finding) []RuleCount {
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.ID]++
	}
	out := make([]RuleCount, 0, len(counts))
	for id, n := range counts {
		out = append(out, RuleCount{ID: id, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RuleCount is a per-rule tally for risks --summary.
type RuleCount struct {
	ID    string
	Count int
}
