package analyze

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

const (
	RuleOrphanRole   = "orphan-role"
	RuleUnusedRole   = "unused-role"
	RuleRolelessUser = "roleless-user"
	RuleStaleBot     = "stale-bot"
	RuleExpiredToken = "expired-token"
)

// IsHygieneFinding reports whether id belongs to the orphans/hygiene suite.
func IsHygieneFinding(id string) bool {
	switch id {
	case RuleOrphanRole, RuleUnusedRole, RuleRolelessUser, RuleStaleBot, RuleExpiredToken:
		return true
	default:
		return false
	}
}

var inactiveBotStatuses = map[string]struct{}{
	"inactive":  {},
	"disabled":  {},
	"stopped":   {},
	"suspended": {},
}

// FindOrphans reports hygiene findings: unused roles, stale bots, etc.
func FindOrphans(snap *snapshot.Snapshot, eval *rbac.Evaluator) []Finding {
	if snap == nil {
		return nil
	}
	if eval == nil {
		eval = &rbac.Evaluator{Snap: snap}
	}
	_ = eval
	now := snap.Meta.CapturedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	assigned := rolesAssigned(snap)
	requestable := rolesRequestable(snap)
	bots := indexBots(snap)
	var out []Finding
	for _, role := range snap.Roles {
		inUse := assigned[role.Name] || requestable[role.Name]
		if !inUse {
			// Unassigned Teleport presets are cluster defaults, not orphans.
			if IsPresetRole(role) {
				continue
			}
			out = append(out, Finding{
				ID:              RuleOrphanRole,
				Severity:        SeverityLow,
				Title:           "Orphan role",
				Description:     "Role is not assigned to any user, bot, or GitHub team mapping.",
				Role:            role.Name,
				Tags:            tagsForRole(role),
				EvidenceSummary: "role is not assigned to any principal",
				Fix:             fixFor(RuleOrphanRole),
			})
			continue
		}
		if IsPresetRole(role) {
			continue
		}
		if _, isBot := botInfoForRole(role, bots); isBot {
			continue
		}
		if strings.HasPrefix(strings.ToLower(role.Name), botRolePrefix) {
			continue
		}
		// Only flag roles that declare resource label selectors which match nothing.
		// Rules-only / request-only / list-read roles without selectors are not "unused".
		if !roleHasResourceSelectors(role) {
			continue
		}
		// Unevaluable allow expressions must not be reported as unused-role —
		// access is unknown, not proven empty.
		if roleHasUnevaluableAllowExpression(role) {
			continue
		}
		// Trait-templated selectors must be evaluated per holder; a raw
		// {{external.team}} never matches inventory labels.
		if roleMatchesAnyResourceForHolders(role, snap) {
			continue
		}
		summary := unusedRoleSelectorSummary(role)
		out = append(out, Finding{
			ID:              RuleUnusedRole,
			Severity:        SeverityMedium,
			Title:           "Unused role",
			Description:     "Role is assigned but its allow labels do not match any resource in the snapshot.",
			Role:            role.Name,
			Tags:            tagsForRole(role),
			EvidenceSummary: summary,
			Fix:             fixFor(RuleUnusedRole),
			Evidence:        map[string]string{"summary": summary, "selector": summary},
		})
	}

	for _, u := range snap.Users {
		if u.Bot {
			continue
		}
		if len(u.Roles) == 0 {
			out = append(out, Finding{
				ID:              RuleRolelessUser,
				Severity:        SeverityMedium,
				Title:           "User without roles",
				Description:     "Interactive user has no roles assigned.",
				User:            u.Name,
				EvidenceSummary: "interactive user has no roles assigned",
				Fix:             fixFor(RuleRolelessUser),
			})
		}
	}

	for _, b := range snap.Bots {
		// Live Teleport BotStatus has no lifecycle/status field. Stale-bot uses
		// Expires when the snapshot recorded metadata.expires (or a fixture),
		// and Status only when a snapshot stored a real lifecycle value.
		if b.Expires != nil && b.Expires.Before(now) {
			summary := fmt.Sprintf("bot expired at %s", b.Expires.Format(time.RFC3339))
			out = append(out, Finding{
				ID:              RuleStaleBot,
				Severity:        SeverityMedium,
				Title:           "Expired bot",
				Description:     "Bot certificate or identity is past its expiry time.",
				User:            b.Name,
				EvidenceSummary: summary,
				Fix:             fixFor(RuleStaleBot),
				Evidence: map[string]string{
					"expires": b.Expires.Format(time.RFC3339),
					"summary": summary,
				},
			})
			continue
		}
		if statusInactive(b.Status) {
			summary := fmt.Sprintf("bot status is %s", b.Status)
			out = append(out, Finding{
				ID:              RuleStaleBot,
				Severity:        SeverityLow,
				Title:           "Inactive bot",
				Description:     "Bot status indicates it is not active.",
				User:            b.Name,
				EvidenceSummary: summary,
				Fix:             fixFor(RuleStaleBot),
				Evidence: map[string]string{
					"status":  b.Status,
					"summary": summary,
				},
			})
		}
	}

	for _, tok := range snap.Tokens {
		if tok.Expiry != nil && tok.Expiry.Before(now) {
			summary := fmt.Sprintf("token expired at %s", tok.Expiry.Format(time.RFC3339))
			out = append(out, Finding{
				ID:              RuleExpiredToken,
				Severity:        SeverityLow,
				Title:           "Expired provisioning token",
				Description:     "Join or provisioning token is past expiry.",
				Resource:        tok.Name,
				EvidenceSummary: summary,
				Fix:             fixFor(RuleExpiredToken),
				Evidence: map[string]string{
					"expiry":  tok.Expiry.Format(time.RFC3339),
					"summary": summary,
				},
			})
		}
	}

	SortFindings(out)
	return out
}

func rolesAssigned(snap *snapshot.Snapshot) map[string]bool {
	m := make(map[string]bool)
	for _, u := range snap.Users {
		for _, r := range u.Roles {
			m[r] = true
		}
	}
	for _, b := range snap.Bots {
		for _, r := range b.Roles {
			m[r] = true
		}
	}
	for _, gh := range snap.GitHubConnectors {
		for _, tm := range gh.TeamsToRoles {
			for _, r := range tm.Roles {
				m[r] = true
			}
		}
	}
	for _, tok := range snap.Tokens {
		for _, r := range tok.Roles {
			m[r] = true
		}
	}
	return m
}

func rolesRequestable(snap *snapshot.Snapshot) map[string]bool {
	m := make(map[string]bool)
	if snap == nil {
		return m
	}
	for _, role := range snap.Roles {
		for _, r := range collectRequestRoles(role.Allow.Request) {
			if r != "" && r != "*" {
				m[r] = true
			}
		}
	}
	return m
}

func unusedRoleSelectorSummary(role snapshot.Role) string {
	type part struct {
		kind string
		sel  map[string][]string
	}
	parts := []part{
		{"nodes", role.Allow.NodeLabels},
		{"kube clusters", role.Allow.KubernetesLabels},
		{"databases", role.Allow.DatabaseLabels},
		{"apps", role.Allow.AppLabels},
		{"desktops", role.Allow.WindowsDesktopLabels},
	}
	var bits []string
	for _, p := range parts {
		if len(p.sel) == 0 {
			continue
		}
		bits = append(bits, fmt.Sprintf("no %s match %s", p.kind, formatLabelSelector(p.sel)))
	}
	if len(bits) == 0 {
		return fmt.Sprintf("role %s has label selectors that match zero resources", role.Name)
	}
	return strings.Join(bits, "; ")
}

func formatLabelSelector(sel map[string][]string) string {
	keys := make([]string, 0, len(sel))
	for k := range sel {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), sel[k]...)
		sort.Strings(vals)
		if len(vals) == 0 {
			parts = append(parts, k+"=")
			continue
		}
		parts = append(parts, k+"="+strings.Join(vals, "|"))
	}
	return strings.Join(parts, ", ")
}

func roleHasResourceSelectors(role snapshot.Role) bool {
	c := role.Allow
	return len(c.NodeLabels) > 0 ||
		len(c.AppLabels) > 0 ||
		len(c.KubernetesLabels) > 0 ||
		len(c.DatabaseLabels) > 0 ||
		len(c.WindowsDesktopLabels) > 0 ||
		c.NodeLabelsExpression != "" ||
		c.AppLabelsExpression != "" ||
		c.KubernetesLabelsExpression != "" ||
		c.DatabaseLabelsExpression != "" ||
		c.WindowsDesktopLabelsExpression != ""
}

// roleMatchesAnyResourceForHolders expands trait templates with each assignee's
// traits (and bots / GitHub-mapped holders via assigned users). If any holder
// would match a resource, the role is not unused.
func roleMatchesAnyResourceForHolders(role snapshot.Role, snap *snapshot.Snapshot) bool {
	holders := holdersOfRole(role.Name, snap)
	if len(holders) == 0 {
		// Requestable-only: evaluate raw role (no traits).
		return roleMatchesAnyResource(role, snap, snapshot.User{})
	}
	for _, h := range holders {
		expanded := rbac.ApplyTraitsToRole(role, h.Traits)
		if roleMatchesAnyResource(expanded, snap, h) {
			return true
		}
	}
	return false
}

func holdersOfRole(roleName string, snap *snapshot.Snapshot) []snapshot.User {
	if snap == nil || roleName == "" {
		return nil
	}
	var out []snapshot.User
	seen := map[string]struct{}{}
	for _, u := range snap.Users {
		for _, r := range u.Roles {
			if r != roleName {
				continue
			}
			if _, ok := seen[u.Name]; ok {
				break
			}
			seen[u.Name] = struct{}{}
			out = append(out, u)
			break
		}
	}
	for _, b := range snap.Bots {
		for _, r := range b.Roles {
			if r != roleName {
				continue
			}
			name := b.PrincipalName()
			if name == "" {
				name = b.Name
			}
			if _, ok := seen[name]; ok {
				break
			}
			seen[name] = struct{}{}
			traits := map[string][]string{}
			for _, u := range snap.Users {
				if u.Name == name {
					traits = u.Traits
					break
				}
			}
			out = append(out, snapshot.User{Name: name, Roles: b.Roles, Traits: traits, Bot: true})
			break
		}
	}
	return out
}

func roleHasUnevaluableAllowExpression(role snapshot.Role) bool {
	for _, expr := range []string{
		role.Allow.NodeLabelsExpression,
		role.Allow.AppLabelsExpression,
		role.Allow.KubernetesLabelsExpression,
		role.Allow.DatabaseLabelsExpression,
		role.Allow.WindowsDesktopLabelsExpression,
	} {
		if strings.TrimSpace(expr) == "" {
			continue
		}
		if !rbac.ExpressionParsable(expr) {
			return true
		}
	}
	return false
}

func roleMatchesAnyResource(role snapshot.Role, snap *snapshot.Snapshot, holder snapshot.User) bool {
	kinds := []struct {
		kind  rbac.ResourceKind
		list  []snapshot.Resource
		extra func(snapshot.RoleConditions) bool
	}{
		{rbac.ResourceNode, snap.Nodes,
			func(c snapshot.RoleConditions) bool { return len(c.Logins) > 0 }},
		{rbac.ResourceKubeCluster, snap.KubeClusters,
			func(c snapshot.RoleConditions) bool {
				return len(c.KubernetesGroups) > 0 || len(c.KubernetesUsers) > 0
			}},
		{rbac.ResourceDB, snap.Databases,
			func(c snapshot.RoleConditions) bool { return len(c.DatabaseUsers) > 0 || len(c.DatabaseNames) > 0 }},
		{rbac.ResourceApp, snap.Apps,
			func(c snapshot.RoleConditions) bool { return true }},
		{rbac.ResourceWindowsDesktop, snap.WindowsDesktops,
			func(c snapshot.RoleConditions) bool { return len(c.WindowsDesktopLogins) > 0 }},
	}

	envBase := rbac.ExprEnv{Traits: holder.Traits, UserName: holder.Name}
	for _, k := range kinds {
		if !rbac.HasLabelMatchers(role.Allow, k.kind) {
			continue
		}
		allowSel := labelSelectorForKindLocal(role.Allow, k.kind)
		allowExpr := labelExpressionForKindLocal(role.Allow, k.kind)
		for _, res := range k.list {
			env := envBase
			env.Labels = res.Labels
			matched, _, err := rbac.MatchLabelMatchers(allowSel, allowExpr, env)
			if err != nil || !matched {
				continue
			}
			if k.kind == rbac.ResourceKubeCluster && !k.extra(role.Allow) {
				continue
			}
			if k.kind == rbac.ResourceNode && len(role.Allow.Logins) == 0 {
				continue
			}
			if k.kind == rbac.ResourceWindowsDesktop && len(role.Allow.WindowsDesktopLogins) == 0 {
				continue
			}
			if k.kind == rbac.ResourceDB && len(role.Allow.DatabaseUsers) == 0 && len(role.Allow.DatabaseNames) == 0 {
				continue
			}
			return true
		}
		if isWildcardSelector(allowSel) && allowExpr == "" && k.extra(role.Allow) && len(k.list) > 0 {
			return true
		}
	}
	return false
}

func labelSelectorForKindLocal(c snapshot.RoleConditions, kind rbac.ResourceKind) map[string][]string {
	switch kind {
	case rbac.ResourceNode:
		return c.NodeLabels
	case rbac.ResourceKubeCluster:
		return c.KubernetesLabels
	case rbac.ResourceDB:
		return c.DatabaseLabels
	case rbac.ResourceApp:
		return c.AppLabels
	case rbac.ResourceWindowsDesktop:
		return c.WindowsDesktopLabels
	default:
		return nil
	}
}

func labelExpressionForKindLocal(c snapshot.RoleConditions, kind rbac.ResourceKind) string {
	switch kind {
	case rbac.ResourceNode:
		return c.NodeLabelsExpression
	case rbac.ResourceKubeCluster:
		return c.KubernetesLabelsExpression
	case rbac.ResourceDB:
		return c.DatabaseLabelsExpression
	case rbac.ResourceApp:
		return c.AppLabelsExpression
	case rbac.ResourceWindowsDesktop:
		return c.WindowsDesktopLabelsExpression
	default:
		return ""
	}
}

func statusInactive(status string) bool {
	_, ok := inactiveBotStatuses[strings.ToLower(strings.TrimSpace(status))]
	return ok
}
