package analyze

import (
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
	var out []Finding
	for _, role := range snap.Roles {
		if !assigned[role.Name] {
			out = append(out, Finding{
				ID:          RuleOrphanRole,
				Severity:    SeverityLow,
				Title:       "Orphan role",
				Description: "Role is not assigned to any user, bot, or GitHub team mapping.",
				Role:        role.Name,
			})
			continue
		}
		if !roleMatchesAnyResource(role, snap) {
			out = append(out, Finding{
				ID:          RuleUnusedRole,
				Severity:    SeverityMedium,
				Title:       "Unused role",
				Description: "Role is assigned but its allow labels do not match any resource in the snapshot.",
				Role:        role.Name,
			})
		}
	}

	for _, u := range snap.Users {
		if u.Bot {
			continue
		}
		if len(u.Roles) == 0 {
			out = append(out, Finding{
				ID:          RuleRolelessUser,
				Severity:    SeverityMedium,
				Title:       "User without roles",
				Description: "Interactive user has no roles assigned.",
				User:        u.Name,
			})
		}
	}

	for _, b := range snap.Bots {
		if b.Expires != nil && b.Expires.Before(now) {
			out = append(out, Finding{
				ID:          RuleStaleBot,
				Severity:    SeverityMedium,
				Title:       "Expired bot",
				Description: "Bot certificate or identity is past its expiry time.",
				User:        b.Name,
				Evidence: map[string]string{
					"expires": b.Expires.Format(time.RFC3339),
				},
			})
			continue
		}
		if statusInactive(b.Status) {
			out = append(out, Finding{
				ID:          RuleStaleBot,
				Severity:    SeverityLow,
				Title:       "Inactive bot",
				Description: "Bot status indicates it is not active.",
				User:        b.Name,
				Evidence: map[string]string{
					"status": b.Status,
				},
			})
		}
	}

	for _, tok := range snap.Tokens {
		if tok.Expiry != nil && tok.Expiry.Before(now) {
			out = append(out, Finding{
				ID:          RuleExpiredToken,
				Severity:    SeverityLow,
				Title:       "Expired provisioning token",
				Description: "Join or provisioning token is past expiry.",
				Resource:    tok.Name,
				Evidence: map[string]string{
					"expiry": tok.Expiry.Format(time.RFC3339),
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

func roleMatchesAnyResource(role snapshot.Role, snap *snapshot.Snapshot) bool {
	kinds := []struct {
		kind  rbac.ResourceKind
		list  []snapshot.Resource
		sel   func(snapshot.RoleConditions) map[string][]string
		extra func(snapshot.RoleConditions) bool
	}{
		{rbac.ResourceNode, snap.Nodes, func(c snapshot.RoleConditions) map[string][]string { return c.NodeLabels },
			func(c snapshot.RoleConditions) bool { return len(c.Logins) > 0 }},
		{rbac.ResourceKubeCluster, snap.KubeClusters, func(c snapshot.RoleConditions) map[string][]string { return c.KubernetesLabels },
			func(c snapshot.RoleConditions) bool {
				return len(c.KubernetesGroups) > 0 || len(c.KubernetesUsers) > 0
			}},
		{rbac.ResourceDB, snap.Databases, func(c snapshot.RoleConditions) map[string][]string { return c.DatabaseLabels },
			func(c snapshot.RoleConditions) bool { return len(c.DatabaseUsers) > 0 || len(c.DatabaseNames) > 0 }},
		{rbac.ResourceApp, snap.Apps, func(c snapshot.RoleConditions) map[string][]string { return c.AppLabels },
			func(c snapshot.RoleConditions) bool { return true }},
		{rbac.ResourceWindowsDesktop, snap.WindowsDesktops, func(c snapshot.RoleConditions) map[string][]string { return c.WindowsDesktopLabels },
			func(c snapshot.RoleConditions) bool { return len(c.WindowsDesktopLogins) > 0 }},
	}

	for _, k := range kinds {
		allowSel := k.sel(role.Allow)
		if len(allowSel) == 0 {
			continue
		}
		for _, res := range k.list {
			matched, _ := rbac.MatchLabels(allowSel, res.Labels)
			if !matched {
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
		// Wildcard selector with no resources still counts as "matches" capability if extra fields exist.
		if isWildcardSelector(allowSel) && k.extra(role.Allow) && len(k.list) > 0 {
			return true
		}
	}
	return false
}

func statusInactive(status string) bool {
	_, ok := inactiveBotStatuses[strings.ToLower(strings.TrimSpace(status))]
	return ok
}
