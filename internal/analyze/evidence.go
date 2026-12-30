package analyze

import (
	"fmt"
	"sort"
	"strings"
)

var ruleFixes = map[string]string{
	RuleDangerousLogin:       "remove dangerous logins or restrict node/desktop labels",
	RuleSystemMasters:        "remove system:masters from kubernetes_groups",
	RuleDangerousKubeGroup:   "remove dangerous kubernetes_groups or scope kubernetes_labels",
	RulePrivEscalation:       "remove create/update/delete/upsert on access-granting resources",
	RuleImpersonate:          "narrow impersonate users/roles; avoid wildcards",
	RuleSelfApproval:         "split request and review roles so the same role cannot self-approve",
	RuleWildcardLabels:       "replace *:* with specific labels (keep only for inventory list/read)",
	RuleWildcardDBUsers:      "replace db_users: ['*'] with explicit database users",
	RuleWildcardLogin:        "replace logins: ['*'] with explicit SSH/Windows logins",
	RuleShadowedRoles:        "remove the redundant role from users who already hold the covering role",
	RuleBroadPrivilegedGrant: "narrow selectors or remove privileged logins/groups from the broad role",
	RuleOrphanRole:           "delete the role or assign it to a principal that needs it",
	RuleUnusedRole:           "fix labels so they match intended resources, or remove the unused role",
	RuleRolelessUser:         "assign least-privilege roles or disable the account",
	RuleStaleBot:             "renew or remove the expired/inactive bot identity",
	RuleExpiredToken:         "delete or rotate the expired provisioning token",
	RuleDormantUser:          "remove unused roles or disable the account if access is no longer needed",
	RuleDormantRole:          "remove the role from unused holders or confirm the grant is still required",
	RuleDormantPrivilege:     "remove unused privileged logins/groups from the role or user traits",
}

func fixFor(ruleID string) string {
	return ruleFixes[ruleID]
}

func summarizeNames(names []string, n int) string {
	if len(names) == 0 {
		return ""
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	if n <= 0 || len(sorted) <= n {
		return strings.Join(sorted, ", ")
	}
	return fmt.Sprintf("%s +%d", strings.Join(sorted[:n], ", "), len(sorted)-n)
}

func uniqueSorted(ss []string) []string {
	if len(ss) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ss))
	var out []string
	for _, s := range ss {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func kindPlural(kind string, n int) string {
	if n == 1 {
		switch kind {
		case "node":
			return "node"
		case "kube_cluster":
			return "kube cluster"
		case "db":
			return "database"
		case "app":
			return "app"
		case "windows_desktop":
			return "desktop"
		default:
			return kind
		}
	}
	switch kind {
	case "node":
		return "nodes"
	case "kube_cluster":
		return "kube clusters"
	case "db":
		return "databases"
	case "app":
		return "apps"
	case "windows_desktop":
		return "desktops"
	default:
		return kind + "s"
	}
}
