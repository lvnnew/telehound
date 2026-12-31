package analyze

import (
	"strings"

	"github.com/lvnnew/telehound/internal/snapshot"
)

const presetLabelKey = "teleport.internal/resource-type"
const presetLabelValue = "preset"

// Known Teleport preset / built-in role names (Community, Cloud, and common
// integration roles). A role is also a preset when labeled
// teleport.internal/resource-type=preset.
var teleportPresetRoles = map[string]struct{}{
	"access":                            {},
	"editor":                            {},
	"auditor":                           {},
	"requester":                         {},
	"reviewer":                          {},
	"list-access-request-resources":     {},
	"terraform-provider":                {},
	"group-access":                      {},
	"access-plugin":                     {},
	"wildcard-workload-identity-issuer": {},
	"device-admin":                      {},
	"device-enroll":                     {},
	"require-trusted-device":            {},
	"mcp-user":                          {},
	"automatic-access-approver":         {},
	"@teleport-access-approver":         {},
	"okta-requester":                    {},
	"okta-access":                       {},
	"aws-ic-access":                     {},
}

const (
	botRolePrefix    = "bot-"
	botLabelKey      = "teleport.internal/bot"
	exampleTopN      = 3
	resourceExampleN = 3
)

// IsTeleportPreset reports whether name is a known Teleport preset role.
func IsTeleportPreset(name string) bool {
	_, ok := teleportPresetRoles[strings.ToLower(name)]
	return ok
}

// IsPresetRole reports whether role is a Teleport preset by name or label.
func IsPresetRole(role snapshot.Role) bool {
	if IsTeleportPreset(role.Name) {
		return true
	}
	if role.Labels == nil {
		return false
	}
	return strings.EqualFold(role.Labels[presetLabelKey], presetLabelValue)
}

func tagsForRole(role snapshot.Role) []string {
	var tags []string
	if IsPresetRole(role) {
		tags = append(tags, TagPreset)
	}
	return tags
}

func tagsForRoleName(snap *snapshot.Snapshot, name string) []string {
	if snap != nil {
		for _, role := range snap.Roles {
			if role.Name == name {
				return tagsForRole(role)
			}
		}
	}
	if IsTeleportPreset(name) {
		return []string{TagPreset}
	}
	return nil
}

func withTag(tags []string, tag string) []string {
	for _, t := range tags {
		if t == tag {
			return tags
		}
	}
	return append(tags, tag)
}

type botInfo struct {
	Name     string
	UserName string
	Roles    []string
}

func indexBots(snap *snapshot.Snapshot) map[string]botInfo {
	out := make(map[string]botInfo)
	if snap == nil {
		return out
	}
	for _, b := range snap.Bots {
		info := botInfo{
			Name:     b.Name,
			UserName: b.EffectiveUserName(),
			Roles:    append([]string(nil), b.Roles...),
		}
		out[b.Name] = info
		out[botRolePrefix+b.Name] = info
		if p := b.PrincipalName(); p != "" {
			out[p] = info
		}
		if info.UserName != "" {
			out[info.UserName] = info
		}
	}
	return out
}

func botInfoForRole(role snapshot.Role, bots map[string]botInfo) (botInfo, bool) {
	if info, ok := bots[role.Name]; ok {
		return info, true
	}
	if v := role.Labels[botLabelKey]; role.Labels != nil && v != "" {
		if info, ok := bots[v]; ok {
			return info, true
		}
		if info, ok := bots[botRolePrefix+v]; ok {
			return info, true
		}
		return botInfo{Name: v}, true
	}
	if strings.HasPrefix(role.Name, botRolePrefix) {
		name := strings.TrimPrefix(role.Name, botRolePrefix)
		if info, ok := bots[name]; ok {
			return info, true
		}
		return botInfo{Name: name}, true
	}
	return botInfo{}, false
}

// impersonateWithinBotScope is true when impersonate targets stay inside the bot's
// own identity and configured roles (Machine ID design). Wildcards always escape scope.
func impersonateWithinBotScope(role snapshot.Role, imp *snapshot.ImpersonateConditions, bot botInfo) bool {
	if imp == nil {
		return true
	}
	allowedUsers := map[string]struct{}{
		bot.Name:                 {},
		botRolePrefix + bot.Name: {},
		"bot@" + bot.Name:        {},
	}
	if bot.UserName != "" {
		allowedUsers[bot.UserName] = struct{}{}
	}
	for _, u := range imp.Users {
		if u == "*" {
			return false
		}
		if _, ok := allowedUsers[u]; !ok {
			return false
		}
	}

	allowedRoles := map[string]struct{}{
		role.Name:                {},
		botRolePrefix + bot.Name: {},
	}
	for _, r := range bot.Roles {
		allowedRoles[r] = struct{}{}
	}
	// When Bot.Roles is unknown, only reject wildcards / non-bot users (handled above).
	if len(bot.Roles) == 0 {
		for _, r := range imp.Roles {
			if r == "*" {
				return false
			}
		}
		return true
	}
	for _, r := range imp.Roles {
		if r == "*" {
			return false
		}
		if _, ok := allowedRoles[r]; !ok {
			return false
		}
	}
	return true
}

// RoleIsListReadOnly reports whether role only grants list/read style rules
// with no interactive logins/groups/db users/impersonate.
func RoleIsListReadOnly(role snapshot.Role) bool {
	return roleIsListReadOnly(role)
}

func roleIsListReadOnly(role snapshot.Role) bool {
	allow := role.Allow
	if len(allow.Logins) > 0 || len(allow.WindowsDesktopLogins) > 0 ||
		len(allow.KubernetesGroups) > 0 || len(allow.KubernetesUsers) > 0 ||
		len(allow.DatabaseUsers) > 0 || allow.Impersonate != nil {
		return false
	}
	for _, rule := range allow.Rules {
		for _, v := range rule.Verbs {
			vl := strings.ToLower(v)
			switch vl {
			case "list", "read", "readnosecrets":
				continue
			default:
				return false
			}
		}
	}
	return true
}

func roleHasDangerousWildcardGrant(role snapshot.Role, kind string) bool {
	switch kind {
	case "node":
		return len(role.Allow.Logins) > 0
	case "windows_desktop":
		return len(role.Allow.WindowsDesktopLogins) > 0
	case "kube_cluster":
		return len(role.Allow.KubernetesGroups) > 0 || len(role.Allow.KubernetesUsers) > 0
	case "db":
		return len(role.Allow.DatabaseUsers) > 0
	default:
		return false
	}
}
