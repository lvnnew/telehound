package analyze

import (
	"fmt"
	"sort"
	"time"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

const (
	RuleDormantUser      = "dormant-user"
	RuleDormantRole      = "dormant-role"
	RuleDormantPrivilege = "dormant-privilege"
)

// DormantResult holds dormancy findings plus coverage metadata for display.
type DormantResult struct {
	Findings      []Finding
	HasActivity   bool
	Partial       bool
	CoverageShort bool
	CoverageNote  string
	Window        string
	WindowDays    int
	From          time.Time
	To            time.Time
	EffectiveFrom time.Time
	EventsScanned int
}

// FindDormant reports unused grants based on Activity aggregates.
// Returns empty findings (HasActivity=false) when the snapshot has no activity data.
func FindDormant(snap *snapshot.Snapshot, eval *rbac.Evaluator, cfg config.Config) DormantResult {
	out := DormantResult{}
	if snap == nil || snap.Activity == nil {
		return out
	}
	act := snap.Activity
	out.HasActivity = true
	out.Partial = act.Partial
	out.CoverageShort = act.CoverageShort()
	out.CoverageNote = act.CoverageNote
	out.Window = act.Window
	out.WindowDays = act.WindowDays
	out.From = act.From
	out.To = act.To
	out.EffectiveFrom = act.EffectiveFrom
	out.EventsScanned = act.EventsScanned

	// Zero events ≠ everyone dormant — only coverage, no findings.
	if act.EventsScanned == 0 && len(act.Users) == 0 && len(act.Resources) == 0 {
		if out.CoverageNote == "" {
			out.CoverageNote = "no matching audit events in window — dormancy not claimed"
		}
		return out
	}

	if eval == nil {
		eval = &rbac.Evaluator{Snap: snap}
	}
	idx := snapshot.IndexActivity(act)
	exclUsers := stringSet(cfg.Dormant.ExcludeUsers)
	exclRoles := stringSet(cfg.Dormant.ExcludeRoles)
	if snap.Meta.CollectorIdentity != "" {
		exclUsers[snap.Meta.CollectorIdentity] = struct{}{}
	}
	// Always skip the inventory reader role itself as a dormancy subject.
	exclRoles["telehound-reader"] = struct{}{}

	dangerousLogins := coalesceSlice(cfg.Risks.DangerousLogins, config.DefaultConfig().Risks.DangerousLogins)
	dangerousGroups := coalesceSlice(cfg.Risks.DangerousKubeGroups, config.DefaultConfig().Risks.DangerousKubeGroups)
	dangerLoginSet := stringSet(dangerousLogins)
	dangerGroupSet := stringSet(dangerousGroups)

	roleByName := map[string]snapshot.Role{}
	for _, r := range snap.Roles {
		roleByName[r.Name] = r
	}
	resByKey := map[string]snapshot.Resource{}
	for _, list := range [][]snapshot.Resource{snap.Nodes, snap.KubeClusters, snap.Databases, snap.Apps, snap.WindowsDesktops} {
		for _, r := range list {
			resByKey[r.Kind+"\x00"+r.Name] = r
		}
	}

	grants := eval.AccessMatrix()
	type roleHold struct {
		holders map[string]struct{}
		unused  map[string]struct{}
	}
	roleAgg := map[string]*roleHold{}
	userHasGrant := map[string]bool{}
	userUsedRole := map[string]map[string]bool{} // user -> role -> used?

	for _, g := range grants {
		if _, skip := exclUsers[g.User]; skip {
			continue
		}
		if _, skip := exclRoles[g.Role]; skip {
			continue
		}
		role, ok := roleByName[g.Role]
		if !ok {
			continue
		}
		if skipDormantRole(role) {
			continue
		}
		userHasGrant[g.User] = true
		rh := roleAgg[g.Role]
		if rh == nil {
			rh = &roleHold{holders: map[string]struct{}{}, unused: map[string]struct{}{}}
			roleAgg[g.Role] = rh
		}
		rh.holders[g.User] = struct{}{}
		if userUsedRole[g.User] == nil {
			userUsedRole[g.User] = map[string]bool{}
		}
	}

	// Per (user, role): did they use any resource that role grants?
	type urKey struct{ u, r string }
	urResources := map[urKey][]rbac.Grant{}
	for _, g := range grants {
		if _, skip := exclUsers[g.User]; skip {
			continue
		}
		if _, skip := exclRoles[g.Role]; skip {
			continue
		}
		role, ok := roleByName[g.Role]
		if !ok || skipDormantRole(role) {
			continue
		}
		k := urKey{g.User, g.Role}
		urResources[k] = append(urResources[k], g)
	}

	for k, gs := range urResources {
		used := false
		for _, g := range gs {
			host := ""
			if r, ok := resByKey[string(g.ResourceKind)+"\x00"+g.ResourceName]; ok {
				host = r.Hostname
			}
			if _, ok := idx.LastSeenFor(k.u, string(g.ResourceKind), g.ResourceName, host); ok {
				used = true
				break
			}
		}
		userUsedRole[k.u][k.r] = used
		if !used {
			if rh := roleAgg[k.r]; rh != nil {
				rh.unused[k.u] = struct{}{}
			}
		}
	}

	sev := dormantSeverity(out.Partial || out.CoverageShort)
	confNote := ""
	if out.Partial || out.CoverageShort {
		confNote = " (low confidence — "
		if out.CoverageNote != "" {
			confNote += out.CoverageNote
		} else if out.Partial {
			confNote += "partial activity collection"
		} else {
			confNote += "audit coverage shorter than window"
		}
		confNote += ")"
	}

	// dormant-role: aggregate by role (primary actionable unit)
	var roleFindings []Finding
	for role, rh := range roleAgg {
		if len(rh.unused) == 0 {
			continue
		}
		holders := sortedKeys(rh.holders)
		unused := sortedKeys(rh.unused)
		summary := fmt.Sprintf("unused by %d of %d holders%s", len(unused), len(holders), confNote)
		examples := unused
		if len(examples) > 8 {
			examples = examples[:8]
		}
		roleFindings = append(roleFindings, Finding{
			ID:              RuleDormantRole,
			Severity:        sev,
			Title:           "Dormant role assignment",
			Description:     "Holders have this role but did not use any resource it grants in the activity window.",
			Role:            role,
			EvidenceSummary: summary,
			Count:           len(unused),
			Examples:        examples,
			Fix:             fixFor(RuleDormantRole),
			Evidence: map[string]string{
				"holders": fmt.Sprintf("%d", len(holders)),
				"unused":  fmt.Sprintf("%d", len(unused)),
				"window":  act.Window,
			},
		})
	}
	SortFindings(roleFindings)
	out.Findings = append(out.Findings, roleFindings...)

	// dormant-user: grants exist, zero activity in window
	var userFindings []Finding
	for _, u := range snap.Users {
		if _, skip := exclUsers[u.Name]; skip {
			continue
		}
		if !userHasGrant[u.Name] {
			continue
		}
		if u.CreatedAt != nil && !act.From.IsZero() && !u.CreatedAt.Before(act.From) {
			continue // created within window
		}
		if idx.UserHasAnyActivity(u.Name) {
			continue
		}
		userFindings = append(userFindings, Finding{
			ID:              RuleDormantUser,
			Severity:        sev,
			Title:           "Dormant user",
			Description:     "User has resource grants but no successful usage events in the activity window.",
			User:            u.Name,
			EvidenceSummary: fmt.Sprintf("no activity in %s window%s", act.Window, confNote),
			Fix:             fixFor(RuleDormantUser),
			Evidence:        map[string]string{"window": act.Window},
		})
	}
	SortFindings(userFindings)
	out.Findings = append(out.Findings, userFindings...)

	// dormant-privilege: active users with unused privileged logins/groups
	privFindings := findDormantPrivileges(grants, exclUsers, exclRoles, roleByName, idx, dangerLoginSet, dangerGroupSet, sev, act.Window, confNote)
	out.Findings = append(out.Findings, privFindings...)

	SortFindings(out.Findings)
	return out
}

func skipDormantRole(role snapshot.Role) bool {
	if IsPresetRole(role) && !roleHasResourceSelectors(role) {
		return true
	}
	if roleIsListReadOnly(role) {
		return true
	}
	if !roleHasResourceSelectors(role) {
		// request-only / rules-only admin roles
		return true
	}
	return false
}

func dormantSeverity(lowConfidence bool) Severity {
	if lowConfidence {
		return SeverityInfo
	}
	return SeverityLow
}

func findDormantPrivileges(
	grants []rbac.Grant,
	exclUsers, exclRoles map[string]struct{},
	roleByName map[string]snapshot.Role,
	idx snapshot.ActivityIndex,
	dangerLogins, dangerGroups map[string]struct{},
	sev Severity,
	window, confNote string,
) []Finding {
	// Collect used logins/groups per user from activity.
	usedLogins := map[string]map[string]struct{}{}
	usedGroups := map[string]map[string]struct{}{}
	if idx.Activity != nil {
		for _, r := range idx.Activity.Resources {
			if usedLogins[r.User] == nil {
				usedLogins[r.User] = map[string]struct{}{}
			}
			if usedGroups[r.User] == nil {
				usedGroups[r.User] = map[string]struct{}{}
			}
			for _, l := range r.Logins {
				usedLogins[r.User][l] = struct{}{}
			}
			for _, g := range r.Groups {
				usedGroups[r.User][g] = struct{}{}
			}
		}
	}

	type privKey struct {
		user, kind, priv string
	}
	seen := map[privKey]struct{}{}
	var out []Finding
	for _, g := range grants {
		if _, skip := exclUsers[g.User]; skip {
			continue
		}
		if _, skip := exclRoles[g.Role]; skip {
			continue
		}
		if role, ok := roleByName[g.Role]; ok && skipDormantRole(role) {
			continue
		}
		if !idx.UserHasAnyActivity(g.User) {
			continue // covered by dormant-user
		}
		for _, login := range g.Logins {
			if login == "*" {
				continue // cannot attribute wildcard usage
			}
			if _, dang := dangerLogins[login]; !dang {
				continue
			}
			if _, used := usedLogins[g.User][login]; used {
				continue
			}
			pk := privKey{g.User, "login", login}
			if _, ok := seen[pk]; ok {
				continue
			}
			seen[pk] = struct{}{}
			out = append(out, Finding{
				ID:              RuleDormantPrivilege,
				Severity:        sev,
				Title:           "Unused privileged grant",
				Description:     "User is active but never used a privileged login they are granted.",
				User:            g.User,
				Role:            g.Role,
				EvidenceSummary: fmt.Sprintf("login %s unused in %s%s", login, window, confNote),
				Fix:             fixFor(RuleDormantPrivilege),
				Evidence:        map[string]string{"login": login, "window": window},
			})
		}
		for _, group := range g.KubernetesGroups {
			if _, dang := dangerGroups[group]; !dang {
				continue
			}
			if _, used := usedGroups[g.User][group]; used {
				continue
			}
			pk := privKey{g.User, "group", group}
			if _, ok := seen[pk]; ok {
				continue
			}
			seen[pk] = struct{}{}
			out = append(out, Finding{
				ID:              RuleDormantPrivilege,
				Severity:        sev,
				Title:           "Unused privileged grant",
				Description:     "User is active but never used a privileged Kubernetes group they are granted.",
				User:            g.User,
				Role:            g.Role,
				EvidenceSummary: fmt.Sprintf("kube group %s unused in %s%s", group, window, confNote),
				Fix:             fixFor(RuleDormantPrivilege),
				Evidence:        map[string]string{"group": group, "window": window},
			})
		}
	}
	SortFindings(out)
	return out
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
