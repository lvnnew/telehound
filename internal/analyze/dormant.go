package analyze

import (
	"fmt"
	"sort"
	"strings"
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

// DormantOptions filters FindDormant output.
type DormantOptions struct {
	// Kind filters to roles/users/privileges involving this resource kind (empty = all).
	Kind string
	// Full includes all holder names in dormant-role examples (no +N truncation).
	Full bool
	// IncludeBots reports bot principals (default false — bots often API-only).
	IncludeBots bool
}

// FindDormant reports unused grants based on Activity aggregates.
// Returns empty findings (HasActivity=false) when the snapshot has no activity data.
func FindDormant(snap *snapshot.Snapshot, eval *rbac.Evaluator, cfg config.Config) DormantResult {
	return FindDormantOpts(snap, eval, cfg, DormantOptions{})
}

// FindDormantOpts is FindDormant with display/filter options.
func FindDormantOpts(snap *snapshot.Snapshot, eval *rbac.Evaluator, cfg config.Config, opt DormantOptions) DormantResult {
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
	exclRoles["telehound-reader"] = struct{}{}

	includeBots := opt.IncludeBots || cfg.Dormant.IncludeBots
	botUsers := map[string]struct{}{}
	for _, u := range snap.Users {
		if u.Bot || strings.HasPrefix(u.Name, "bot-") {
			botUsers[u.Name] = struct{}{}
		}
	}
	for _, b := range snap.Bots {
		name := b.UserName
		if name == "" {
			name = "bot-" + b.Name
		}
		botUsers[name] = struct{}{}
	}
	if !includeBots {
		for u := range botUsers {
			exclUsers[u] = struct{}{}
		}
	}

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
	kindFilter := strings.TrimSpace(opt.Kind)

	type roleHold struct {
		holders map[string]struct{}
		unused  map[string]struct{}
	}
	roleAgg := map[string]*roleHold{}
	userHasGrant := map[string]bool{}
	userUsedRole := map[string]map[string]bool{}
	userHasKind := map[string]map[string]struct{}{} // user -> kinds with grants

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
		if !ok {
			continue
		}
		if skipDormantRole(role) {
			continue
		}
		if kindFilter != "" && string(g.ResourceKind) != kindFilter {
			continue
		}
		userHasGrant[g.User] = true
		if userHasKind[g.User] == nil {
			userHasKind[g.User] = map[string]struct{}{}
		}
		userHasKind[g.User][string(g.ResourceKind)] = struct{}{}
		rh := roleAgg[g.Role]
		if rh == nil {
			rh = &roleHold{holders: map[string]struct{}{}, unused: map[string]struct{}{}}
			roleAgg[g.Role] = rh
		}
		rh.holders[g.User] = struct{}{}
		if userUsedRole[g.User] == nil {
			userUsedRole[g.User] = map[string]bool{}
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

	// Identify fully dormant users first so they are excluded from dormant-role counts.
	dormantUsers := map[string]struct{}{}
	for _, u := range snap.Users {
		if _, skip := exclUsers[u.Name]; skip {
			continue
		}
		if !userHasGrant[u.Name] {
			continue
		}
		if u.CreatedAt != nil && !act.From.IsZero() && !u.CreatedAt.Before(act.From) {
			continue
		}
		if idx.UserHasAnyActivity(u.Name) {
			continue
		}
		dormantUsers[u.Name] = struct{}{}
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

	// Track (user, role) pairs reported as dormant-role so privilege skips them.
	dormantRolePairs := map[string]struct{}{}

	// dormant-user first (ordering: user → role → privilege)
	var userFindings []Finding
	for name := range dormantUsers {
		if kindFilter != "" {
			if kinds, ok := userHasKind[name]; !ok {
				continue
			} else if _, ok := kinds[kindFilter]; !ok {
				continue
			}
		}
		userFindings = append(userFindings, Finding{
			ID:              RuleDormantUser,
			Severity:        sev,
			Title:           "Dormant user",
			Description:     "User has resource grants but no successful usage events in the activity window.",
			User:            name,
			EvidenceSummary: fmt.Sprintf("no activity in %s window%s", act.Window, confNote),
			Fix:             fixFor(RuleDormantUser),
			Evidence:        map[string]string{"window": act.Window},
		})
	}
	SortFindings(userFindings)
	out.Findings = append(out.Findings, userFindings...)

	// dormant-role: unused holders excluding fully dormant users (already in dormant-user).
	var roleFindings []Finding
	for role, rh := range roleAgg {
		unusedActive := map[string]struct{}{}
		for u := range rh.unused {
			if _, full := dormantUsers[u]; full {
				continue
			}
			unusedActive[u] = struct{}{}
		}
		if len(unusedActive) == 0 {
			continue
		}
		activeHolders := map[string]struct{}{}
		for u := range rh.holders {
			if _, full := dormantUsers[u]; full {
				continue
			}
			activeHolders[u] = struct{}{}
		}
		holders := sortedKeys(activeHolders)
		unused := sortedKeys(unusedActive)
		for _, u := range unused {
			dormantRolePairs[u+"\x00"+role] = struct{}{}
		}
		summary := fmt.Sprintf("unused by %d of %d active %s%s: %s",
			len(unused), len(holders), pluralWord(len(holders), "holder", "holders"), confNote, formatHolderList(unused, opt.Full))
		roleFindings = append(roleFindings, Finding{
			ID:              RuleDormantRole,
			Severity:        sev,
			Title:           "Dormant role assignment",
			Description:     "Active holders have this role but did not use any resource it grants in the activity window. Fully dormant users are reported separately as dormant-user.",
			Role:            role,
			EvidenceSummary: summary,
			Count:           len(unused),
			Examples:        unused,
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

	kubeSev := sev
	if act.KubePartial {
		kubeSev = SeverityInfo
	}
	privFindings := findDormantPrivileges(
		grants, exclUsers, exclRoles, dormantUsers, dormantRolePairs, roleByName, resByKey, idx,
		dangerLoginSet, dangerGroupSet, sev, kubeSev, act.Window, confNote, kindFilter, opt.Full,
	)
	out.Findings = append(out.Findings, privFindings...)

	sortDormantFindings(out.Findings)
	return out
}

func pluralWord(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func sortDormantFindings(findings []Finding) {
	order := map[string]int{
		RuleDormantUser:      0,
		RuleDormantRole:      1,
		RuleDormantPrivilege: 2,
	}
	sort.SliceStable(findings, func(i, j int) bool {
		oi, oj := order[findings[i].ID], order[findings[j].ID]
		if oi != oj {
			return oi < oj
		}
		ri, rj := severityRank[findings[i].Severity], severityRank[findings[j].Severity]
		if ri != rj {
			return ri < rj
		}
		ii, ij := findingImpact(findings[i]), findingImpact(findings[j])
		if ii != ij {
			return ii > ij
		}
		si, sj := findings[i].Subject(), findings[j].Subject()
		if si != sj {
			return si < sj
		}
		return findings[i].EvidenceSummary < findings[j].EvidenceSummary
	})
}

func formatHolderList(names []string, full bool) string {
	if len(names) == 0 {
		return ""
	}
	if full || len(names) <= 5 {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:5], ", ") + fmt.Sprintf(" +%d", len(names)-5)
}

func skipDormantRole(role snapshot.Role) bool {
	if IsPresetRole(role) && !roleHasResourceSelectors(role) {
		return true
	}
	if roleIsListReadOnly(role) {
		return true
	}
	if !roleHasResourceSelectors(role) {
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
	exclUsers, exclRoles, dormantUsers map[string]struct{},
	dormantRolePairs map[string]struct{},
	roleByName map[string]snapshot.Role,
	resByKey map[string]snapshot.Resource,
	idx snapshot.ActivityIndex,
	dangerLogins, dangerGroups map[string]struct{},
	sev, kubeSev Severity,
	window, confNote, kindFilter string,
	full bool,
) []Finding {
	type urKey struct{ u, r string }
	skipPair := func(user, role string) bool {
		_, ok := dormantRolePairs[user+"\x00"+role]
		return ok
	}

	type loginAgg struct {
		holders map[string]struct{}
	}
	loginAggs := map[struct{ role, login string }]*loginAgg{}

	type kubeRoleAgg struct {
		holders  map[string]struct{}
		clusters map[string]struct{}
	}
	kubeAggs := map[string]*kubeRoleAgg{} // by role

	roleGrants := map[urKey][]rbac.Grant{}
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
		roleGrants[urKey{g.User, g.Role}] = append(roleGrants[urKey{g.User, g.Role}], g)
	}

	seenLoginRole := map[string]struct{}{}
	checkLogins := kindFilter == "" || kindFilter == "node" || kindFilter == "windows_desktop"
	checkKube := kindFilter == "" || kindFilter == "kube_cluster"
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
		if _, fullDormant := dormantUsers[g.User]; fullDormant {
			continue
		}
		if !idx.UserHasAnyActivity(g.User) {
			continue
		}
		if skipPair(g.User, g.Role) {
			continue
		}
		if checkLogins {
			for _, login := range g.Logins {
				if login == "*" {
					continue
				}
				if _, dang := dangerLogins[login]; !dang {
					continue
				}
				key := g.User + "|" + g.Role + "|" + login
				if _, ok := seenLoginRole[key]; ok {
					continue
				}
				seenLoginRole[key] = struct{}{}
				if loginUsedOnRoleResources(g.User, g.Role, login, roleGrants[urKey{g.User, g.Role}], resByKey, idx) {
					continue
				}
				lk := struct{ role, login string }{g.Role, login}
				a := loginAggs[lk]
				if a == nil {
					a = &loginAgg{holders: map[string]struct{}{}}
					loginAggs[lk] = a
				}
				a.holders[g.User] = struct{}{}
			}
		}
		if !checkKube {
			continue
		}
		hasDangerGroup := false
		for _, group := range g.KubernetesGroups {
			if _, dang := dangerGroups[group]; dang {
				hasDangerGroup = true
				break
			}
		}
		if !hasDangerGroup || string(g.ResourceKind) != "kube_cluster" {
			continue
		}
		host := ""
		if r, ok := resByKey["kube_cluster\x00"+g.ResourceName]; ok {
			host = r.Hostname
		}
		if _, ok := idx.LastSeenFor(g.User, "kube_cluster", g.ResourceName, host); ok {
			continue
		}
		ka := kubeAggs[g.Role]
		if ka == nil {
			ka = &kubeRoleAgg{holders: map[string]struct{}{}, clusters: map[string]struct{}{}}
			kubeAggs[g.Role] = ka
		}
		ka.holders[g.User] = struct{}{}
		ka.clusters[g.ResourceName] = struct{}{}
	}

	const title = "Unused privileged access"
	var out []Finding
	for k, a := range loginAggs {
		unused := sortedKeys(a.holders)
		names := formatHolderList(unused, full)
		summary := fmt.Sprintf("login %s unused by %d %s in %s%s: %s",
			k.login, len(unused), pluralWord(len(unused), "holder", "holders"), window, confNote, names)
		out = append(out, Finding{
			ID:              RuleDormantPrivilege,
			Severity:        sev,
			Title:           title,
			Description:     "Active holders never used this privileged login on resources the role covers.",
			Role:            k.role,
			ResourceKind:    "login",
			Resource:        k.login,
			EvidenceSummary: summary,
			Count:           len(unused),
			Examples:        unused,
			Fix:             fixFor(RuleDormantPrivilege),
			Evidence: map[string]string{
				"login":   k.login,
				"window":  window,
				"holders": fmt.Sprintf("%d", len(unused)),
			},
		})
	}
	for role, a := range kubeAggs {
		unused := sortedKeys(a.holders)
		clusters := sortedKeys(a.clusters)
		names := formatHolderList(unused, full)
		nCl := len(clusters)
		summary := fmt.Sprintf("privileged kube access unused on %d %s by %d %s in %s%s: %s",
			nCl, pluralWord(nCl, "cluster", "clusters"),
			len(unused), pluralWord(len(unused), "holder", "holders"),
			window, confNote, names)
		if full && len(clusters) > 0 {
			summary += " [" + strings.Join(clusters, ", ") + "]"
		}
		ev := map[string]string{
			"window":   window,
			"holders":  fmt.Sprintf("%d", len(unused)),
			"clusters": fmt.Sprintf("%d", nCl),
		}
		if full {
			ev["cluster_list"] = strings.Join(clusters, ",")
		}
		examples := unused
		if full {
			examples = append(append([]string(nil), unused...), clusters...)
		}
		out = append(out, Finding{
			ID:              RuleDormantPrivilege,
			Severity:        kubeSev,
			Title:           title,
			Description:     "Active holders have privileged Kubernetes groups via this role but never accessed granted clusters in the activity window. Audit events do not prove which kube group was used.",
			Role:            role,
			ResourceKind:    "kube_cluster",
			EvidenceSummary: summary,
			Count:           len(unused),
			Examples:        examples,
			Fix:             fixFor(RuleDormantPrivilege),
			Evidence:        ev,
		})
	}
	SortFindings(out)
	return out
}

// loginUsedOnRoleResources is true if login appears on activity for a resource
// that the given role grants to the user (scoped — not any cluster resource).
func loginUsedOnRoleResources(
	user, role, login string,
	gs []rbac.Grant,
	resByKey map[string]snapshot.Resource,
	idx snapshot.ActivityIndex,
) bool {
	if idx.Activity == nil {
		return false
	}
	covered := map[string]struct{}{} // kind\x00name and kind\x00hostname
	for _, g := range gs {
		if g.Role != role {
			continue
		}
		covered[string(g.ResourceKind)+"\x00"+g.ResourceName] = struct{}{}
		if r, ok := resByKey[string(g.ResourceKind)+"\x00"+g.ResourceName]; ok && r.Hostname != "" {
			covered[string(g.ResourceKind)+"\x00"+strings.ToLower(r.Hostname)] = struct{}{}
		}
	}
	for _, ra := range idx.Activity.Resources {
		if ra.User != user {
			continue
		}
		hasLogin := false
		for _, l := range ra.Logins {
			if l == login {
				hasLogin = true
				break
			}
		}
		if !hasLogin {
			continue
		}
		if _, ok := covered[ra.Kind+"\x00"+ra.Name]; ok {
			return true
		}
		if ra.Hostname != "" {
			if _, ok := covered[ra.Kind+"\x00"+strings.ToLower(ra.Hostname)]; ok {
				return true
			}
		}
	}
	return false
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
