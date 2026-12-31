package analyze

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

const (
	RuleShadowedRoles        = "shadowed-roles"
	RuleBroadPrivilegedGrant = "broad-privileged-grant"
)

type grantCover struct {
	logins  map[string]struct{}
	groups  map[string]struct{}
	kusers  map[string]struct{}
	dbUsers map[string]struct{}
	dbNames map[string]struct{}
	app     bool
}

func newGrantCover() *grantCover {
	return &grantCover{
		logins:  map[string]struct{}{},
		groups:  map[string]struct{}{},
		kusers:  map[string]struct{}{},
		dbUsers: map[string]struct{}{},
		dbNames: map[string]struct{}{},
	}
}

func (c *grantCover) add(g rbac.Grant) {
	for _, x := range g.Logins {
		c.logins[x] = struct{}{}
	}
	for _, x := range g.KubernetesGroups {
		c.groups[x] = struct{}{}
	}
	for _, x := range g.KubernetesUsers {
		c.kusers[x] = struct{}{}
	}
	for _, x := range g.DatabaseUsers {
		c.dbUsers[x] = struct{}{}
	}
	for _, x := range g.DatabaseNames {
		c.dbNames[x] = struct{}{}
	}
	if g.ResourceKind == rbac.ResourceApp {
		c.app = true
	}
}

func setSubset(a, b map[string]struct{}) bool {
	for k := range a {
		if _, ok := b[k]; !ok {
			// wildcard on the covering side covers any concrete value
			if _, star := b["*"]; star {
				continue
			}
			return false
		}
	}
	return true
}

func (c *grantCover) coveredBy(other *grantCover) bool {
	if c == nil {
		return true
	}
	if other == nil {
		return false
	}
	if c.app && !other.app {
		return false
	}
	// SSH/RDP: covering role must include the narrower logins.
	if len(c.logins) > 0 && !setSubset(c.logins, other.logins) {
		return false
	}
	return true
}

func resourceKey(kind rbac.ResourceKind, name string) string {
	return string(kind) + "\x00" + name
}

type roleCoverMap map[string]*grantCover // resource key -> access

func coversAll(narrow, broad roleCoverMap) bool {
	if len(narrow) == 0 {
		return false
	}
	for rk, nc := range narrow {
		bc, ok := broad[rk]
		if !ok || !nc.coveredBy(bc) {
			return false
		}
	}
	return true
}

func findShadowedRoles(ctx riskContext, snap *snapshot.Snapshot, eval *rbac.Evaluator) []Finding {
	if snap == nil || eval == nil {
		return nil
	}
	// Group users by sorted role-name set so identical assignees share one cover map.
	type userRoles = map[string]roleCoverMap
	type cohort struct {
		users []string
		roles userRoles
	}
	cohorts := map[string]*cohort{}
	var order []string
	userKey := map[string]string{}
	for _, u := range snap.Users {
		roles := append([]string(nil), u.Roles...)
		sort.Strings(roles)
		key := strings.Join(roles, "\x00")
		userKey[u.Name] = key
		c, ok := cohorts[key]
		if !ok {
			c = &cohort{roles: userRoles{}}
			cohorts[key] = c
			order = append(order, key)
		}
		c.users = append(c.users, u.Name)
	}
	eval.EachAssignedGrant(func(g rbac.Grant) bool {
		if g.Denied || g.Uncertain {
			return true
		}
		key := userKey[g.User]
		c := cohorts[key]
		if c == nil {
			return true
		}
		// Only materialize covers once per cohort (first user).
		if len(c.users) == 0 || g.User != c.users[0] {
			return true
		}
		rm := c.roles[g.Role]
		if rm == nil {
			rm = roleCoverMap{}
			c.roles[g.Role] = rm
		}
		rk := resourceKey(g.ResourceKind, g.ResourceName)
		cover := rm[rk]
		if cover == nil {
			cover = newGrantCover()
			rm[rk] = cover
		}
		cover.add(g)
		return true
	})

	// (shadowed, covering) -> users
	type pair struct{ shadowed, covering string }
	hits := map[pair][]string{}

	for _, key := range order {
		c := cohorts[key]
		roles := c.roles
		names := make([]string, 0, len(roles))
		for r := range roles {
			names = append(names, r)
		}
		sort.Strings(names)
		for _, b := range names {
			narrow := roles[b]
			if len(narrow) == 0 {
				continue
			}
			best := ""
			bestSize := -1
			for _, a := range names {
				if a == b {
					continue
				}
				broad := roles[a]
				if !coversAll(narrow, broad) {
					continue
				}
				// Prefer a proper superset; if equal, keep the lexicographically smaller covering role.
				proper := len(broad) > len(narrow)
				if !proper && a > b {
					continue
				}
				if best == "" || len(broad) > bestSize || (len(broad) == bestSize && a < best) {
					best, bestSize = a, len(broad)
				}
			}
			if best != "" {
				p := pair{shadowed: b, covering: best}
				hits[p] = append(hits[p], c.users...)
			}
		}
	}

	var out []Finding
	for p, users := range hits {
		users = uniqueSorted(users)
		userWord := "users"
		if len(users) == 1 {
			userWord = "user"
		}
		summary := fmt.Sprintf("role %s is redundant for %d %s because role %s already grants everything it does",
			p.shadowed, len(users), userWord, p.covering)
		tags := tagsForRoleName(snap, p.shadowed)
		out = append(out, Finding{
			ID:              RuleShadowedRoles,
			Severity:        SeverityMedium,
			Title:           "Redundant overlapping role",
			Description:     "A narrower role grants access already fully covered by another role assigned to the same users.",
			Role:            p.shadowed,
			Tags:            tags,
			EvidenceSummary: summary,
			Fix:             fixFor(RuleShadowedRoles),
			Count:           len(users),
			Examples:        users,
			Evidence: map[string]string{
				"summary":  summary,
				"covering": p.covering,
				"users":    strings.Join(users, ","),
				"count":    strconv.Itoa(len(users)),
			},
		})
	}
	_ = ctx
	return out
}

func findBroadPrivilegedGrant(ctx riskContext, snap *snapshot.Snapshot, eval *rbac.Evaluator) []Finding {
	if snap == nil || eval == nil {
		return nil
	}
	kindTotals := map[rbac.ResourceKind]int{
		rbac.ResourceNode:           len(snap.Nodes),
		rbac.ResourceKubeCluster:    len(snap.KubeClusters),
		rbac.ResourceWindowsDesktop: len(snap.WindowsDesktops),
	}

	privGroups := append([]string{}, ctx.cfg.dangerousKubeGroups...)
	if !containsFold(privGroups, "admins") {
		privGroups = append(privGroups, "admins")
	}

	// role -> kind -> privilege -> users, and resource coverage per user
	type key struct {
		role, kind, priv string
	}
	usersHit := map[key]map[string]struct{}{}
	resHit := map[key]map[string]struct{}{}

	eval.EachAssignedGrant(func(g rbac.Grant) bool {
		if g.Denied || g.Uncertain {
			return true
		}
		total := kindTotals[g.ResourceKind]
		if total == 0 {
			return true
		}
		var privs []string
		switch g.ResourceKind {
		case rbac.ResourceNode, rbac.ResourceWindowsDesktop:
			for _, login := range g.Logins {
				if matchesAnyPattern(login, ctx.cfg.dangerousLogins) {
					privs = append(privs, login)
				}
			}
		case rbac.ResourceKubeCluster:
			for _, grp := range g.KubernetesGroups {
				if matchesAnyPattern(grp, privGroups) || grp == "admins" {
					privs = append(privs, grp)
				}
			}
		}
		for _, priv := range privs {
			k := key{role: g.Role, kind: string(g.ResourceKind), priv: priv}
			if usersHit[k] == nil {
				usersHit[k] = map[string]struct{}{}
				resHit[k] = map[string]struct{}{}
			}
			usersHit[k][g.User] = struct{}{}
			resHit[k][g.ResourceName] = struct{}{}
		}
		return true
	})

	var out []Finding
	for k, users := range usersHit {
		total := 0
		switch rbac.ResourceKind(k.kind) {
		case rbac.ResourceNode:
			total = kindTotals[rbac.ResourceNode]
		case rbac.ResourceKubeCluster:
			total = kindTotals[rbac.ResourceKubeCluster]
		case rbac.ResourceWindowsDesktop:
			total = kindTotals[rbac.ResourceWindowsDesktop]
		}
		covered := len(resHit[k])
		if total == 0 || covered < total {
			continue
		}
		holders := uniqueSorted(keys(users))
		unit := kindPlural(k.kind, total)
		userWord := "users"
		if len(holders) == 1 {
			userWord = "user"
		}
		summary := fmt.Sprintf("%s gives %s on %d/%d %s to %d %s", k.role, k.priv, covered, total, unit, len(holders), userWord)
		out = append(out, Finding{
			ID:              RuleBroadPrivilegedGrant,
			Severity:        SeverityHigh,
			Title:           "Broad privileged access",
			Description:     "Role grants a privileged login or Kubernetes group across every resource of a kind.",
			Role:            k.role,
			ResourceKind:    k.kind,
			Tags:            tagsForRoleName(snap, k.role),
			EvidenceSummary: summary,
			Fix:             fixFor(RuleBroadPrivilegedGrant),
			Count:           len(holders),
			Examples:        holders,
			Evidence: map[string]string{
				"summary":   summary,
				"privilege": k.priv,
				"covered":   strconv.Itoa(covered),
				"total":     strconv.Itoa(total),
				"users":     strings.Join(holders, ","),
			},
		})
	}
	return out
}

func presetRole(snap *snapshot.Snapshot, name string) bool {
	if snap != nil {
		for _, r := range snap.Roles {
			if r.Name == name {
				return IsPresetRole(r)
			}
		}
	}
	return IsTeleportPreset(name)
}

// collapseDangerousLoginDuplicates folds overlapping broad-privileged-grant
// rows for the same role+login+kind into the higher-severity dangerous-login
// finding. Kubernetes-group BPG findings are left unchanged.
func collapseDangerousLoginDuplicates(findings []Finding) []Finding {
	type key struct{ role, priv, kind string }
	dlIdx := map[key]int{}
	for i, f := range findings {
		if f.ID != RuleDangerousLogin {
			continue
		}
		login := ""
		if f.Evidence != nil {
			login = f.Evidence["login"]
		}
		dlIdx[key{role: f.Role, priv: login, kind: f.ResourceKind}] = i
	}
	drop := map[int]struct{}{}
	for i, f := range findings {
		if f.ID != RuleBroadPrivilegedGrant {
			continue
		}
		if f.ResourceKind != "node" && f.ResourceKind != "windows_desktop" {
			continue
		}
		priv := ""
		if f.Evidence != nil {
			priv = f.Evidence["privilege"]
		}
		idx, ok := dlIdx[key{role: f.Role, priv: priv, kind: f.ResourceKind}]
		if !ok {
			continue
		}
		findings[idx] = foldBPGCoverage(findings[idx], f)
		drop[i] = struct{}{}
	}
	if len(drop) == 0 {
		return findings
	}
	out := make([]Finding, 0, len(findings)-len(drop))
	for i, f := range findings {
		if _, skip := drop[i]; skip {
			continue
		}
		out = append(out, f)
	}
	return out
}

func foldBPGCoverage(dl, bpg Finding) Finding {
	covered, total := "", ""
	if bpg.Evidence != nil {
		covered = bpg.Evidence["covered"]
		total = bpg.Evidence["total"]
	}
	if dl.Evidence == nil {
		dl.Evidence = map[string]string{}
	}
	if covered != "" {
		dl.Evidence["covered"] = covered
	}
	if total != "" {
		dl.Evidence["total"] = total
	}
	// Prefer inline N/M in the leading "login … on …" clause so truncation
	// keeps coverage; drop a trailing "; coverage …" suffix if present.
	if covered != "" && total != "" {
		unitN, _ := strconv.Atoi(total)
		if unitN <= 0 {
			unitN = 2
		}
		coverage := covered + "/" + total + " " + kindPlural(dl.ResourceKind, unitN)
		dl.Evidence["coverage"] = coverage
		dl.EvidenceSummary = inlineDangerousLoginCoverage(dl.EvidenceSummary, covered, total, dl.ResourceKind)
	}
	dl.Evidence["summary"] = dl.EvidenceSummary
	if severityRank[bpg.Severity] < severityRank[dl.Severity] {
		dl.Severity = bpg.Severity
	}
	return dl
}

func inlineDangerousLoginCoverage(summary, covered, total, kind string) string {
	if covered == "" || total == "" {
		return summary
	}
	if i := strings.Index(summary, "; coverage "); i >= 0 {
		summary = summary[:i]
	}
	unitN, _ := strconv.Atoi(total)
	if unitN <= 0 {
		unitN = 2
	}
	inline := covered + "/" + total + " " + kindPlural(kind, unitN)
	// Replace "on N kind" or existing "on N/M kind" with inline coverage.
	const marker = " on "
	idx := strings.Index(summary, marker)
	if idx < 0 {
		if summary == "" {
			return "coverage " + inline
		}
		return summary + "; coverage " + inline
	}
	rest := summary[idx+len(marker):]
	// Skip to " for " which ends the resource-count clause.
	forIdx := strings.Index(rest, " for ")
	if forIdx < 0 {
		return summary[:idx+len(marker)] + inline + rest
	}
	return summary[:idx+len(marker)] + inline + rest[forIdx:]
}

func containsFold(ss []string, v string) bool {
	for _, s := range ss {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

// BroadestRole is a ranking row for the HTML report.
type BroadestRole struct {
	Role      string
	Users     int
	Resources int
	Nodes     int
	Apps      int
	Kube      int
	DBs       int
	Desktops  int
	Preset    bool
	ReadOnly  bool
}

// RankBroadestRoles ranks interactive roles by distinct resources in the access matrix.
// List/read-only and request-search-only roles are omitted so inventory roles never
// outrank interactive grants.
func RankBroadestRoles(snap *snapshot.Snapshot, grants []rbac.Grant) []BroadestRole {
	roleByName := map[string]snapshot.Role{}
	if snap != nil {
		for _, r := range snap.Roles {
			roleByName[r.Name] = r
		}
	}
	type acc struct {
		users                         map[string]struct{}
		res                           map[string]struct{}
		nodes, apps, kube, dbs, desks map[string]struct{}
	}
	byRole := map[string]*acc{}
	for _, g := range grants {
		if role, ok := roleByName[g.Role]; ok && roleIsListReadOnly(role) {
			continue
		}
		a := byRole[g.Role]
		if a == nil {
			a = &acc{
				users: map[string]struct{}{},
				res:   map[string]struct{}{},
				nodes: map[string]struct{}{},
				apps:  map[string]struct{}{},
				kube:  map[string]struct{}{},
				dbs:   map[string]struct{}{},
				desks: map[string]struct{}{},
			}
			byRole[g.Role] = a
		}
		a.users[g.User] = struct{}{}
		a.res[string(g.ResourceKind)+"/"+g.ResourceName] = struct{}{}
		switch g.ResourceKind {
		case rbac.ResourceNode:
			a.nodes[g.ResourceName] = struct{}{}
		case rbac.ResourceApp:
			a.apps[g.ResourceName] = struct{}{}
		case rbac.ResourceKubeCluster:
			a.kube[g.ResourceName] = struct{}{}
		case rbac.ResourceDB:
			a.dbs[g.ResourceName] = struct{}{}
		case rbac.ResourceWindowsDesktop:
			a.desks[g.ResourceName] = struct{}{}
		}
	}
	out := make([]BroadestRole, 0, len(byRole))
	for role, a := range byRole {
		out = append(out, BroadestRole{
			Role:      role,
			Users:     len(a.users),
			Resources: len(a.res),
			Nodes:     len(a.nodes),
			Apps:      len(a.apps),
			Kube:      len(a.kube),
			DBs:       len(a.dbs),
			Desktops:  len(a.desks),
			Preset:    presetRole(snap, role),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Resources != out[j].Resources {
			return out[i].Resources > out[j].Resources
		}
		if out[i].Users != out[j].Users {
			return out[i].Users > out[j].Users
		}
		return out[i].Role < out[j].Role
	})
	return out
}
