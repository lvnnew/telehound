package rbac

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/lvnnew/telehound/internal/snapshot"
)

// Evaluator evaluates RBAC against a cluster snapshot.
type Evaluator struct {
	Snap *snapshot.Snapshot

	mu          sync.Mutex
	roleIndex   map[string]snapshot.Role
	userIndex   map[string]snapshot.User
	botIndex    map[string]snapshot.Bot
	effCache    map[string][]snapshot.Role // key: roles+traits fingerprint (+ extras)
	warnOnce    map[string]struct{}
	Warnings    []string
	matrixCache []Grant
	matrixReady bool
	edgeCount   int
	edgeReady   bool
}

func (e *Evaluator) ensureIndex() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.roleIndex != nil {
		return
	}
	e.roleIndex = make(map[string]snapshot.Role)
	e.userIndex = make(map[string]snapshot.User)
	e.botIndex = make(map[string]snapshot.Bot)
	e.effCache = make(map[string][]snapshot.Role)
	e.warnOnce = make(map[string]struct{})
	if e.Snap == nil {
		return
	}
	for _, r := range e.Snap.Roles {
		e.roleIndex[r.Name] = r
	}
	for _, u := range e.Snap.Users {
		e.userIndex[u.Name] = u
	}
	for _, b := range e.Snap.Bots {
		e.botIndex[b.Name] = b
		if p := b.PrincipalName(); p != "" {
			if _, ok := e.botIndex[p]; !ok {
				e.botIndex[p] = b
			}
		}
	}
}

func (e *Evaluator) addWarning(msg string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.warnOnce == nil {
		e.warnOnce = make(map[string]struct{})
	}
	key := ExpressionWarningKey(msg)
	if key == "" {
		key = msg
	}
	if _, ok := e.warnOnce[key]; ok {
		return
	}
	e.warnOnce[key] = struct{}{}
	e.Warnings = append(e.Warnings, msg)
}

// ExpressionWarningKey collapses ALLOW/DENY + kind + role so wording refreshes
// do not duplicate the same probe (one warning per role/side/kind).
func ExpressionWarningKey(msg string) string {
	side := ""
	switch {
	case strings.HasPrefix(msg, "ALLOW "):
		side = "ALLOW"
	case strings.HasPrefix(msg, "DENY "):
		side = "DENY"
	default:
		return ""
	}
	rest := msg[len(side)+1:]
	exprIdx := strings.Index(rest, "_labels_expression")
	if exprIdx <= 0 {
		return ""
	}
	kind := rest[:exprIdx]
	const marker = `role "`
	i := strings.Index(msg, marker)
	if i < 0 {
		return ""
	}
	r := msg[i+len(marker):]
	j := strings.Index(r, `"`)
	if j <= 0 {
		return ""
	}
	return side + "|" + kind + "|" + r[:j]
}

// ProbeExpressionWarnings walks role allow/deny expressions once and records
// one warning per role/side/kind for expressions Teleport would reject.
// Used by scan so snapshots carry warnings without building the access matrix.
func (e *Evaluator) ProbeExpressionWarnings() {
	if e == nil || e.Snap == nil {
		return
	}
	kinds := []ResourceKind{ResourceNode, ResourceApp, ResourceDB, ResourceKubeCluster, ResourceWindowsDesktop}
	for _, role := range e.Snap.Roles {
		for _, kind := range kinds {
			if expr := labelExpressionForKind(role.Allow, kind); strings.TrimSpace(expr) != "" {
				if _, err := EvalLabelsExpressionEnv(expr, ExprEnv{}); err != nil {
					e.addWarning(fmt.Sprintf("ALLOW %s_labels_expression on role %q could not be evaluated (%v); skipping grants for this kind",
						kind, role.Name, err))
				}
			}
			if expr := labelExpressionForKind(role.Deny, kind); strings.TrimSpace(expr) != "" {
				if _, err := EvalLabelsExpressionEnv(expr, ExprEnv{}); err != nil {
					e.addWarning(fmt.Sprintf("DENY %s_labels_expression on role %q could not be evaluated (%v); access marked uncertain",
						kind, role.Name, err))
				}
			}
		}
	}
}

func (e *Evaluator) roleByName(name string) (snapshot.Role, bool) {
	e.ensureIndex()
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.roleIndex[name]
	return r, ok
}

func (e *Evaluator) userByName(name string) (snapshot.User, bool) {
	e.ensureIndex()
	e.mu.Lock()
	defer e.mu.Unlock()
	u, ok := e.userIndex[name]
	return u, ok
}

// resolvePrincipal finds a user or synthesizes one from a bot (UserName, name, or bot-<name>).
func (e *Evaluator) resolvePrincipal(name string) (snapshot.User, snapshot.Bot, bool, bool) {
	if e == nil || e.Snap == nil || name == "" {
		return snapshot.User{}, snapshot.Bot{}, false, false
	}
	user, userOK := e.userByName(name)
	bot, botOK := e.Snap.LookupBot(name)
	if !botOK && userOK && user.Bot {
		bot, botOK = e.Snap.LookupBot(user.Name)
	}
	if userOK {
		return user, bot, botOK, true
	}
	if botOK {
		principal := bot.PrincipalName()
		if u, ok := e.userByName(principal); ok {
			return u, bot, true, true
		}
		return snapshot.User{Name: principal, Roles: append([]string(nil), bot.Roles...), Bot: true}, bot, true, true
	}
	return snapshot.User{}, snapshot.Bot{}, false, false
}

// EffectiveRoles resolves the user's role names and applies trait expansion.
func (e *Evaluator) EffectiveRoles(user snapshot.User) []snapshot.Role {
	return e.effectiveRoles(user, nil)
}

func (e *Evaluator) effectiveRoles(user snapshot.User, extra []string) []snapshot.Role {
	e.ensureIndex()
	cacheKey := effectiveRolesKey(user, extra)
	e.mu.Lock()
	if cached, ok := e.effCache[cacheKey]; ok {
		e.mu.Unlock()
		return cached
	}
	e.mu.Unlock()

	var roles []snapshot.Role
	traits := user.Traits
	if traits == nil {
		traits = map[string][]string{}
	}
	seen := map[string]struct{}{}
	add := func(name string) {
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		role, ok := e.roleByName(name)
		if !ok {
			return
		}
		seen[name] = struct{}{}
		roles = append(roles, ApplyTraitsToRole(role, traits))
	}
	for _, name := range user.Roles {
		add(name)
	}
	for _, name := range extra {
		add(name)
	}

	e.mu.Lock()
	e.effCache[cacheKey] = roles
	e.mu.Unlock()
	return roles
}

func effectiveRolesKey(user snapshot.User, extra []string) string {
	var b strings.Builder
	roles := append([]string(nil), user.Roles...)
	roles = append(roles, extra...)
	sort.Strings(roles)
	for i, r := range roles {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(r)
	}
	b.WriteByte('\x00')
	b.WriteString(traitsFingerprint(user.Traits))
	return b.String()
}

func traitsFingerprint(traits map[string][]string) string {
	if len(traits) == 0 {
		return ""
	}
	keys := make([]string, 0, len(traits))
	for k := range traits {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		vals := append([]string(nil), traits[k]...)
		sort.Strings(vals)
		b.WriteString(strings.Join(vals, "|"))
		b.WriteByte(';')
	}
	return b.String()
}

func (e *Evaluator) exprEnvFor(user snapshot.User, labels map[string]string) ExprEnv {
	return ExprEnv{
		Labels:   labels,
		Traits:   user.Traits,
		UserName: user.Name,
	}
}

// CanAccess evaluates whether userName may access res.
// Bot principals include Bot.Roles so what-can/who-can can show Machine ID access.
func (e *Evaluator) CanAccess(userName string, res snapshot.Resource) AccessResult {
	return e.canAccess(userName, res, true)
}

func (e *Evaluator) canAccess(userName string, res snapshot.Resource, includeBotRoles bool) AccessResult {
	user, bot, isBot, ok := e.resolvePrincipal(userName)
	if !ok {
		return AccessResult{Allowed: false}
	}
	var extra []string
	if includeBotRoles && isBot {
		extra = bot.Roles
	}
	roles := e.effectiveRoles(user, extra)
	return e.canAccessWithRoles(userName, user, roles, isBot, includeBotRoles, res, true)
}

// roleDeniesResource reports whether deny matchers block res.
// uncertain is true when the deny expression could not be evaluated.
func (e *Evaluator) roleDeniesResource(role snapshot.Role, kind ResourceKind, res snapshot.Resource, env ExprEnv) (denied bool, uncertain bool) {
	sel := labelSelectorForKind(role.Deny, kind)
	expr := labelExpressionForKind(role.Deny, kind)
	if len(sel) == 0 && strings.TrimSpace(expr) == "" {
		return false, false
	}
	env.Labels = res.Labels
	matched, _, err := MatchLabelMatchers(sel, expr, env)
	if err != nil {
		// One warning per role/side/kind — not per resource.
		e.addWarning(fmt.Sprintf("DENY %s_labels_expression on role %q could not be evaluated (%v); access marked uncertain",
			kind, role.Name, err))
		return true, true
	}
	return matched, false
}

type denyAttrs struct {
	logins        []string
	windowsLogins []string
	kubeGroups    []string
	kubeUsers     []string
	dbUsers       []string
	dbNames       []string
}

func (e *Evaluator) collectDenyAttrs(roles []snapshot.Role) denyAttrs {
	var d denyAttrs
	for _, role := range roles {
		// Deny attribute lists apply globally (OR with other deny fields).
		d.logins = append(d.logins, role.Deny.Logins...)
		d.windowsLogins = append(d.windowsLogins, role.Deny.WindowsDesktopLogins...)
		d.kubeGroups = append(d.kubeGroups, role.Deny.KubernetesGroups...)
		d.kubeUsers = append(d.kubeUsers, role.Deny.KubernetesUsers...)
		d.dbUsers = append(d.dbUsers, role.Deny.DatabaseUsers...)
		d.dbNames = append(d.dbNames, role.Deny.DatabaseNames...)
	}
	return d
}

func (e *Evaluator) grantForRole(userName string, role snapshot.Role, kind ResourceKind, res snapshot.Resource, deny denyAttrs, env ExprEnv, withDetails bool) (Grant, bool) {
	allowSel := labelSelectorForKind(role.Allow, kind)
	allowExpr := labelExpressionForKind(role.Allow, kind)
	if len(allowSel) == 0 && strings.TrimSpace(allowExpr) == "" {
		return Grant{}, false
	}
	env.Labels = res.Labels
	matched, reason, err := MatchLabelMatchers(allowSel, allowExpr, env)
	if err != nil {
		e.addWarning(fmt.Sprintf("ALLOW %s_labels_expression on role %q could not be evaluated (%v); skipping grants for this kind",
			kind, role.Name, err))
		return Grant{}, false
	}
	if !matched {
		return Grant{}, false
	}

	g := Grant{
		User:         userName,
		ResourceKind: kind,
		ResourceName: res.Name,
		Role:         role.Name,
	}
	if withDetails {
		// Skip per-edge label maps — HTML/TUI packers do not read ResourceLabels,
		// and copying them dominates report --html memory on large matrices.
		g.Via = reason
	}

	switch kind {
	case ResourceNode:
		logins := filterLogins(loginFieldForKind(role.Allow, kind), deny.logins)
		logins = filterLockedLogins(logins, e, userName)
		if len(logins) == 0 {
			return Grant{}, false
		}
		g.Logins = logins
	case ResourceWindowsDesktop:
		logins := filterLogins(role.Allow.WindowsDesktopLogins, deny.windowsLogins)
		if len(logins) == 0 {
			return Grant{}, false
		}
		g.Logins = logins
	case ResourceKubeCluster:
		groups := filterLogins(role.Allow.KubernetesGroups, deny.kubeGroups)
		users := filterLogins(role.Allow.KubernetesUsers, deny.kubeUsers)
		if len(groups) == 0 && len(users) == 0 {
			return Grant{}, false
		}
		g.KubernetesGroups = groups
		g.KubernetesUsers = users
	case ResourceDB:
		users := filterLogins(role.Allow.DatabaseUsers, deny.dbUsers)
		names := filterLogins(role.Allow.DatabaseNames, deny.dbNames)
		if len(users) == 0 && len(names) == 0 && (len(role.Allow.DatabaseUsers) > 0 || len(role.Allow.DatabaseNames) > 0) {
			return Grant{}, false
		}
		// If allow listed neither users nor names, label match alone is enough
		// (Teleport can still require them at connect time).
		if len(role.Allow.DatabaseUsers) > 0 || len(role.Allow.DatabaseNames) > 0 {
			if len(users) == 0 && len(names) == 0 {
				return Grant{}, false
			}
		}
		g.DatabaseUsers = users
		g.DatabaseNames = names
	case ResourceApp:
		// label/expression match is sufficient
	}

	if withDetails {
		g.Via = fmt.Sprintf("role %q: %s", role.Name, reason)
	}
	return g, true
}

func filterLockedLogins(logins []string, e *Evaluator, _ string) []string {
	// Login-targeted locks are surfaced via Grant.Locked; we still list the login
	// so operators see what would be granted if the lock is lifted.
	_ = e
	return logins
}

// WhatCan returns all grants for userName across resources in the snapshot.
// Single-user path: does not build the cluster-wide access matrix.
func (e *Evaluator) WhatCan(userName string) []Grant {
	var grants []Grant
	for _, res := range e.allResources() {
		result := e.CanAccess(userName, res)
		grants = append(grants, result.Grants...)
	}
	return grants
}

// WhoCan returns grants for all users who can access the given resource.
func (e *Evaluator) WhoCan(kind ResourceKind, name string) []Grant {
	res, ok := e.resourceByKindName(kind, name)
	if !ok {
		return nil
	}
	var grants []Grant
	seen := map[string]struct{}{}
	for _, u := range e.Snap.Users {
		result := e.CanAccess(u.Name, res)
		grants = append(grants, result.Grants...)
		seen[u.Name] = struct{}{}
	}
	if e.Snap != nil {
		for _, b := range e.Snap.Bots {
			principal := b.PrincipalName()
			if principal == "" {
				continue
			}
			if _, ok := seen[principal]; ok {
				continue
			}
			if _, ok := seen[b.Name]; ok {
				continue
			}
			result := e.CanAccess(principal, res)
			grants = append(grants, result.Grants...)
			seen[principal] = struct{}{}
		}
	}
	return grants
}

// AccessMatrix returns grants for every interactive/machine user based on
// assigned roles only. Bot.Roles via impersonation are omitted so risk
// findings and broadest-role ranking stay free of Machine ID noise.
// Results are cached on the evaluator. Users that share the same effective
// roles (after trait expansion) share a single evaluation pass.
func (e *Evaluator) AccessMatrix() []Grant {
	e.mu.Lock()
	if e.matrixReady {
		out := e.matrixCache
		e.mu.Unlock()
		return out
	}
	e.mu.Unlock()

	grants := e.buildAccessMatrix(false)
	e.mu.Lock()
	e.matrixCache = grants
	e.matrixReady = true
	e.edgeCount = len(grants)
	e.edgeReady = true
	e.mu.Unlock()
	return grants
}

// EachAssignedGrant streams assigned-role grants without retaining the full
// matrix. Users with identical effective roles share one evaluation pass.
// Return false from fn to stop. Prefer this over AccessMatrix for risk rules.
func (e *Evaluator) EachAssignedGrant(fn func(Grant) bool) {
	if e == nil || e.Snap == nil || fn == nil {
		return
	}
	type group struct {
		users []snapshot.User
		roles []snapshot.Role
	}
	groups := map[string]*group{}
	var order []string
	for _, u := range e.Snap.Users {
		key := effectiveRolesKey(u, nil)
		g, ok := groups[key]
		if !ok {
			g = &group{roles: e.effectiveRoles(u, nil)}
			groups[key] = g
			order = append(order, key)
		}
		g.users = append(g.users, u)
	}
	resources := e.allResources()
	for _, key := range order {
		g := groups[key]
		if len(g.users) == 0 {
			continue
		}
		denyAttrs := e.collectDenyAttrs(g.roles)
		env := e.exprEnvFor(g.users[0], nil)
		for _, res := range resources {
			kind := resourceKindFromSnapshot(res)
			var deniedBy []string
			uncertainDeny := false
			for _, role := range g.roles {
				denied, unc := e.roleDeniesResource(role, kind, res, env)
				if denied {
					deniedBy = append(deniedBy, role.Name)
					if unc {
						uncertainDeny = true
					}
				}
			}
			if len(deniedBy) > 0 {
				if !uncertainDeny {
					continue
				}
				// Surface would-be allows as uncertain so callers can mark them.
				for _, role := range g.roles {
					tg, ok := e.grantForRole(g.users[0].Name, role, kind, res, denyAttrs, env, false)
					if !ok {
						continue
					}
					tg.Denied = true
					tg.Uncertain = true
					tg.DenyReason = "unevaluable deny expression"
					for _, u := range g.users {
						gcopy := tg
						gcopy.User = u.Name
						if !fn(gcopy) {
							return
						}
					}
				}
				continue
			}
			for _, role := range g.roles {
				tg, ok := e.grantForRole(g.users[0].Name, role, kind, res, denyAttrs, env, false)
				if !ok {
					continue
				}
				for _, u := range g.users {
					gcopy := tg
					gcopy.User = u.Name
					if !fn(gcopy) {
						return
					}
				}
			}
		}
	}
}

// AccessEdgeCount returns the number of assigned-role access edges.
// Uses the cached matrix when available; otherwise counts via fingerprint-
// shared evaluation without materializing per-user Grant copies.
func (e *Evaluator) AccessEdgeCount() int {
	e.mu.Lock()
	if e.edgeReady {
		n := e.edgeCount
		e.mu.Unlock()
		return n
	}
	e.mu.Unlock()
	n := e.countAccessEdges()
	e.mu.Lock()
	e.edgeCount = n
	e.edgeReady = true
	e.mu.Unlock()
	return n
}

func (e *Evaluator) countAccessEdges() int {
	if e.Snap == nil {
		return 0
	}
	type group struct {
		nUsers int
		roles  []snapshot.Role
		user   snapshot.User
	}
	groups := map[string]*group{}
	var order []string
	for _, u := range e.Snap.Users {
		key := effectiveRolesKey(u, nil)
		g, ok := groups[key]
		if !ok {
			g = &group{roles: e.effectiveRoles(u, nil), user: u}
			groups[key] = g
			order = append(order, key)
		}
		g.nUsers++
	}
	resources := e.allResources()
	total := 0
	for _, key := range order {
		g := groups[key]
		denyAttrs := e.collectDenyAttrs(g.roles)
		env := e.exprEnvFor(g.user, nil)
		perUser := 0
		for _, res := range resources {
			kind := resourceKindFromSnapshot(res)
			blocked := false
			for _, role := range g.roles {
				denied, _ := e.roleDeniesResource(role, kind, res, env)
				if denied {
					blocked = true
					break
				}
			}
			if blocked {
				continue
			}
			for _, role := range g.roles {
				if _, ok := e.grantForRole(g.user.Name, role, kind, res, denyAttrs, env, false); ok {
					perUser++
				}
			}
		}
		total += perUser * g.nUsers
	}
	return total
}

// AccessMatrixDisplay returns grants for UI surfaces (HTML, TUI).
// It includes Bot.Roles for bot principals (marked "via bot impersonation")
// and bot-only principals not present as users. Uses fingerprint-shared
// evaluation (same as AccessMatrix) to avoid O(users×resources) memory.
func (e *Evaluator) AccessMatrixDisplay() []Grant {
	if e == nil || e.Snap == nil {
		return nil
	}
	grants := e.buildAccessMatrix(true)
	seen := map[string]struct{}{}
	for _, u := range e.Snap.Users {
		seen[u.Name] = struct{}{}
	}
	for _, b := range e.Snap.Bots {
		principal := b.PrincipalName()
		if principal == "" {
			continue
		}
		if _, ok := seen[principal]; ok {
			continue
		}
		if _, ok := seen[b.Name]; ok {
			continue
		}
		for _, res := range e.allResources() {
			result := e.CanAccess(principal, res)
			grants = append(grants, result.Grants...)
		}
		seen[principal] = struct{}{}
	}
	return grants
}

func (e *Evaluator) buildAccessMatrix(withDetails bool) []Grant {
	if e.Snap == nil {
		return nil
	}
	type group struct {
		users []snapshot.User
		roles []snapshot.Role
	}
	groups := map[string]*group{}
	var order []string
	for _, u := range e.Snap.Users {
		roles := e.effectiveRoles(u, nil)
		key := effectiveRolesKey(u, nil)
		g, ok := groups[key]
		if !ok {
			g = &group{roles: roles}
			groups[key] = g
			order = append(order, key)
		}
		g.users = append(g.users, u)
	}
	resources := e.allResources()
	var out []Grant
	for _, key := range order {
		g := groups[key]
		if len(g.users) == 0 {
			continue
		}
		// Evaluate once with the first user as template, then stamp names.
		templateUser := g.users[0]
		denyAttrs := e.collectDenyAttrs(g.roles)
		env := e.exprEnvFor(templateUser, nil)
		var template []Grant
		for _, res := range resources {
			kind := resourceKindFromSnapshot(res)
			uncertainDeny := false
			var deniedBy []string
			for _, role := range g.roles {
				denied, unc := e.roleDeniesResource(role, kind, res, env)
				if denied {
					deniedBy = append(deniedBy, role.Name)
					if unc {
						uncertainDeny = true
					}
				}
			}
			if len(deniedBy) > 0 {
				if uncertainDeny && withDetails {
					for _, role := range g.roles {
						grant, ok := e.grantForRole(templateUser.Name, role, kind, res, denyAttrs, env, withDetails)
						if !ok {
							continue
						}
						grant.Denied = true
						grant.Uncertain = true
						grant.DenyReason = "unevaluable deny expression"
						e.annotateGrantLock(&grant, res)
						template = append(template, grant)
					}
				}
				continue
			}
			for _, role := range g.roles {
				grant, ok := e.grantForRole(templateUser.Name, role, kind, res, denyAttrs, env, withDetails)
				if !ok {
					continue
				}
				if withDetails {
					e.annotateGrantLock(&grant, res)
				}
				template = append(template, grant)
			}
		}
		if len(g.users) == 1 {
			out = append(out, template...)
			continue
		}
		for _, u := range g.users {
			for _, tg := range template {
				gcopy := tg
				gcopy.User = u.Name
				out = append(out, gcopy)
			}
		}
	}
	return out
}

// canAccessWithRoles is the hot path when roles are precomputed.
func (e *Evaluator) canAccessWithRoles(userName string, user snapshot.User, roles []snapshot.Role, isBot, includeBotRoles bool, res snapshot.Resource, withDetails bool) AccessResult {
	kind := resourceKindFromSnapshot(res)
	denyAttrs := e.collectDenyAttrs(roles)
	env := e.exprEnvFor(user, res.Labels)

	var deniedBy []string
	uncertain := false
	for _, role := range roles {
		denied, unc := e.roleDeniesResource(role, kind, res, env)
		if denied {
			deniedBy = append(deniedBy, role.Name)
			if unc {
				uncertain = true
			}
		}
	}
	if len(deniedBy) > 0 {
		result := AccessResult{Allowed: false, DeniedBy: deniedBy, Uncertain: uncertain}
		if uncertain {
			// Mark would-be allow grants as uncertain/denied so hidden access is visible.
			displayName := user.Name
			if displayName == "" {
				displayName = userName
			}
			for _, role := range roles {
				g, ok := e.grantForRole(displayName, role, kind, res, denyAttrs, env, withDetails)
				if !ok {
					continue
				}
				g.Denied = true
				g.Uncertain = true
				g.DenyReason = "unevaluable deny expression"
				if includeBotRoles && isBot {
					g.Via = strings.TrimSpace(g.Via + "; via bot impersonation")
				}
				result.Grants = append(result.Grants, g)
			}
		}
		return result
	}

	var grants []Grant
	displayName := user.Name
	if displayName == "" {
		displayName = userName
	}
	var lockNames []string
	seenLocks := map[string]struct{}{}
	for _, role := range roles {
		g, ok := e.grantForRole(displayName, role, kind, res, denyAttrs, env, withDetails)
		if ok {
			if includeBotRoles && isBot {
				g.Via = strings.TrimSpace(g.Via + "; via bot impersonation")
			}
			if withDetails {
				e.annotateGrantLock(&g, res)
			}
			for _, n := range g.LockNames {
				if _, ok := seenLocks[n]; ok {
					continue
				}
				seenLocks[n] = struct{}{}
				lockNames = append(lockNames, n)
			}
			grants = append(grants, g)
		}
	}
	if len(grants) == 0 {
		return AccessResult{Allowed: false}
	}
	sort.Strings(lockNames)
	return AccessResult{Allowed: true, Grants: grants, Locked: len(lockNames) > 0, LockNames: lockNames}
}

func (e *Evaluator) allResources() []snapshot.Resource {
	var out []snapshot.Resource
	out = append(out, e.Snap.Nodes...)
	out = append(out, e.Snap.KubeClusters...)
	out = append(out, e.Snap.Databases...)
	out = append(out, e.Snap.Apps...)
	out = append(out, e.Snap.WindowsDesktops...)
	return out
}

func (e *Evaluator) resourceByKindName(kind ResourceKind, name string) (snapshot.Resource, bool) {
	for _, res := range e.allResources() {
		if resourceKindFromSnapshot(res) != kind {
			continue
		}
		if res.Name == name || res.MatchesQuery(name) {
			return res, true
		}
	}
	return snapshot.Resource{}, false
}

func resourceKindFromSnapshot(res snapshot.Resource) ResourceKind {
	switch strings.ToLower(res.Kind) {
	case "node", "nodes":
		return ResourceNode
	case "kube_cluster", "kubernetes_cluster", "kube":
		return ResourceKubeCluster
	case "db", "database":
		return ResourceDB
	case "app", "application":
		return ResourceApp
	case "windows_desktop", "windows":
		return ResourceWindowsDesktop
	default:
		return ResourceKind(res.Kind)
	}
}

func labelSelectorForKind(c snapshot.RoleConditions, kind ResourceKind) map[string][]string {
	switch kind {
	case ResourceNode:
		return c.NodeLabels
	case ResourceKubeCluster:
		return c.KubernetesLabels
	case ResourceDB:
		return c.DatabaseLabels
	case ResourceApp:
		return c.AppLabels
	case ResourceWindowsDesktop:
		return c.WindowsDesktopLabels
	default:
		return nil
	}
}

func labelExpressionForKind(c snapshot.RoleConditions, kind ResourceKind) string {
	switch kind {
	case ResourceNode:
		return c.NodeLabelsExpression
	case ResourceKubeCluster:
		return c.KubernetesLabelsExpression
	case ResourceDB:
		return c.DatabaseLabelsExpression
	case ResourceApp:
		return c.AppLabelsExpression
	case ResourceWindowsDesktop:
		return c.WindowsDesktopLabelsExpression
	default:
		return ""
	}
}

func loginFieldForKind(c snapshot.RoleConditions, kind ResourceKind) []string {
	switch kind {
	case ResourceNode:
		return c.Logins
	case ResourceWindowsDesktop:
		return c.WindowsDesktopLogins
	default:
		return nil
	}
}

func filterLogins(allow, deny []string) []string {
	return FilterPrincipals(allow, deny)
}

// FilterPrincipals subtracts deny patterns from an allow list (logins, kube
// groups/users, db users/names). Exported for risk rules that must mirror
// grant subtraction (e.g. system-masters after deny).
func FilterPrincipals(allow, deny []string) []string {
	if len(allow) == 0 {
		return nil
	}
	var out []string
	for _, login := range allow {
		if loginDenied(login, deny) {
			continue
		}
		out = append(out, login)
	}
	sort.Strings(out)
	return out
}

func loginDenied(login string, deny []string) bool {
	for _, d := range deny {
		if matchSelectorValue(d, login) {
			return true
		}
	}
	return false
}

// HasLabelMatchers reports whether conditions declare labels or an expression for kind.
func HasLabelMatchers(c snapshot.RoleConditions, kind ResourceKind) bool {
	if len(labelSelectorForKind(c, kind)) > 0 {
		return true
	}
	return strings.TrimSpace(labelExpressionForKind(c, kind)) != ""
}
