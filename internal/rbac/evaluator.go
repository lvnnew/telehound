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

	mu            sync.Mutex
	roleIndex     map[string]snapshot.Role
	userIndex     map[string]snapshot.User
	botIndex      map[string]snapshot.Bot
	effCache      map[string][]snapshot.Role // key: userName + "\x00" + joined extras
	warnOnce      map[string]struct{}
	Warnings      []string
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
	if _, ok := e.warnOnce[msg]; ok {
		return
	}
	e.warnOnce[msg] = struct{}{}
	e.Warnings = append(e.Warnings, msg)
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
	cacheKey := user.Name + "\x00" + strings.Join(extra, ",")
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
	kind := resourceKindFromSnapshot(res)
	roles := e.effectiveRoles(user, extra)

	// Teleport deny fields are OR'd within a deny block: matching deny labels
	// (or expression) fully blocks the resource; deny logins/db_users/kube
	// principals apply globally (not gated by labels).
	denyAttrs := e.collectDenyAttrs(roles)

	var deniedBy []string
	for _, role := range roles {
		if e.roleDeniesResource(role, kind, res) {
			deniedBy = append(deniedBy, role.Name)
		}
	}
	if len(deniedBy) > 0 {
		return AccessResult{Allowed: false, DeniedBy: deniedBy}
	}

	var grants []Grant
	displayName := user.Name
	if displayName == "" {
		displayName = userName
	}
	var lockNames []string
	seenLocks := map[string]struct{}{}
	for _, role := range roles {
		g, ok := e.grantForRole(displayName, role, kind, res, denyAttrs)
		if ok {
			if includeBotRoles && isBot {
				g.Via = strings.TrimSpace(g.Via + "; via bot impersonation")
			}
			e.annotateGrantLock(&g, res)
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

// roleDeniesResource is true when a role's deny labels/expression match the resource.
// Per Teleport, deny label match fully blocks access even when deny logins are also set.
func (e *Evaluator) roleDeniesResource(role snapshot.Role, kind ResourceKind, res snapshot.Resource) bool {
	sel := labelSelectorForKind(role.Deny, kind)
	expr := labelExpressionForKind(role.Deny, kind)
	if len(sel) == 0 && strings.TrimSpace(expr) == "" {
		return false
	}
	matched, _, err := MatchLabelMatchers(sel, expr, res.Labels)
	if err != nil {
		msg := fmt.Sprintf("DENY labels expression on role %q could not be evaluated (%v); treating as deny for %s %q",
			role.Name, err, kind, res.Name)
		e.addWarning(msg)
		return true // fail closed: never silently drop a deny
	}
	return matched
}

type denyAttrs struct {
	logins           []string
	windowsLogins    []string
	kubeGroups       []string
	kubeUsers        []string
	dbUsers          []string
	dbNames          []string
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

func (e *Evaluator) grantForRole(userName string, role snapshot.Role, kind ResourceKind, res snapshot.Resource, deny denyAttrs) (Grant, bool) {
	allowSel := labelSelectorForKind(role.Allow, kind)
	allowExpr := labelExpressionForKind(role.Allow, kind)
	if len(allowSel) == 0 && strings.TrimSpace(allowExpr) == "" {
		return Grant{}, false
	}
	matched, reason, err := MatchLabelMatchers(allowSel, allowExpr, res.Labels)
	if err != nil {
		e.addWarning(fmt.Sprintf("ALLOW labels expression on role %q could not be evaluated (%v); skipping grant for %s %q",
			role.Name, err, kind, res.Name))
		return Grant{}, false
	}
	if !matched {
		return Grant{}, false
	}

	labels := copyLabels(res.Labels)
	g := Grant{
		User:           userName,
		ResourceKind:   kind,
		ResourceName:   res.Name,
		ResourceLabels: labels,
		Role:           role.Name,
		Via:            reason,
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

	g.Via = fmt.Sprintf("role %q: %s", role.Name, reason)
	return g, true
}

func filterLockedLogins(logins []string, e *Evaluator, _ string) []string {
	// Login-targeted locks are surfaced via Grant.Locked; we still list the login
	// so operators see what would be granted if the lock is lifted.
	_ = e
	return logins
}

// WhatCan returns all grants for userName across resources in the snapshot.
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
func (e *Evaluator) AccessMatrix() []Grant {
	var grants []Grant
	if e.Snap == nil {
		return grants
	}
	for _, u := range e.Snap.Users {
		roles := e.effectiveRoles(u, nil)
		for _, res := range e.allResources() {
			result := e.canAccessWithRoles(u.Name, u, roles, false, false, res)
			grants = append(grants, result.Grants...)
		}
	}
	return grants
}

// AccessMatrixDisplay returns grants for UI surfaces (HTML, TUI edge counts,
// CLI summary). It includes Bot.Roles for bot principals (marked
// "via bot impersonation") and bot-only principals not present as users.
func (e *Evaluator) AccessMatrixDisplay() []Grant {
	var grants []Grant
	if e.Snap == nil {
		return grants
	}
	seen := map[string]struct{}{}
	for _, u := range e.Snap.Users {
		for _, res := range e.allResources() {
			result := e.canAccess(u.Name, res, true)
			grants = append(grants, result.Grants...)
		}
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

// canAccessWithRoles is the hot path for AccessMatrix when roles are precomputed.
func (e *Evaluator) canAccessWithRoles(userName string, user snapshot.User, roles []snapshot.Role, isBot, includeBotRoles bool, res snapshot.Resource) AccessResult {
	_ = isBot
	_ = includeBotRoles
	kind := resourceKindFromSnapshot(res)
	denyAttrs := e.collectDenyAttrs(roles)

	var deniedBy []string
	for _, role := range roles {
		if e.roleDeniesResource(role, kind, res) {
			deniedBy = append(deniedBy, role.Name)
		}
	}
	if len(deniedBy) > 0 {
		return AccessResult{Allowed: false, DeniedBy: deniedBy}
	}

	var grants []Grant
	displayName := user.Name
	if displayName == "" {
		displayName = userName
	}
	var lockNames []string
	seenLocks := map[string]struct{}{}
	for _, role := range roles {
		g, ok := e.grantForRole(displayName, role, kind, res, denyAttrs)
		if ok {
			e.annotateGrantLock(&g, res)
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

func copyLabels(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// HasLabelMatchers reports whether conditions declare labels or an expression for kind.
func HasLabelMatchers(c snapshot.RoleConditions, kind ResourceKind) bool {
	if len(labelSelectorForKind(c, kind)) > 0 {
		return true
	}
	return strings.TrimSpace(labelExpressionForKind(c, kind)) != ""
}
