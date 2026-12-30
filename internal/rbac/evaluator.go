package rbac

import (
	"fmt"
	"sort"
	"strings"

	"github.com/lvnnew/telehound/internal/snapshot"
)

// Evaluator evaluates RBAC against a cluster snapshot.
type Evaluator struct {
	Snap *snapshot.Snapshot
}

func (e *Evaluator) roleByName(name string) (snapshot.Role, bool) {
	for _, r := range e.Snap.Roles {
		if r.Name == name {
			return r, true
		}
	}
	return snapshot.Role{}, false
}

func (e *Evaluator) userByName(name string) (snapshot.User, bool) {
	for _, u := range e.Snap.Users {
		if u.Name == name {
			return u, true
		}
	}
	return snapshot.User{}, false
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

	denyLogins := e.collectDenyLogins(roles, kind, res)

	var deniedBy []string
	for _, role := range roles {
		if !roleDeniesResource(role, kind, res) {
			continue
		}
		deniedBy = append(deniedBy, role.Name)
	}
	if len(deniedBy) > 0 {
		return AccessResult{Allowed: false, DeniedBy: deniedBy}
	}
	var grants []Grant
	displayName := user.Name
	if displayName == "" {
		displayName = userName
	}
	for _, role := range roles {
		g, ok := e.grantForRole(displayName, role, kind, res, denyLogins)
		if ok {
			if includeBotRoles && isBot {
				g.Via = strings.TrimSpace(g.Via + "; via bot impersonation")
			}
			grants = append(grants, g)
		}
	}

	if len(grants) == 0 {
		return AccessResult{Allowed: false}
	}
	return AccessResult{Allowed: true, Grants: grants}
}

// roleDeniesResource is true when a role's deny block fully blocks access (not login-only).
func roleDeniesResource(role snapshot.Role, kind ResourceKind, res snapshot.Resource) bool {
	sel := labelSelectorForKind(role.Deny, kind)
	if len(sel) == 0 {
		return false
	}
	matched, _ := MatchLabels(sel, res.Labels)
	if !matched {
		return false
	}
	if denyIsLoginOnly(role.Deny, kind) {
		return false
	}
	return true
}

func denyIsLoginOnly(deny snapshot.RoleConditions, kind ResourceKind) bool {
	switch kind {
	case ResourceNode:
		return len(deny.Logins) > 0
	case ResourceWindowsDesktop:
		return len(deny.WindowsDesktopLogins) > 0
	default:
		return false
	}
}

func (e *Evaluator) collectDenyLogins(roles []snapshot.Role, kind ResourceKind, res snapshot.Resource) []string {
	var all []string
	for _, role := range roles {
		sel := labelSelectorForKind(role.Deny, kind)
		if len(sel) == 0 {
			continue
		}
		if matched, _ := MatchLabels(sel, res.Labels); !matched {
			continue
		}
		logins := loginFieldForKind(role.Deny, kind)
		all = append(all, logins...)
	}
	return all
}

func (e *Evaluator) grantForRole(userName string, role snapshot.Role, kind ResourceKind, res snapshot.Resource, globalDenyLogins []string) (Grant, bool) {
	allowSel := labelSelectorForKind(role.Allow, kind)
	if len(allowSel) == 0 {
		return Grant{}, false
	}
	matched, reason := MatchLabels(allowSel, res.Labels)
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
		logins := filterLogins(loginFieldForKind(role.Allow, kind), globalDenyLogins)
		if len(logins) == 0 {
			return Grant{}, false
		}
		g.Logins = logins
	case ResourceWindowsDesktop:
		logins := filterLogins(role.Allow.WindowsDesktopLogins, globalDenyLogins)
		if len(logins) == 0 {
			return Grant{}, false
		}
		g.Logins = logins
	case ResourceKubeCluster:
		groups := role.Allow.KubernetesGroups
		users := role.Allow.KubernetesUsers
		if len(groups) == 0 && len(users) == 0 {
			return Grant{}, false
		}
		g.KubernetesGroups = append([]string(nil), groups...)
		g.KubernetesUsers = append([]string(nil), users...)
	case ResourceDB:
		g.DatabaseUsers = append([]string(nil), role.Allow.DatabaseUsers...)
		g.DatabaseNames = append([]string(nil), role.Allow.DatabaseNames...)
	case ResourceApp:
		// label match is sufficient
	}

	g.Via = fmt.Sprintf("role %q: %s", role.Name, reason)
	return g, true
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
		for _, res := range e.allResources() {
			result := e.canAccess(u.Name, res, false)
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
