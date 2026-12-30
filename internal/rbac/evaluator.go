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

// EffectiveRoles resolves the user's role names and applies trait expansion.
func (e *Evaluator) EffectiveRoles(user snapshot.User) []snapshot.Role {
	var roles []snapshot.Role
	traits := user.Traits
	if traits == nil {
		traits = map[string][]string{}
	}
	for _, name := range user.Roles {
		role, ok := e.roleByName(name)
		if !ok {
			continue
		}
		roles = append(roles, ApplyTraitsToRole(role, traits))
	}
	return roles
}

// CanAccess evaluates whether userName may access res.
func (e *Evaluator) CanAccess(userName string, res snapshot.Resource) AccessResult {
	user, ok := e.userByName(userName)
	if !ok {
		return AccessResult{Allowed: false}
	}
	kind := resourceKindFromSnapshot(res)
	roles := e.EffectiveRoles(user)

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
	for _, role := range roles {
		g, ok := e.grantForRole(userName, role, kind, res, denyLogins)
		if ok {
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
	for _, u := range e.Snap.Users {
		result := e.CanAccess(u.Name, res)
		grants = append(grants, result.Grants...)
	}
	return grants
}

// AccessMatrix returns grants for every user and resource pair that is allowed.
func (e *Evaluator) AccessMatrix() []Grant {
	var grants []Grant
	for _, u := range e.Snap.Users {
		grants = append(grants, e.WhatCan(u.Name)...)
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
