package diff

import (
	"fmt"
	"strings"

	"github.com/lvnnew/telehound/internal/snapshot"
)

// enrichAndSynthesizeAssignments merges role-definition privilege into existing
// role_assigned/removed access lines and synthesizes access lines for
// rules-only (and other non-edge) role holds on users and bots.
func enrichAndSynthesizeAssignments(
	oldSnap, newSnap *snapshot.Snapshot,
	access []Change,
	opts Options,
	logins, kube, escRes, escVerbs map[string]struct{},
) []Change {
	oldRoles := indexRoles(oldSnap)
	newRoles := indexRoles(newSnap)
	allRoles := mergeRoleIndex(oldRoles, newRoles)

	// Enrich edge-based role assign/remove with role privilege bits.
	covered := map[string]struct{}{} // "user|role|gained"
	for i := range access {
		c := &access[i]
		if c.Cause != CauseRoleAssigned && c.Cause != CauseRoleRemoved {
			continue
		}
		roleName := c.Role
		var role snapshot.Role
		var ok bool
		if c.Cause == CauseRoleAssigned {
			role, ok = newRoles[roleName]
		} else {
			role, ok = oldRoles[roleName]
		}
		if ok {
			bits := rolePrivilegedBits(role, allRoles, logins, kube, escRes, escVerbs)
			if len(bits) > 0 {
				c.Privileged = true
				if c.Severity == "" || c.Severity == "high" {
					c.Severity = "high"
				}
				if containsRootOrMasters(bits) {
					c.Severity = "critical"
				}
				c.Title = injectPrivHints(c.Title, bits)
			}
		}
		for _, u := range c.Examples {
			key := u + "|" + roleName + "|" + boolStr(c.Cause == CauseRoleAssigned)
			covered[key] = struct{}{}
		}
	}

	var extra []Change
	extra = append(extra, synthUserAssignments(oldSnap, newSnap, opts, allRoles, newRoles, oldRoles, logins, kube, escRes, escVerbs, covered)...)
	extra = append(extra, synthBotAssignments(oldSnap, newSnap, opts, allRoles, newRoles, oldRoles, logins, kube, escRes, escVerbs, covered)...)
	return append(access, extra...)
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func mergeRoleIndex(a, b map[string]snapshot.Role) map[string]snapshot.Role {
	out := make(map[string]snapshot.Role, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func injectPrivHints(title string, bits []string) string {
	if len(bits) == 0 {
		return title
	}
	hint := "[" + strings.Join(bits, ", ") + "]"
	if strings.Contains(title, hint) {
		return title
	}
	// Merge into existing [...] if present.
	if i := strings.LastIndex(title, "["); i >= 0 && strings.HasSuffix(title, "]") {
		inner := strings.TrimSuffix(title[i+1:], "]")
		merged := mergeUnique(strings.Split(inner, ", "), bits)
		return title[:i] + "[" + strings.Join(merged, ", ") + "]"
	}
	return title + " " + hint
}

func synthUserAssignments(
	oldSnap, newSnap *snapshot.Snapshot,
	opts Options,
	allRoles, newRoles, oldRoles map[string]snapshot.Role,
	logins, kube, escRes, escVerbs map[string]struct{},
	covered map[string]struct{},
) []Change {
	oldU := indexUsers(oldSnap)
	newU := indexUsers(newSnap)
	names := map[string]struct{}{}
	for n := range oldU {
		names[n] = struct{}{}
	}
	for n := range newU {
		names[n] = struct{}{}
	}
	var out []Change
	for _, name := range sortedKeys(names) {
		if opts.User != "" && name != opts.User {
			continue
		}
		ou, oOK := oldU[name]
		nu, nOK := newU[name]
		var oldRolesList, newRolesList []string
		if oOK {
			oldRolesList = ou.Roles
		}
		if nOK {
			newRolesList = nu.Roles
		}
		added, removed := sliceDiff(oldRolesList, newRolesList)
		for _, roleName := range added {
			if opts.Role != "" && roleName != opts.Role {
				continue
			}
			key := name + "|" + roleName + "|1"
			if _, ok := covered[key]; ok {
				continue
			}
			role, ok := newRoles[roleName]
			if !ok {
				continue
			}
			c, emit := assignmentChange(name, roleName, role, allRoles, true, logins, kube, escRes, escVerbs)
			if emit {
				covered[key] = struct{}{}
				out = append(out, c)
			}
		}
		for _, roleName := range removed {
			if opts.Role != "" && roleName != opts.Role {
				continue
			}
			key := name + "|" + roleName + "|0"
			if _, ok := covered[key]; ok {
				continue
			}
			role, ok := oldRoles[roleName]
			if !ok {
				continue
			}
			c, emit := assignmentChange(name, roleName, role, allRoles, false, logins, kube, escRes, escVerbs)
			if emit {
				covered[key] = struct{}{}
				out = append(out, c)
			}
		}
	}
	return out
}

func synthBotAssignments(
	oldSnap, newSnap *snapshot.Snapshot,
	opts Options,
	allRoles, newRoles, oldRoles map[string]snapshot.Role,
	logins, kube, escRes, escVerbs map[string]struct{},
	covered map[string]struct{},
) []Change {
	oldB := indexBots(oldSnap)
	newB := indexBots(newSnap)
	names := map[string]struct{}{}
	for n := range oldB {
		names[n] = struct{}{}
	}
	for n := range newB {
		names[n] = struct{}{}
	}
	var out []Change
	for _, name := range sortedKeys(names) {
		if opts.User != "" && name != opts.User {
			continue
		}
		ob, oOK := oldB[name]
		nb, nOK := newB[name]
		var oldRolesList, newRolesList []string
		if oOK {
			oldRolesList = ob.Roles
		}
		if nOK {
			newRolesList = nb.Roles
		}
		// Prefer Teleport user name when present (avoid duplicating a matching user assign).
		holder := name
		if nOK && nb.UserName != "" {
			holder = nb.UserName
		} else if oOK && ob.UserName != "" {
			holder = ob.UserName
		}
		added, removed := sliceDiff(oldRolesList, newRolesList)
		for _, roleName := range added {
			if opts.Role != "" && roleName != opts.Role {
				continue
			}
			key := holder + "|" + roleName + "|1"
			if _, ok := covered[key]; ok {
				continue
			}
			// Also skip if covered under bot name.
			botKey := name + "|" + roleName + "|1"
			if _, ok := covered[botKey]; ok {
				continue
			}
			role, ok := newRoles[roleName]
			if !ok {
				continue
			}
			c, emit := assignmentChange(holder, roleName, role, allRoles, true, logins, kube, escRes, escVerbs)
			if emit {
				covered[key] = struct{}{}
				covered[botKey] = struct{}{}
				c.Examples = uniqueStrings(append(c.Examples, name))
				out = append(out, c)
			}
		}
		for _, roleName := range removed {
			if opts.Role != "" && roleName != opts.Role {
				continue
			}
			key := holder + "|" + roleName + "|0"
			if _, ok := covered[key]; ok {
				continue
			}
			botKey := name + "|" + roleName + "|0"
			if _, ok := covered[botKey]; ok {
				continue
			}
			role, ok := oldRoles[roleName]
			if !ok {
				continue
			}
			c, emit := assignmentChange(holder, roleName, role, allRoles, false, logins, kube, escRes, escVerbs)
			if emit {
				covered[key] = struct{}{}
				covered[botKey] = struct{}{}
				c.Examples = uniqueStrings(append(c.Examples, name))
				out = append(out, c)
			}
		}
	}
	return out
}

func assignmentChange(
	who, roleName string,
	role snapshot.Role,
	allRoles map[string]snapshot.Role,
	gained bool,
	logins, kube, escRes, escVerbs map[string]struct{},
) (Change, bool) {
	bits := rolePrivilegedBits(role, allRoles, logins, kube, escRes, escVerbs)
	rulesOnly := roleIsRulesOnly(role)
	hasAccess := len(bits) > 0 || rulesOnly || roleHasResourceSelectors(role)
	if !hasAccess {
		return Change{}, false
	}
	kind := KindAccessLost
	cause := CauseRoleRemoved
	title := fmt.Sprintf("role %s removed from %s", roleName, who)
	if gained {
		kind = KindAccessGained
		cause = CauseRoleAssigned
		title = fmt.Sprintf("role %s assigned to %s", roleName, who)
	}
	if len(bits) > 0 {
		title += " — " + strings.Join(bits, ", ")
	} else if rulesOnly {
		if roleRulesGrantAdmin(role) {
			title += " — admin rules"
		} else {
			title += " — read-only rules"
		}
	}
	c := Change{
		Kind:       kind,
		Cause:      cause,
		Title:      title,
		Role:       roleName,
		User:       who,
		Count:      1,
		Examples:   []string{who},
		Privileged: len(bits) > 0,
	}
	if c.Privileged {
		c.Severity = "high"
		if containsRootOrMasters(bits) || containsStr(bits, "privilege-escalation rules") {
			c.Severity = "critical"
		}
	}
	return c, true
}
