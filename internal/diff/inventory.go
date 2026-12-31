package diff

import (
	"fmt"
	"strings"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func diffInventory(oldSnap, newSnap *snapshot.Snapshot, opts Options, logins, kube, escRes, escVerbs map[string]struct{}) []Change {
	var out []Change
	out = append(out, diffUsers(oldSnap, newSnap, opts)...)
	out = append(out, diffRolesInv(oldSnap, newSnap, opts, logins, kube, escRes, escVerbs)...)
	out = append(out, diffResourcesInv(oldSnap, newSnap, opts)...)
	out = append(out, diffBotsInv(oldSnap, newSnap, opts, logins, kube, escRes, escVerbs)...)
	out = append(out, diffLocksInv(oldSnap, newSnap, opts)...)
	return out
}

func diffLocksInv(oldSnap, newSnap *snapshot.Snapshot, opts Options) []Change {
	oldL := indexLocks(oldSnap)
	newL := indexLocks(newSnap)
	var out []Change
	names := map[string]struct{}{}
	for n := range oldL {
		names[n] = struct{}{}
	}
	for n := range newL {
		names[n] = struct{}{}
	}
	for _, name := range sortedKeys(names) {
		ol, oOK := oldL[name]
		nl, nOK := newL[name]
		switch {
		case !oOK && nOK:
			out = append(out, Change{
				Kind:  KindLockAdded,
				Title: fmt.Sprintf("lock %s added (%s)", name, lockTargetSummary(nl)),
				Count: 1,
			})
		case oOK && !nOK:
			out = append(out, Change{
				Kind:  KindLockRemoved,
				Title: fmt.Sprintf("lock %s removed", name),
				Count: 1,
			})
		case oOK && nOK && !locksEqual(ol, nl):
			out = append(out, Change{
				Kind:  KindLockChanged,
				Title: fmt.Sprintf("lock %s changed", name),
				Count: 1,
			})
		}
	}
	return out
}

func indexLocks(s *snapshot.Snapshot) map[string]snapshot.Lock {
	m := make(map[string]snapshot.Lock)
	if s == nil {
		return m
	}
	for _, l := range s.Locks {
		m[l.Name] = l
	}
	return m
}

func locksEqual(a, b snapshot.Lock) bool {
	return a.Equal(b)
}

func lockTargetSummary(l snapshot.Lock) string {
	s := l.Targets.Summary()
	if s == "" {
		return "target unset"
	}
	return s
}

func diffUsers(oldSnap, newSnap *snapshot.Snapshot, opts Options) []Change {
	oldU := indexUsers(oldSnap)
	newU := indexUsers(newSnap)
	var out []Change

	names := map[string]struct{}{}
	for n := range oldU {
		names[n] = struct{}{}
	}
	for n := range newU {
		names[n] = struct{}{}
	}
	for _, name := range sortedKeys(names) {
		if opts.User != "" && name != opts.User {
			continue
		}
		ou, oOK := oldU[name]
		nu, nOK := newU[name]
		switch {
		case !oOK && nOK:
			out = append(out, Change{
				Kind:  KindUserAdded,
				Title: fmt.Sprintf("user %s added (roles: %s)", name, compactList(nu.Roles)),
				User:  name,
				Count: 1,
			})
		case oOK && !nOK:
			out = append(out, Change{
				Kind:  KindUserRemoved,
				Title: fmt.Sprintf("user %s removed", name),
				User:  name,
				Count: 1,
			})
		case oOK && nOK && !usersRolesTraitsEqual(ou, nu):
			added, removed := sliceDiff(ou.Roles, nu.Roles)
			var parts []string
			if len(added) > 0 {
				parts = append(parts, "roles +"+strings.Join(added, ","))
			}
			if len(removed) > 0 {
				parts = append(parts, "roles -"+strings.Join(removed, ","))
			}
			if !equalTraits(ou.Traits, nu.Traits) {
				parts = append(parts, "traits changed")
			}
			c := Change{
				Kind:  KindUserChanged,
				Title: fmt.Sprintf("user %s changed (%s)", name, strings.Join(parts, "; ")),
				User:  name,
				Count: 1,
			}
			if opts.Full {
				c.Fields = append(diffStringSlice("roles", ou.Roles, nu.Roles), diffLabelSelector("traits", ou.Traits, nu.Traits)...)
				c.Detail = formatFields(c.Fields)
			}
			out = append(out, c)
		}
	}
	return out
}

func diffRolesInv(oldSnap, newSnap *snapshot.Snapshot, opts Options, logins, kube, escRes, escVerbs map[string]struct{}) []Change {
	oldR := indexRoles(oldSnap)
	newR := indexRoles(newSnap)
	var out []Change
	names := map[string]struct{}{}
	for n := range oldR {
		names[n] = struct{}{}
	}
	for n := range newR {
		names[n] = struct{}{}
	}
	for _, name := range sortedKeys(names) {
		if opts.Role != "" && name != opts.Role {
			continue
		}
		or, oOK := oldR[name]
		nr, nOK := newR[name]
		switch {
		case !oOK && nOK:
			privBits := rolePrivilegedBits(nr, newR, logins, kube, escRes, escVerbs)
			c := Change{
				Kind:  KindRoleAdded,
				Title: fmt.Sprintf("role %s added", name),
				Role:  name,
				Count: 1,
			}
			if len(privBits) > 0 {
				c.Privileged = true
				c.Severity = "high"
				c.Title += " [" + strings.Join(privBits, ", ") + "]"
			}
			if opts.Full {
				c.Detail = compactJSON(nr)
			}
			out = append(out, c)
		case oOK && !nOK:
			out = append(out, Change{
				Kind:  KindRoleRemoved,
				Title: fmt.Sprintf("role %s removed", name),
				Role:  name,
				Count: 1,
			})
		case oOK && nOK:
			fields := diffRoleFields(or, nr)
			gains := rolePrivilegeGains(or, nr, newR, logins, kube, escRes, escVerbs)
			if len(fields) == 0 && len(gains) == 0 {
				continue
			}
			c := Change{
				Kind:   KindRoleChanged,
				Title:  fmt.Sprintf("role %s changed (%s)", name, summarizeFields(fields)),
				Role:   name,
				Count:  1,
				Fields: fields,
			}
			if len(fields) == 0 {
				c.Title = fmt.Sprintf("role %s changed", name)
			}
			if len(gains) > 0 {
				c.Privileged = true
				c.Severity = "high"
				c.Title += " [" + strings.Join(gains, ", ") + "]"
			}
			if opts.Full {
				c.Detail = formatFields(fields)
			}
			out = append(out, c)
		}
	}
	return out
}

func summarizeFields(fields []FieldChange) string {
	paths := make([]string, 0, len(fields))
	for _, f := range fields {
		paths = append(paths, f.Path)
	}
	return formatExamples(paths, 4)
}

func formatFields(fields []FieldChange) string {
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		parts = append(parts, fmt.Sprintf("%s: %s → %s", f.Path, emptyDash(f.Old), emptyDash(f.New)))
	}
	return strings.Join(parts, "\n")
}

func emptyDash(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func diffResourcesInv(oldSnap, newSnap *snapshot.Snapshot, opts Options) []Change {
	oldR := indexResources(oldSnap)
	newR := indexResources(newSnap)
	var out []Change
	keys := map[string]struct{}{}
	for k := range oldR {
		keys[k] = struct{}{}
	}
	for k := range newR {
		keys[k] = struct{}{}
	}
	for _, key := range sortedKeys(keys) {
		or, oOK := oldR[key]
		nr, nOK := newR[key]
		kind := ""
		if nOK {
			kind = canonicalKind(nr.Kind)
		} else {
			kind = canonicalKind(or.Kind)
		}
		if opts.Kind != "" && kind != canonicalKind(opts.Kind) {
			continue
		}
		switch {
		case !oOK && nOK:
			out = append(out, Change{
				Kind:         KindResourceAdded,
				Title:        fmt.Sprintf("%s %s added", kindNoun(kind), displayResource(nr)),
				Resource:     displayResource(nr),
				ResourceKind: kind,
				Count:        1,
			})
		case oOK && !nOK:
			out = append(out, Change{
				Kind:         KindResourceRemoved,
				Title:        fmt.Sprintf("%s %s removed", kindNoun(kind), displayResource(or)),
				Resource:     displayResource(or),
				ResourceKind: kind,
				Count:        1,
			})
		}
	}
	return out
}

func diffBotsInv(oldSnap, newSnap *snapshot.Snapshot, opts Options, logins, kube, escRes, escVerbs map[string]struct{}) []Change {
	oldB := indexBots(oldSnap)
	newB := indexBots(newSnap)
	allRoles := mergeRoleIndex(indexRoles(oldSnap), indexRoles(newSnap))
	var out []Change
	names := map[string]struct{}{}
	for n := range oldB {
		names[n] = struct{}{}
	}
	for n := range newB {
		names[n] = struct{}{}
	}
	for _, name := range sortedKeys(names) {
		if opts.User != "" && name != opts.User {
			continue
		}
		ob, oOK := oldB[name]
		nb, nOK := newB[name]
		switch {
		case !oOK && nOK:
			c := Change{
				Kind:  KindBotAdded,
				Title: fmt.Sprintf("bot %s added (roles: %s)", name, compactList(nb.Roles)),
				User:  name,
				Count: 1,
			}
			if bits := botRolesPrivBits(nb.Roles, allRoles, logins, kube, escRes, escVerbs); len(bits) > 0 {
				c.Privileged = true
				c.Severity = "critical"
				c.Title += " [" + strings.Join(bits, ", ") + "]"
			}
			out = append(out, c)
		case oOK && !nOK:
			out = append(out, Change{
				Kind:  KindBotRemoved,
				Title: fmt.Sprintf("bot %s removed", name),
				User:  name,
				Count: 1,
			})
		case oOK && nOK && !botsEqual(ob, nb):
			added, removed := sliceDiff(ob.Roles, nb.Roles)
			var parts []string
			if len(added) > 0 {
				parts = append(parts, "roles +"+strings.Join(added, ","))
			}
			if len(removed) > 0 {
				parts = append(parts, "roles -"+strings.Join(removed, ","))
			}
			if ob.UserName != nb.UserName {
				parts = append(parts, "user_name changed")
			}
			if ob.Status != nb.Status && ob.Status != "" && nb.Status != "" &&
				ob.Status != "unknown" && nb.Status != "unknown" {
				parts = append(parts, "status changed")
			}
			title := fmt.Sprintf("bot %s changed", name)
			if len(parts) > 0 {
				title = fmt.Sprintf("bot %s changed (%s)", name, strings.Join(parts, "; "))
			}
			c := Change{
				Kind:  KindBotChanged,
				Title: title,
				User:  name,
				Count: 1,
			}
			if bits := botRolesPrivBits(added, allRoles, logins, kube, escRes, escVerbs); len(bits) > 0 {
				c.Privileged = true
				c.Severity = "critical"
				c.Title += " [" + strings.Join(bits, ", ") + "]"
			}
			c.Fields = diffStringSlice("roles", ob.Roles, nb.Roles)
			if ob.UserName != nb.UserName {
				c.Fields = append(c.Fields, FieldChange{Path: "user_name", Old: ob.UserName, New: nb.UserName})
			}
			if opts.Full {
				c.Detail = formatFields(c.Fields)
			}
			out = append(out, c)
		}
	}
	return out
}

func botRolesPrivBits(roles []string, allRoles map[string]snapshot.Role, logins, kube, escRes, escVerbs map[string]struct{}) []string {
	var hits []string
	for _, rname := range roles {
		role, ok := allRoles[rname]
		if !ok {
			continue
		}
		hits = append(hits, rolePrivilegedBits(role, allRoles, logins, kube, escRes, escVerbs)...)
	}
	return uniqueStrings(hits)
}
