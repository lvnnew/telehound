package diff

import (
	"fmt"
	"sort"
	"strings"

	"github.com/lvnnew/telehound/internal/output"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

// edgeKey uniquely identifies a user→resource grant via a role (canonical resource id).
type edgeKey struct {
	User, Role, ResKey string
}

type edgeDetail struct {
	key        edgeKey
	display    string
	kind       string
	logins     []string
	kubeGroups []string
	kubeUsers  []string
	dbUsers    []string
	dbNames    []string
	privileged bool
	privHints  []string
	uncertain  bool
}

// buildEdges streams assigned grants. skipUsers are omitted entirely (caller
// verified their access inputs and dependencies are unchanged vs the other snap).
func buildEdges(snap *snapshot.Snapshot, logins, kube map[string]struct{}, skipUsers map[string]struct{}) map[edgeKey]edgeDetail {
	out := make(map[edgeKey]edgeDetail)
	if snap == nil {
		return out
	}
	// Identical inventory + stable principals: skip evaluation entirely.
	if len(skipUsers) > 0 && allUsersSkipped(snap, skipUsers) {
		return out
	}
	byName := indexResourcesByKindName(snap)
	eval := &rbac.Evaluator{Snap: snap}
	eval.EachAssignedGrant(func(g rbac.Grant) bool {
		if len(skipUsers) > 0 {
			if _, skip := skipUsers[g.User]; skip {
				return true
			}
		}
		res, ok := byName[canonicalKind(string(g.ResourceKind))+"\x00"+g.ResourceName]
		if !ok {
			res, ok = findResource(snap, string(g.ResourceKind), g.ResourceName)
			if !ok {
				return true
			}
		}
		key := edgeKey{User: g.User, Role: g.Role, ResKey: resourceKey(res)}
		priv, hints := grantPrivileged(g, logins, kube)
		out[key] = edgeDetail{
			key:        key,
			display:    displayResource(res),
			kind:       canonicalKind(string(g.ResourceKind)),
			logins:     append([]string(nil), g.Logins...),
			kubeGroups: append([]string(nil), g.KubernetesGroups...),
			kubeUsers:  append([]string(nil), g.KubernetesUsers...),
			dbUsers:    append([]string(nil), g.DatabaseUsers...),
			dbNames:    append([]string(nil), g.DatabaseNames...),
			privileged: priv,
			privHints:  hints,
			uncertain:  g.Uncertain,
		}
		return true
	})
	return out
}

func allUsersSkipped(snap *snapshot.Snapshot, skipUsers map[string]struct{}) bool {
	if snap == nil || len(skipUsers) == 0 {
		return false
	}
	for _, u := range snap.Users {
		if _, ok := skipUsers[u.Name]; !ok {
			return false
		}
	}
	return true
}

// indexResourcesByKindName maps canonicalKind\x00name → resource for O(1) lookup.
func indexResourcesByKindName(snap *snapshot.Snapshot) map[string]snapshot.Resource {
	m := make(map[string]snapshot.Resource)
	for _, r := range allResources(snap) {
		m[canonicalKind(r.Kind)+"\x00"+r.Name] = r
	}
	return m
}

// usersUnchangedAccessInputs returns users whose roles, traits, and every
// held role definition are identical across snaps. Safe to skip their access
// edge comparison when the resource inventory identity set is also unchanged.
func usersUnchangedAccessInputs(oldSnap, newSnap *snapshot.Snapshot) map[string]struct{} {
	out := map[string]struct{}{}
	if oldSnap == nil || newSnap == nil {
		return out
	}
	oldUsers := indexUsers(oldSnap)
	newUsers := indexUsers(newSnap)
	oldRoles := indexRoles(oldSnap)
	newRoles := indexRoles(newSnap)
	oldResKeys := resourceIdentitySet(oldSnap)
	newResKeys := resourceIdentitySet(newSnap)
	if !stringSetEqual(oldResKeys, newResKeys) {
		return out // resource set changed — must compare all edges
	}
	for name, ou := range oldUsers {
		nu, ok := newUsers[name]
		if !ok {
			continue
		}
		if !sameStringSet(ou.Roles, nu.Roles) || !equalTraits(ou.Traits, nu.Traits) {
			continue
		}
		stable := true
		for _, rn := range ou.Roles {
			or, oOK := oldRoles[rn]
			nr, nOK := newRoles[rn]
			if !oOK || !nOK || !rolesEqual(or, nr) {
				stable = false
				break
			}
		}
		if stable {
			out[name] = struct{}{}
		}
	}
	return out
}

func resourceIdentitySet(s *snapshot.Snapshot) map[string]struct{} {
	m := map[string]struct{}{}
	for _, r := range allResources(s) {
		m[resourceKey(r)] = struct{}{}
	}
	return m
}

func stringSetEqual(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ma := map[string]struct{}{}
	for _, x := range a {
		ma[x] = struct{}{}
	}
	for _, x := range b {
		if _, ok := ma[x]; !ok {
			return false
		}
	}
	return len(ma) == len(b)
}

func sortedEdgeKeys(m map[edgeKey]edgeDetail) []edgeKey {
	keys := make([]edgeKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.User != b.User {
			return a.User < b.User
		}
		if a.Role != b.Role {
			return a.Role < b.Role
		}
		return a.ResKey < b.ResKey
	})
	return keys
}

func findResource(snap *snapshot.Snapshot, kind, name string) (snapshot.Resource, bool) {
	for _, r := range allResources(snap) {
		if canonicalKind(r.Kind) != canonicalKind(kind) {
			continue
		}
		if r.Name == name || (r.Hostname != "" && strings.EqualFold(r.Hostname, name)) {
			return r, true
		}
	}
	return snapshot.Resource{}, false
}

type accessDelta struct {
	edge      edgeDetail
	gained    bool
	cause     string
	attrAdded []string
	attrLost  []string
}

func diffAccess(
	oldSnap, newSnap *snapshot.Snapshot,
	oldEdges, newEdges map[edgeKey]edgeDetail,
	opts Options,
	logins, kube map[string]struct{},
) []Change {
	oldUsers := indexUsers(oldSnap)
	newUsers := indexUsers(newSnap)
	oldRoles := indexRoles(oldSnap)
	newRoles := indexRoles(newSnap)
	oldRes := indexResources(oldSnap)
	newRes := indexResources(newSnap)

	var deltas []accessDelta

	newKeys := sortedEdgeKeys(newEdges)
	for _, k := range newKeys {
		ne := newEdges[k]
		if opts.User != "" && k.User != opts.User {
			continue
		}
		if opts.Role != "" && k.Role != opts.Role {
			continue
		}
		if opts.Kind != "" && ne.kind != canonicalKind(opts.Kind) {
			continue
		}
		oe, existed := oldEdges[k]
		if !existed {
			cause := inferCause(k, oldUsers, newUsers, oldRoles, newRoles, oldRes, newRes, true)
			deltas = append(deltas, accessDelta{edge: ne, gained: true, cause: cause})
			continue
		}
		added, lost := attrDiff(oe, ne)
		if len(added) == 0 && len(lost) == 0 {
			continue
		}
		cause := CauseRoleChanged
		if ou, ok := oldUsers[k.User]; ok {
			if nu, ok2 := newUsers[k.User]; ok2 && !equalTraits(ou.Traits, nu.Traits) {
				cause = CauseTraitsChanged
			}
		}
		if or, ok := oldRoles[k.Role]; ok {
			if nr, ok2 := newRoles[k.Role]; ok2 && !rolesEqual(or, nr) {
				cause = CauseRoleChanged
			}
		}
		if len(added) > 0 {
			d := accessDelta{edge: ne, gained: true, cause: cause, attrAdded: added}
			d.edge.privileged = attrsPrivileged(added, logins, kube)
			d.edge.privHints = filterPrivHints(added, logins, kube)
			deltas = append(deltas, d)
		}
		if len(lost) > 0 {
			deltas = append(deltas, accessDelta{edge: oe, gained: false, cause: cause, attrLost: lost})
		}
	}

	for _, k := range sortedEdgeKeys(oldEdges) {
		oe := oldEdges[k]
		if opts.User != "" && k.User != opts.User {
			continue
		}
		if opts.Role != "" && k.Role != opts.Role {
			continue
		}
		if opts.Kind != "" && oe.kind != canonicalKind(opts.Kind) {
			continue
		}
		if _, ok := newEdges[k]; ok {
			continue
		}
		cause := inferCause(k, oldUsers, newUsers, oldRoles, newRoles, oldRes, newRes, false)
		deltas = append(deltas, accessDelta{edge: oe, gained: false, cause: cause})
	}

	return groupAccessDeltas(deltas, opts)
}

func filterPrivHints(attrs []string, logins, kube map[string]struct{}) []string {
	var hits []string
	for _, a := range attrs {
		if strings.HasPrefix(a, "login ") {
			l := strings.TrimPrefix(a, "login ")
			if _, ok := logins[l]; ok {
				hits = append(hits, a)
			}
		}
		if strings.HasPrefix(a, "kube group ") {
			g := strings.TrimPrefix(a, "kube group ")
			if _, ok := kube[g]; ok {
				hits = append(hits, a)
			}
		}
	}
	return hits
}

func attrsPrivileged(attrs []string, logins, kube map[string]struct{}) bool {
	return len(filterPrivHints(attrs, logins, kube)) > 0
}

func attrDiff(old, new edgeDetail) (added, lost []string) {
	al, rl := sliceDiff(old.logins, new.logins)
	for _, l := range al {
		added = append(added, "login "+l)
	}
	for _, l := range rl {
		lost = append(lost, "login "+l)
	}
	ag, rg := sliceDiff(old.kubeGroups, new.kubeGroups)
	for _, g := range ag {
		added = append(added, "kube group "+g)
	}
	for _, g := range rg {
		lost = append(lost, "kube group "+g)
	}
	au, ru := sliceDiff(old.kubeUsers, new.kubeUsers)
	for _, u := range au {
		added = append(added, "kube user "+u)
	}
	for _, u := range ru {
		lost = append(lost, "kube user "+u)
	}
	adu, rdu := sliceDiff(old.dbUsers, new.dbUsers)
	for _, u := range adu {
		added = append(added, "db user "+u)
	}
	for _, u := range rdu {
		lost = append(lost, "db user "+u)
	}
	addedNames, removedNames := sliceDiff(old.dbNames, new.dbNames)
	for _, n := range addedNames {
		added = append(added, "db name "+n)
	}
	for _, n := range removedNames {
		lost = append(lost, "db name "+n)
	}
	return added, lost
}

func inferCause(
	k edgeKey,
	oldUsers, newUsers map[string]snapshot.User,
	oldRoles, newRoles map[string]snapshot.Role,
	oldRes, newRes map[string]snapshot.Resource,
	gained bool,
) string {
	_, oldHasUser := oldUsers[k.User]
	_, newHasUser := newUsers[k.User]
	if !gained && oldHasUser && !newHasUser {
		return CauseRoleRemoved
	}

	ou := oldUsers[k.User]
	nu := newUsers[k.User]
	oldHasRole := containsStr(ou.Roles, k.Role)
	newHasRole := containsStr(nu.Roles, k.Role)
	if gained && !oldHasRole && newHasRole {
		return CauseRoleAssigned
	}
	if !gained && oldHasRole && !newHasRole {
		return CauseRoleRemoved
	}

	_, oldHasRes := oldRes[k.ResKey]
	_, newHasRes := newRes[k.ResKey]
	if gained && !oldHasRes && newHasRes {
		return CauseResourceAdded
	}
	if !gained && oldHasRes && !newHasRes {
		return CauseResourceRemoved
	}

	if oldHasRes && newHasRes {
		or, nr := oldRes[k.ResKey], newRes[k.ResKey]
		if !equalStableLabels(or.Labels, nr.Labels) {
			return CauseLabelsChanged
		}
	}

	if oldHasUser && newHasUser && !equalTraits(ou.Traits, nu.Traits) {
		return CauseTraitsChanged
	}

	if or, ok := oldRoles[k.Role]; ok {
		if nr, ok2 := newRoles[k.Role]; ok2 && !rolesEqual(or, nr) {
			return CauseRoleChanged
		}
	}
	if gained && !oldHasRole {
		return CauseRoleAssigned
	}
	if !gained && !newHasRole {
		return CauseRoleRemoved
	}
	return CauseUnknown
}

func containsStr(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

type accessGroup struct {
	gained     bool
	cause      string
	role       string
	resKey     string
	kind       string
	display    string
	privileged bool
	privHints  []string
	uncertain  bool
	attrs      string
	users      map[string]struct{}
	resources  map[string]string // resKey -> display
	roles      map[string]struct{}
}

func groupAccessDeltas(deltas []accessDelta, opts Options) []Change {
	// Role assign/remove: one group per role.
	// Resource add/remove: one group per resource (all roles collapsed).
	// Other causes: per (role, res, attrs, gained).
	groups := map[string]*accessGroup{}

	for _, d := range deltas {
		if opts.PrivilegedOnly && !d.edge.privileged {
			continue
		}
		attrs := d.attrAdded
		if !d.gained {
			attrs = d.attrLost
		}
		attrKey := strings.Join(attrs, "|")

		var gk string
		switch d.cause {
		case CauseRoleAssigned, CauseRoleRemoved:
			gk = fmt.Sprintf("role|%v|%s|%s", d.gained, d.cause, d.edge.key.Role)
		case CauseResourceAdded, CauseResourceRemoved:
			gk = fmt.Sprintf("res|%v|%s|%s", d.gained, d.cause, d.edge.key.ResKey)
		default:
			gk = fmt.Sprintf("edge|%v|%s|%s|%s|%s", d.gained, d.cause, d.edge.key.Role, d.edge.key.ResKey, attrKey)
		}

		g, ok := groups[gk]
		if !ok {
			g = &accessGroup{
				gained:     d.gained,
				cause:      d.cause,
				role:       d.edge.key.Role,
				resKey:     d.edge.key.ResKey,
				kind:       d.edge.kind,
				display:    d.edge.display,
				privileged: d.edge.privileged,
				privHints:  append([]string(nil), d.edge.privHints...),
				uncertain:  d.edge.uncertain,
				attrs:      attrKey,
				users:      map[string]struct{}{},
				resources:  map[string]string{},
				roles:      map[string]struct{}{},
			}
			groups[gk] = g
		}
		g.users[d.edge.key.User] = struct{}{}
		g.resources[d.edge.key.ResKey] = d.edge.display
		g.roles[d.edge.key.Role] = struct{}{}
		if d.edge.privileged {
			g.privileged = true
			g.privHints = mergeUnique(g.privHints, d.edge.privHints)
		}
		if d.edge.uncertain {
			g.uncertain = true
		}
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	type sortable struct {
		key string
		g   *accessGroup
	}
	items := make([]sortable, 0, len(keys))
	for _, k := range keys {
		items = append(items, sortable{k, groups[k]})
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i].g, items[j].g
		if a.privileged != b.privileged {
			return a.privileged
		}
		if a.gained != b.gained {
			return a.gained
		}
		if a.cause != b.cause {
			return a.cause < b.cause
		}
		if a.role != b.role {
			return a.role < b.role
		}
		if a.display != b.display {
			return a.display < b.display
		}
		return items[i].key < items[j].key
	})

	var out []Change
	for _, it := range items {
		g := it.g
		users := sortedKeys(g.users)
		title := formatAccessGroupTitle(g, users)
		kind := KindAccessLost
		if g.gained {
			kind = KindAccessGained
		}
		c := Change{
			Kind:         kind,
			Cause:        g.cause,
			Privileged:   g.privileged,
			Title:        title,
			Role:         g.role,
			Resource:     g.display,
			ResourceKind: g.kind,
			Count:        len(users),
			Examples:     append([]string(nil), users...),
		}
		if g.privileged {
			c.Severity = "high"
			if containsRootOrMasters(g.privHints) {
				c.Severity = "critical"
			}
		}
		if opts.Full {
			c.Detail = formatAccessGroupDetail(g, users)
		}
		out = append(out, c)
	}
	return out
}

func mergeUnique(a, b []string) []string {
	m := map[string]struct{}{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if _, ok := m[s]; ok || s == "" {
			continue
		}
		m[s] = struct{}{}
		out = append(out, s)
	}
	sortStrings(out)
	return out
}

func containsRootOrMasters(hints []string) bool {
	for _, h := range hints {
		if strings.Contains(h, "root") || strings.Contains(h, "system:masters") || strings.Contains(h, "Administrator") {
			return true
		}
	}
	return false
}

func formatUsersPhrase(users []string) string {
	if len(users) == 1 {
		return users[0]
	}
	return output.Plural(len(users), "user", "users") + ": " + formatExamples(users, 3)
}

func formatRolesVia(roles map[string]struct{}, fallback string) string {
	list := sortedKeys(roles)
	if len(list) == 0 && fallback != "" {
		list = []string{fallback}
	}
	if len(list) == 0 {
		return ""
	}
	if len(list) == 1 {
		return " via role " + list[0]
	}
	return " via roles " + formatExamples(list, 3)
}

func formatAccessGroupTitle(g *accessGroup, users []string) string {
	who := formatUsersPhrase(users)
	via := formatRolesVia(g.roles, g.role)
	priv := ""
	if g.privileged && len(g.privHints) > 0 {
		priv = " [" + strings.Join(g.privHints, ", ") + "]"
	}
	if g.uncertain {
		priv += " [uncertain]"
	}
	attrBit := ""
	if g.attrs != "" {
		attrBit = " (" + strings.ReplaceAll(g.attrs, "|", ", ") + ")"
	}
	nRes := len(g.resources)
	resBit := output.Plural(nRes, "resource", "resources")

	switch g.cause {
	case CauseResourceAdded:
		return fmt.Sprintf("%s %s added, reachable by %s%s%s", kindNoun(g.kind), g.display, who, via, priv)
	case CauseResourceRemoved:
		return fmt.Sprintf("%s %s removed; %s lost access%s%s", kindNoun(g.kind), g.display, who, via, priv)
	case CauseRoleAssigned:
		return fmt.Sprintf("role %s assigned to %s — grants %s%s", g.role, who, resBit, priv)
	case CauseRoleRemoved:
		return fmt.Sprintf("role %s removed from %s — lost %s%s", g.role, who, resBit, priv)
	case CauseLabelsChanged:
		verb := "gained"
		if !g.gained {
			verb = "lost"
		}
		return fmt.Sprintf("labels changed on %s %s — %s %s access%s%s%s", kindNoun(g.kind), g.display, who, verb, via, attrBit, priv)
	case CauseTraitsChanged:
		verb := "gained"
		if !g.gained {
			verb = "lost"
		}
		return fmt.Sprintf("traits changed — %s %s %s %s%s%s%s", who, verb, kindNoun(g.kind), g.display, via, attrBit, priv)
	case CauseRoleChanged:
		verb := "gained"
		if !g.gained {
			verb = "lost"
		}
		if nRes > 1 {
			return fmt.Sprintf("role %s changed — %s %s %s%s%s", g.role, who, verb, resBit, attrBit, priv)
		}
		return fmt.Sprintf("role %s changed — %s %s %s %s%s%s", g.role, who, verb, kindNoun(g.kind), g.display, attrBit, priv)
	}

	verb := "gained"
	if !g.gained {
		verb = "lost"
	}
	return fmt.Sprintf("%s %s %s %s%s%s%s", who, verb, kindNoun(g.kind), g.display, via, attrBit, priv)
}

func formatAccessGroupDetail(g *accessGroup, users []string) string {
	parts := []string{
		fmt.Sprintf("users (%d): %s", len(users), strings.Join(users, ", ")),
	}
	if roles := sortedKeys(g.roles); len(roles) > 0 {
		parts = append(parts, "roles: "+strings.Join(roles, ", "))
	} else if g.role != "" {
		parts = append(parts, "role: "+g.role)
	}
	parts = append(parts, "cause: "+g.cause)
	if len(g.resources) > 0 {
		resNames := make([]string, 0, len(g.resources))
		for _, d := range g.resources {
			resNames = append(resNames, d)
		}
		sortStrings(resNames)
		parts = append(parts, fmt.Sprintf("resources (%d): %s", len(resNames), strings.Join(resNames, ", ")))
	}
	if g.attrs != "" {
		parts = append(parts, "attributes: "+strings.ReplaceAll(g.attrs, "|", ", "))
	}
	return strings.Join(parts, "\n")
}

func kindNoun(kind string) string {
	switch canonicalKind(kind) {
	case "node":
		return "node"
	case "kube_cluster":
		return "kube"
	case "db":
		return "db"
	case "app":
		return "app"
	case "windows_desktop":
		return "desktop"
	default:
		return kind
	}
}
