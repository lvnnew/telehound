package output

import (
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

const compactExampleN = 5

// GrantQuery filters and display options for compact what-can / who-can.
type GrantQuery struct {
	Kind   rbac.ResourceKind
	Match  string
	By     string // role | resource | user
	WhoCan bool
	Snap   *snapshot.Snapshot
}

// FilterGrants applies --kind and --match (substring or glob) to grants.
func FilterGrants(snap *snapshot.Snapshot, grants []rbac.Grant, kind rbac.ResourceKind, match string) []rbac.Grant {
	match = strings.TrimSpace(match)
	var out []rbac.Grant
	for _, g := range grants {
		if kind != "" && g.ResourceKind != kind {
			continue
		}
		if match != "" && !grantMatches(snap, g, match) {
			continue
		}
		out = append(out, g)
	}
	return out
}

func grantMatches(snap *snapshot.Snapshot, g rbac.Grant, match string) bool {
	candidates := []string{g.ResourceName, g.User, g.Role}
	if snap != nil {
		candidates = append(candidates, snap.DisplayNameFor(string(g.ResourceKind), g.ResourceName))
	}
	ml := strings.ToLower(match)
	glob := strings.ContainsAny(match, "*?[")
	for _, c := range candidates {
		if c == "" {
			continue
		}
		cl := strings.ToLower(c)
		if glob {
			if ok, _ := path.Match(ml, cl); ok {
				return true
			}
			continue
		}
		if strings.Contains(cl, ml) {
			return true
		}
	}
	return false
}

func displayResource(snap *snapshot.Snapshot, g rbac.Grant) string {
	if snap == nil {
		return g.ResourceName
	}
	return snap.DisplayNameFor(string(g.ResourceKind), g.ResourceName)
}

func kindShort(kind rbac.ResourceKind, n int) string {
	switch kind {
	case rbac.ResourceNode:
		if n == 1 {
			return "node"
		}
		return "nodes"
	case rbac.ResourceKubeCluster:
		return "kube"
	case rbac.ResourceDB:
		return "db"
	case rbac.ResourceApp:
		if n == 1 {
			return "app"
		}
		return "apps"
	case rbac.ResourceWindowsDesktop:
		if n == 1 {
			return "desktop"
		}
		return "desktops"
	default:
		return string(kind)
	}
}

func compactKindOrder() []rbac.ResourceKind {
	return []rbac.ResourceKind{
		rbac.ResourceApp,
		rbac.ResourceNode,
		rbac.ResourceKubeCluster,
		rbac.ResourceDB,
		rbac.ResourceWindowsDesktop,
	}
}

func accessHint(kind rbac.ResourceKind, grants []rbac.Grant) string {
	logins := map[string]struct{}{}
	groups := map[string]struct{}{}
	dbUsers := map[string]struct{}{}
	for _, g := range grants {
		for _, l := range g.Logins {
			logins[l] = struct{}{}
		}
		for _, x := range g.KubernetesGroups {
			groups[x] = struct{}{}
		}
		for _, x := range g.DatabaseUsers {
			dbUsers[x] = struct{}{}
		}
	}
	switch kind {
	case rbac.ResourceNode, rbac.ResourceWindowsDesktop:
		if s := joinSet(logins); s != "" {
			return "login " + s
		}
	case rbac.ResourceKubeCluster:
		if s := joinSet(groups); s != "" {
			return "groups " + s
		}
	case rbac.ResourceDB:
		if s := joinSet(dbUsers); s != "" {
			return "db users " + s
		}
	}
	return ""
}

func lockedGrantCount(grants []rbac.Grant) int {
	n := 0
	for _, g := range grants {
		if g.Locked {
			n++
		}
	}
	return n
}

func joinSet(m map[string]struct{}) string {
	if len(m) == 0 {
		return ""
	}
	ss := make([]string, 0, len(m))
	for s := range m {
		ss = append(ss, s)
	}
	sort.Strings(ss)
	return strings.Join(ss, ",")
}

// viaReason reduces Grant.Via to what is worth showing. A plain label match is
// the default and says nothing about the grant, so it is dropped. Bot
// impersonation is marked on principals instead of the role matching line.
func viaReason(via string) string {
	via = strings.TrimSpace(via)
	if i := strings.Index(via, ": "); i >= 0 {
		via = via[i+2:]
	}
	var parts []string
	for _, p := range strings.Split(via, "; ") {
		switch {
		case p == "" || p == "all selector keys matched":
		case p == "via bot impersonation" || strings.EqualFold(p, "via bot impersonation"):
			// shown on the user list, not as a role matching reason
		case strings.Contains(p, "wildcard selector *:*"):
			parts = append(parts, "*:* wildcard")
		default:
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "; ")
}

func grantViaBot(g rbac.Grant) bool {
	return strings.Contains(g.Via, "via bot impersonation")
}

func formatWhoCanUser(q GrantQuery, name string, grants []rbac.Grant) string {
	label := name
	for _, g := range grants {
		if g.User == name && grantViaBot(g) {
			label = name + " (bot)"
			break
		}
	}
	if label == name && q.Snap != nil {
		if _, ok := q.Snap.LookupBot(name); ok {
			label = name + " (bot)"
		}
	}
	for _, g := range grants {
		if g.User == name && (g.Uncertain || g.Denied) {
			return label + " [uncertain]"
		}
	}
	return label
}

func uniqueDisplayNames(snap *snapshot.Snapshot, grants []rbac.Grant) []string {
	seen := map[string]struct{}{}
	var names []string
	for _, g := range grants {
		n := displayResource(snap, g)
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func examplesLine(names []string, n int) string {
	if len(names) == 0 {
		return ""
	}
	if n <= 0 || len(names) <= n {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s +%d more", strings.Join(names[:n], ", "), len(names)-n)
}

// fitExamplesLine builds an examples list that fits the terminal width (prefix
// is the label already printed, e.g. "  users: " or "  nodes: ").
func fitExamplesLine(o Options, prefix string, names []string, softCap int) string {
	if len(names) == 0 {
		return ""
	}
	if o.Wide {
		return examplesLine(names, softCap)
	}
	budget := terminalWidth() - displayWidth(prefix)
	if budget < 24 {
		budget = 24
	}
	limit := softCap
	if limit <= 0 || limit > len(names) {
		limit = len(names)
	}
	for limit >= 1 {
		line := examplesLine(names, limit)
		if displayWidth(line) <= budget || limit == 1 {
			return line
		}
		limit--
	}
	return examplesLine(names, 1)
}

func roleTag(role string) string {
	if analyze.IsTeleportPreset(role) {
		return "  [preset]"
	}
	return ""
}

// PrintEffectiveAccess writes the deduped access summary for a user.
// Confirmed grants and uncertain (unevaluable-deny) grants are counted separately.
func PrintEffectiveAccess(o Options, snap *snapshot.Snapshot, grants []rbac.Grant) {
	w := o.writer()
	confirmed, uncertain := splitUncertainGrants(grants)
	_, _ = fmt.Fprintln(w, "Effective access")
	if len(confirmed) == 0 {
		_, _ = fmt.Fprintln(w, "  (no resource access)")
	} else {
		printAccessSummaryBody(w, snap, confirmed)
	}
	if len(uncertain) > 0 {
		_, _ = fmt.Fprintln(w, "Uncertain access [uncertain]")
		printAccessSummaryBody(w, snap, uncertain)
	}
	if len(confirmed) == 0 && len(uncertain) == 0 {
		_, _ = fmt.Fprintln(w)
		return
	}
	_, _ = fmt.Fprintln(w)
}

func splitUncertainGrants(grants []rbac.Grant) (confirmed, uncertain []rbac.Grant) {
	for _, g := range grants {
		if g.Uncertain || g.Denied {
			uncertain = append(uncertain, g)
		} else {
			confirmed = append(confirmed, g)
		}
	}
	return confirmed, uncertain
}

func printAccessSummaryBody(w io.Writer, snap *snapshot.Snapshot, grants []rbac.Grant) {
	byKind := map[rbac.ResourceKind]map[string]struct{}{}
	logins := map[string]struct{}{}
	groups := map[string]struct{}{}
	roleRes := map[string]map[string]struct{}{}
	for _, g := range grants {
		if byKind[g.ResourceKind] == nil {
			byKind[g.ResourceKind] = map[string]struct{}{}
		}
		byKind[g.ResourceKind][g.ResourceName] = struct{}{}
		for _, l := range g.Logins {
			logins[l] = struct{}{}
		}
		for _, x := range g.KubernetesGroups {
			groups[x] = struct{}{}
		}
		if roleRes[g.Role] == nil {
			roleRes[g.Role] = map[string]struct{}{}
		}
		roleRes[g.Role][string(g.ResourceKind)+"/"+g.ResourceName] = struct{}{}
	}

	var parts []string
	for _, k := range compactKindOrder() {
		if n := len(byKind[k]); n > 0 {
			parts = append(parts, kindCount(k, n))
		}
	}
	_, _ = fmt.Fprintf(w, "  %s\n", strings.Join(parts, " · "))
	if s := joinSet(logins); s != "" {
		_, _ = fmt.Fprintf(w, "  logins: %s\n", s)
	}
	if s := joinSet(groups); s != "" {
		_, _ = fmt.Fprintf(w, "  k8s groups: %s\n", s)
	}
	broadest, cover := "", 0
	for role, set := range roleRes {
		if len(set) > cover || (len(set) == cover && (broadest == "" || role < broadest)) {
			broadest, cover = role, len(set)
		}
	}
	if broadest != "" {
		_, _ = fmt.Fprintf(w, "  broadest role: %s%s (%s)\n", broadest, roleTag(broadest), Plural(cover, "resource", "resources"))
	}
	if snap != nil && snap.Activity != nil && len(grants) > 0 {
		user := grants[0].User
		idx := snapshot.IndexActivity(snap.Activity)
		win := snap.Activity.Window
		if win == "" {
			win = fmt.Sprintf("%dd", snap.Activity.WindowDays)
		}
		if u, ok := idx.Users[user]; ok && u.LastSeen != nil {
			_, _ = fmt.Fprintf(w, "  last used: %s\n", u.LastSeen.UTC().Format("2006-01-02"))
		} else if u, ok := idx.Users[user]; ok && u.LastLogin != nil {
			_, _ = fmt.Fprintf(w, "  last login: %s\n", u.LastLogin.UTC().Format("2006-01-02"))
		} else if idx.HasData {
			_, _ = fmt.Fprintf(w, "  last used: never in %s\n", win)
		}
	}
}

// PrintWhatCanCompact prints per-role compact summaries for one user.
func PrintWhatCanCompact(o Options, q GrantQuery, user string, grants []rbac.Grant, title string) {
	w := o.writer()
	PrintEffectiveAccess(o, q.Snap, grants)
	if title != "" {
		_, _ = fmt.Fprintf(w, "%s\n\n", title)
	}
	confirmed, uncertain := splitUncertainGrants(grants)
	if len(confirmed) == 0 && len(uncertain) == 0 {
		_, _ = fmt.Fprintln(w, "(no access grants)")
		return
	}
	if q.By == "resource" {
		printWhatCanByResource(o, q, confirmed)
		if len(uncertain) > 0 {
			_, _ = fmt.Fprintln(w, "Uncertain (unevaluable deny expression)")
			_, _ = fmt.Fprintln(w)
			printWhatCanByResource(o, q, uncertain)
		}
		return
	}

	printWhatCanByRole(o, q, confirmed)
	if len(uncertain) > 0 {
		_, _ = fmt.Fprintln(w, "Uncertain (unevaluable deny expression)")
		_, _ = fmt.Fprintln(w)
		printWhatCanByRole(o, q, uncertain)
	}
}

func printWhatCanByRole(o Options, q GrantQuery, grants []rbac.Grant) {
	w := o.writer()
	byRole := map[string][]rbac.Grant{}
	for _, g := range grants {
		byRole[g.Role] = append(byRole[g.Role], g)
	}
	roles := make([]string, 0, len(byRole))
	for r := range byRole {
		roles = append(roles, r)
	}
	sort.Strings(roles)

	for _, role := range roles {
		rg := byRole[role]
		_, _ = fmt.Fprintf(w, "role %s%s  %s\n", role, roleTag(role), roleKindSummary(rg))
		reasons := uniqueReasons(rg)
		if len(reasons) > 0 {
			_, _ = fmt.Fprintf(w, "  matching: %s\n", strings.Join(reasons, "; "))
		}
		printKindExamples(o, q, rg)
		_, _ = fmt.Fprintln(w)
	}
}

func roleKindSummary(grants []rbac.Grant) string {
	byKind := map[rbac.ResourceKind][]rbac.Grant{}
	for _, g := range grants {
		byKind[g.ResourceKind] = append(byKind[g.ResourceKind], g)
	}
	var parts []string
	for _, k := range compactKindOrder() {
		gs := byKind[k]
		names := map[string]struct{}{}
		for _, g := range gs {
			names[g.ResourceName] = struct{}{}
		}
		if len(names) == 0 {
			continue
		}
		part := kindCount(k, len(names))
		if hint := accessHint(k, gs); hint != "" {
			part += " (" + hint + ")"
		}
		if lockedGrantCount(gs) > 0 {
			part += " [locked]"
		}
		if uncertainGrantCount(gs) > 0 {
			part += " [uncertain]"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, " · ")
}

func uncertainGrantCount(grants []rbac.Grant) int {
	n := 0
	for _, g := range grants {
		if g.Uncertain {
			n++
		}
	}
	return n
}

func uniqueReasons(grants []rbac.Grant) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, g := range grants {
		r := viaReason(g.Via)
		if r == "" {
			continue
		}
		if _, ok := seen[r]; ok {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func printKindExamples(o Options, q GrantQuery, grants []rbac.Grant) {
	w := o.writer()
	byKind := map[rbac.ResourceKind][]rbac.Grant{}
	for _, g := range grants {
		byKind[g.ResourceKind] = append(byKind[g.ResourceKind], g)
	}
	for _, k := range compactKindOrder() {
		gs := byKind[k]
		if len(gs) == 0 {
			continue
		}
		names := uniqueDisplayNames(q.Snap, gs)
		label := kindShort(k, len(names))
		prefix := "  " + label + ": "
		_, _ = fmt.Fprintf(w, "%s%s\n", prefix, fitExamplesLine(o, prefix, names, compactExampleN))
	}
}

func printWhatCanByResource(o Options, q GrantQuery, grants []rbac.Grant) {
	w := o.writer()
	type key struct {
		kind rbac.ResourceKind
		name string
	}
	byRes := map[key][]rbac.Grant{}
	for _, g := range grants {
		k := key{g.ResourceKind, g.ResourceName}
		byRes[k] = append(byRes[k], g)
	}
	keys := make([]key, 0, len(byRes))
	for k := range byRes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].kind != keys[j].kind {
			return keys[i].kind < keys[j].kind
		}
		a, b := displayResource(q.Snap, byRes[keys[i]][0]), displayResource(q.Snap, byRes[keys[j]][0])
		if a != b {
			return a < b
		}
		return keys[i].name < keys[j].name
	})
	for _, k := range keys {
		gs := byRes[k]
		label := displayResource(q.Snap, gs[0])
		last := ""
		if q.Snap != nil && q.Snap.Activity != nil && len(gs) > 0 {
			host := ""
			if res, ok := q.Snap.ResourceByKindName(string(k.kind), k.name); ok {
				host = res.Hostname
			}
			idx := snapshot.IndexActivity(q.Snap.Activity)
			if ra, ok := idx.LastSeenFor(gs[0].User, string(k.kind), k.name, host); ok {
				last = "  last used " + ra.LastSeen.UTC().Format("2006-01-02")
			} else if idx.HasData {
				win := q.Snap.Activity.Window
				if win == "" {
					win = fmt.Sprintf("%dd", q.Snap.Activity.WindowDays)
				}
				last = "  never in " + win
			}
		}
		_, _ = fmt.Fprintf(w, "%s/%s%s\n", k.kind, label, last)
		roles := map[string][]rbac.Grant{}
		for _, g := range gs {
			roles[g.Role] = append(roles[g.Role], g)
		}
		rnames := make([]string, 0, len(roles))
		for r := range roles {
			rnames = append(rnames, r)
		}
		sort.Strings(rnames)
		for _, r := range rnames {
			hint := accessHint(k.kind, roles[r])
			line := "  role " + r + roleTag(r)
			if hint != "" {
				line += "  " + hint
			}
			_, _ = fmt.Fprintln(w, line)
		}
	}
}

// PrintWhoCanCompact prints compact who-can output grouped by role (default) or user.
func PrintWhoCanCompact(o Options, q GrantQuery, grants []rbac.Grant, title string) {
	w := o.writer()
	if title != "" {
		_, _ = fmt.Fprintf(w, "%s\n\n", title)
	}
	confirmed, uncertain := splitUncertainGrants(grants)
	if len(confirmed) == 0 && len(uncertain) == 0 {
		_, _ = fmt.Fprintln(w, "(no access grants)")
		return
	}

	printWhoCanEffective(w, confirmed, false)
	if len(uncertain) > 0 {
		printWhoCanEffective(w, uncertain, true)
	}
	_, _ = fmt.Fprintln(w)

	printWhoCanBody := func(gs []rbac.Grant) {
		if q.By == "user" {
			printWhoCanByUser(o, q, gs)
			return
		}
		if q.By == "resource" {
			printWhoCanByResource(o, q, gs)
			return
		}
		printWhoCanByRole(o, q, gs)
	}
	printWhoCanBody(confirmed)
	if len(uncertain) > 0 {
		_, _ = fmt.Fprintln(w, "Uncertain (unevaluable deny expression)")
		_, _ = fmt.Fprintln(w)
		printWhoCanBody(uncertain)
	}
}

func printWhoCanEffective(w io.Writer, grants []rbac.Grant, uncertain bool) {
	users := map[string]struct{}{}
	logins := map[string]struct{}{}
	for _, g := range grants {
		users[g.User] = struct{}{}
		for _, l := range g.Logins {
			logins[l] = struct{}{}
		}
	}
	label := "Effective access"
	if uncertain {
		label = "Uncertain access [uncertain]"
	}
	_, _ = fmt.Fprintf(w, "%s\n  %s", label, Plural(len(users), "user", "users"))
	if s := joinSet(logins); s != "" {
		_, _ = fmt.Fprintf(w, " · logins: %s", s)
	}
	_, _ = fmt.Fprint(w, "\n")
}

func printWhoCanByRole(o Options, q GrantQuery, grants []rbac.Grant) {
	w := o.writer()
	byRole := map[string][]rbac.Grant{}
	for _, g := range grants {
		byRole[g.Role] = append(byRole[g.Role], g)
	}
	roles := make([]string, 0, len(byRole))
	for r := range byRole {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	for _, role := range roles {
		rg := byRole[role]
		uset := map[string]struct{}{}
		for _, g := range rg {
			uset[g.User] = struct{}{}
		}
		unames := make([]string, 0, len(uset))
		for u := range uset {
			unames = append(unames, u)
		}
		sort.Strings(unames)
		labeled := make([]string, len(unames))
		for i, u := range unames {
			labeled[i] = formatWhoCanUser(q, u, rg)
		}
		hint := accessHint(rg[0].ResourceKind, rg)
		line := fmt.Sprintf("role %s%s  %s", role, roleTag(role), Plural(len(unames), "user", "users"))
		if hint != "" {
			line += "  " + hint
		}
		if uncertainGrantCount(rg) > 0 {
			line += " [uncertain]"
		}
		_, _ = fmt.Fprintln(w, line)
		reasons := uniqueReasons(rg)
		if len(reasons) > 0 {
			_, _ = fmt.Fprintf(w, "  matching: %s\n", strings.Join(reasons, "; "))
		}
		_, _ = fmt.Fprintf(w, "  users: %s\n\n", fitExamplesLine(o, "  users: ", labeled, compactExampleN))
	}
}

func printWhoCanByUser(o Options, q GrantQuery, grants []rbac.Grant) {
	w := o.writer()
	byUser := map[string][]rbac.Grant{}
	for _, g := range grants {
		byUser[g.User] = append(byUser[g.User], g)
	}
	users := make([]string, 0, len(byUser))
	for u := range byUser {
		users = append(users, u)
	}
	sort.Strings(users)
	for _, u := range users {
		ug := byUser[u]
		_, _ = fmt.Fprintf(w, "user %s\n", u)
		roles := map[string]struct{}{}
		for _, g := range ug {
			roles[g.Role] = struct{}{}
		}
		rnames := make([]string, 0, len(roles))
		for r := range roles {
			rnames = append(rnames, r)
		}
		sort.Strings(rnames)
		_, _ = fmt.Fprintf(w, "  roles: %s\n", strings.Join(rnames, ", "))
		hint := accessHint(ug[0].ResourceKind, ug)
		if hint != "" {
			_, _ = fmt.Fprintf(w, "  %s\n", hint)
		}
		_, _ = fmt.Fprintln(w)
	}
}

func printWhoCanByResource(o Options, q GrantQuery, grants []rbac.Grant) {
	printWhatCanByResource(o, q, grants)
}
