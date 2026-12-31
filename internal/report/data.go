package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/output"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
	"github.com/lvnnew/telehound/internal/version"
)

// ReportData is the HTML dashboard payload (embedded once as JSON).
type ReportData struct {
	GeneratedAt     string         `json:"generatedAt"`
	ClusterName     string         `json:"cluster"`
	ProxyAddr       string         `json:"proxy,omitempty"`
	TeleportVersion string         `json:"teleport,omitempty"`
	CapturedAt      string         `json:"capturedAt"`
	ToolVersion     string         `json:"tool,omitempty"`
	ReportVersion   string         `json:"reportBy,omitempty"`
	Users           int            `json:"users"`
	Roles           int            `json:"roles"`
	Resources       int            `json:"resources"`
	AccessEdges     int            `json:"edges"`
	SeverityCounts  map[string]int `json:"severity"`
	RiskSeverity    map[string]int `json:"riskSeverity"`
	Hygiene         int            `json:"hygiene"`
	Risks           []FindingJSON  `json:"risks"`
	Orphans         []FindingJSON  `json:"orphans"`
	Dormant         DormantJSON    `json:"dormant"`
	TopFixes        []FindingJSON  `json:"topFixes"`
	Broadest        []BroadestJSON `json:"broadest"`
	Charts          ChartJSON      `json:"charts"`
	UserNames       []string       `json:"userNames"`
	UserIsBot       []bool         `json:"userIsBot,omitempty"`
	UserRoles       [][]int        `json:"userRoles"`
	UserLast        []string       `json:"userLast,omitempty"`
	RoleNames       []string       `json:"roleNames"`
	RolePreset      []bool         `json:"rolePreset"`
	RoleAssigned    []int          `json:"roleAssigned"`
	RoleMembers     [][]string     `json:"roleMembers"`
	ResKind         []string       `json:"resKind"`
	ResName         []string       `json:"resName"`
	ResID           []string       `json:"resId,omitempty"`
	ResLast         []string       `json:"resLast,omitempty"`
	AccessDict      []string       `json:"accessDict"`
	Grants          [][4]int       `json:"grants"`
	KindTotals      map[string]int `json:"kindTotals"`
	Locks           []LockJSON     `json:"locks,omitempty"`
	Warnings        []string       `json:"warnings,omitempty"`
}

// LockJSON is one lock row for the HTML dashboard.
type LockJSON struct {
	Name    string `json:"name"`
	Targets string `json:"targets"`
	Message string `json:"message,omitempty"`
	Expires string `json:"expires,omitempty"`
	InForce bool   `json:"inForce"`
}

// DormantJSON is the dormant-access slice of the dashboard.
type DormantJSON struct {
	HasActivity   bool          `json:"hasActivity"`
	Window        string        `json:"window,omitempty"`
	From          string        `json:"from,omitempty"`
	To            string        `json:"to,omitempty"`
	Partial       bool          `json:"partial,omitempty"`
	CoverageShort bool          `json:"coverageShort,omitempty"`
	CoverageNote  string        `json:"coverageNote,omitempty"`
	EventsScanned int           `json:"eventsScanned,omitempty"`
	Users         int           `json:"users"`
	Roles         int           `json:"roles"`
	Privileges    int           `json:"privileges"`
	ByRule        []NameCount   `json:"byRule,omitempty"`
	Findings      []FindingJSON `json:"findings,omitempty"`
}

// FindingJSON is a compact finding for the dashboard.
type FindingJSON struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Subject  string   `json:"subject"`
	User     string   `json:"user,omitempty"`
	Role     string   `json:"role,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
	Fix      string   `json:"fix,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Count    int      `json:"count,omitempty"`
	Detail   string   `json:"detail,omitempty"`
	Examples []string `json:"examples,omitempty"`
}

// BroadestJSON is one broadest-role row.
type BroadestJSON struct {
	Role      string `json:"role"`
	Users     int    `json:"users"`
	Resources int    `json:"resources"`
	Nodes     int    `json:"nodes"`
	Apps      int    `json:"apps"`
	Kube      int    `json:"kube"`
	DBs       int    `json:"dbs"`
	Desktops  int    `json:"desktops"`
	Preset    bool   `json:"preset,omitempty"`
	Summary   string `json:"summary"`
	Access    string `json:"access"`
}

// ChartJSON holds overview chart series.
type ChartJSON struct {
	RisksByRule     []NameCount `json:"risksByRule"`
	ResourcesByKind []NameCount `json:"resourcesByKind"`
	UsersByPriv     []NameCount `json:"usersByPriv"`
}

// NameCount is a labeled integer series point.
type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// BuildReportData constructs the dashboard payload from analysis results.
func BuildReportData(snap *snapshot.Snapshot, grants []rbac.Grant, risks, orphans []analyze.Finding, dormant analyze.DormantResult) ReportData {
	riskSev := output.CountSeverities(risks)
	riskSevStr := map[string]int{}
	for k, v := range riskSev {
		riskSevStr[string(k)] = v
	}

	resCount := len(snap.Nodes) + len(snap.KubeClusters) + len(snap.Databases) +
		len(snap.Apps) + len(snap.WindowsDesktops)

	data := ReportData{
		GeneratedAt:     formatTime(time.Now().UTC()),
		ClusterName:     snap.Meta.ClusterName,
		ProxyAddr:       snap.Meta.ProxyAddr,
		TeleportVersion: snap.Meta.TeleportVersion,
		CapturedAt:      formatTime(snap.Meta.CapturedAt),
		ToolVersion:     snap.Meta.ToolVersion,
		ReportVersion:   version.String(),
		Users:           len(snap.Users),
		Roles:           len(snap.Roles),
		Resources:       resCount,
		AccessEdges:     len(grants),
		SeverityCounts:  riskSevStr, // risks-only — matches CLI cards
		RiskSeverity:    riskSevStr,
		Hygiene:         len(orphans),
		Risks:           toFindingJSON(risks),
		Orphans:         toFindingJSON(orphans),
		Dormant:         toDormantJSON(dormant),
		KindTotals: map[string]int{
			"node":            len(snap.Nodes),
			"kube_cluster":    len(snap.KubeClusters),
			"db":              len(snap.Databases),
			"app":             len(snap.Apps),
			"windows_desktop": len(snap.WindowsDesktops),
		},
	}

	data.TopFixes = topFixes(risks, 5)
	if len(grants) > 0 {
		// Broadest ranking stays on assigned roles only (no bot-impersonation noise).
		assigned := (&rbac.Evaluator{Snap: snap}).AccessMatrix()
		data.Broadest = broadestJSON(snap, assigned, risks)
		data.Charts = buildCharts(snap, grants, risks)
		packGraph(&data, snap, grants)
	}
	packRoleAssignments(&data, snap)
	packLastUsed(&data, snap)
	packLocks(&data, snap)
	if len(snap.Warnings) > 0 {
		data.Warnings = append([]string(nil), snap.Warnings...)
	}
	rewriteFindings(&data, snap)
	return data
}

// BuildReportDataFromEval builds the HTML payload by streaming assigned grants
// (plus bot impersonation) without retaining a full Grant matrix in memory.
func BuildReportDataFromEval(snap *snapshot.Snapshot, eval *rbac.Evaluator, risks, orphans []analyze.Finding, dormant analyze.DormantResult) ReportData {
	if eval == nil {
		eval = &rbac.Evaluator{Snap: snap}
	}
	data := BuildReportData(snap, nil, risks, orphans, dormant)
	packGraphFromEval(&data, snap, eval, risks)
	// Role assignment tables need RoleNames filled by packGraphFromEval first.
	packRoleAssignments(&data, snap)
	return data
}

func packLocks(data *ReportData, snap *snapshot.Snapshot) {
	if snap == nil || len(snap.Locks) == 0 {
		return
	}
	now := time.Now().UTC()
	data.Locks = make([]LockJSON, 0, len(snap.Locks))
	for _, l := range snap.Locks {
		item := LockJSON{
			Name:    l.Name,
			Targets: l.Targets.Summary(),
			Message: l.Message,
			InForce: l.InForce(now),
		}
		if l.Expires != nil && !l.Expires.IsZero() {
			item.Expires = formatTime(*l.Expires)
		}
		data.Locks = append(data.Locks, item)
	}
}

func toDormantJSON(res analyze.DormantResult) DormantJSON {
	out := DormantJSON{
		HasActivity:   res.HasActivity,
		Window:        res.Window,
		Partial:       res.Partial,
		CoverageShort: res.CoverageShort,
		CoverageNote:  res.CoverageNote,
		EventsScanned: res.EventsScanned,
	}
	if !res.From.IsZero() {
		out.From = res.From.UTC().Format("2006-01-02")
	}
	if !res.To.IsZero() {
		out.To = res.To.UTC().Format("2006-01-02")
	}
	if !res.HasActivity {
		return out
	}
	out.Findings = toFindingJSON(res.Findings)
	byRule := map[string]int{}
	for _, f := range res.Findings {
		byRule[f.ID]++
		switch f.ID {
		case analyze.RuleDormantUser:
			out.Users++
		case analyze.RuleDormantRole:
			out.Roles++
		case analyze.RuleDormantPrivilege:
			out.Privileges++
		}
	}
	order := []string{analyze.RuleDormantRole, analyze.RuleDormantUser, analyze.RuleDormantPrivilege}
	for _, id := range order {
		if n := byRule[id]; n > 0 {
			out.ByRule = append(out.ByRule, NameCount{Name: id, Count: n})
		}
	}
	return out
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format(time.RFC3339)
}

func toFindingJSON(in []analyze.Finding) []FindingJSON {
	out := make([]FindingJSON, len(in))
	for i, f := range in {
		ev := f.EvidenceSummary
		if ev == "" {
			ev = formatEvidence(f.Evidence)
		}
		out[i] = FindingJSON{
			ID:       f.ID,
			Severity: string(f.Severity),
			Title:    f.Title,
			Subject:  f.Subject(),
			User:     f.User,
			Role:     f.Role,
			Evidence: ev,
			Fix:      f.Fix,
			Tags:     append([]string(nil), f.Tags...),
			Count:    f.Count,
			Detail:   f.Description,
			Examples: append([]string(nil), f.Examples...),
		}
	}
	return out
}

func topFixes(risks []analyze.Finding, n int) []FindingJSON {
	type group struct {
		id       string
		sev      analyze.Severity
		title    string
		fix      string
		findings []analyze.Finding
		roles    map[string]struct{}
		users    map[string]struct{}
	}
	byRule := map[string]*group{}
	var order []string
	for _, f := range risks {
		if f.Severity == analyze.SeverityInfo {
			continue
		}
		g, ok := byRule[f.ID]
		if !ok {
			g = &group{
				id: f.ID, sev: f.Severity, title: f.Title, fix: f.Fix,
				roles: map[string]struct{}{}, users: map[string]struct{}{},
			}
			byRule[f.ID] = g
			order = append(order, f.ID)
		}
		g.findings = append(g.findings, f)
		if severityLess(f.Severity, g.sev) {
			g.sev = f.Severity
		}
		if g.fix == "" {
			g.fix = f.Fix
		}
		if f.Role != "" {
			g.roles[f.Role] = struct{}{}
		}
		if f.User != "" {
			g.users[f.User] = struct{}{}
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := byRule[order[i]], byRule[order[j]]
		if a.sev != b.sev {
			return severityLess(a.sev, b.sev)
		}
		if len(a.findings) != len(b.findings) {
			return len(a.findings) > len(b.findings)
		}
		return a.id < b.id
	})
	if n > 0 && len(order) > n {
		order = order[:n]
	}
	out := make([]FindingJSON, 0, len(order))
	for _, id := range order {
		g := byRule[id]
		subject := topFixSubject(g.findings, g.roles, g.users)
		item := FindingJSON{
			ID:       g.id,
			Severity: string(g.sev),
			Title:    g.title,
			Subject:  subject,
			Fix:      g.fix,
			Count:    len(g.findings),
		}
		if len(g.findings) == 1 {
			item.Role = g.findings[0].Role
			item.User = g.findings[0].User
			item.Evidence = g.findings[0].EvidenceSummary
			if item.Evidence == "" {
				item.Evidence = formatEvidence(g.findings[0].Evidence)
			}
			item.Tags = append([]string(nil), g.findings[0].Tags...)
		}
		out = append(out, item)
	}
	return out
}

func severityLess(a, b analyze.Severity) bool {
	rank := map[analyze.Severity]int{
		analyze.SeverityCritical: 0,
		analyze.SeverityHigh:     1,
		analyze.SeverityMedium:   2,
		analyze.SeverityLow:      3,
		analyze.SeverityInfo:     4,
	}
	return rank[a] < rank[b]
}

func topFixSubject(findings []analyze.Finding, roles, users map[string]struct{}) string {
	if len(findings) == 1 {
		return findings[0].Subject()
	}
	if len(roles) > 1 && len(users) == 0 {
		return output.Plural(len(roles), "role", "roles")
	}
	if len(users) > 1 && len(roles) == 0 {
		return output.Plural(len(users), "user", "users")
	}
	if len(roles) == 1 && len(users) == 0 {
		for r := range roles {
			return r
		}
	}
	if len(users) == 1 && len(roles) == 0 {
		for u := range users {
			return u
		}
	}
	return output.Plural(len(findings), "finding", "findings")
}

func broadestJSON(snap *snapshot.Snapshot, grants []rbac.Grant, risks []analyze.Finding) []BroadestJSON {
	ranked := analyze.RankBroadestRoles(snap, grants)
	priv := map[string][]string{}
	for _, f := range risks {
		if f.ID == analyze.RuleBroadPrivilegedGrant && f.Role != "" {
			priv[f.Role] = append(priv[f.Role], f.EvidenceSummary)
		}
	}
	limit := 12
	if len(ranked) < limit {
		limit = len(ranked)
	}
	out := make([]BroadestJSON, 0, limit)
	for i := 0; i < limit; i++ {
		r := ranked[i]
		sum := formatBroadestSummary(r.Role, r.Users, r.Resources, priv[r.Role])
		out = append(out, BroadestJSON{
			Role: r.Role, Users: r.Users, Resources: r.Resources,
			Nodes: r.Nodes, Apps: r.Apps, Kube: r.Kube, DBs: r.DBs, Desktops: r.Desktops,
			Preset: r.Preset, Summary: sum, Access: strings.TrimPrefix(sum, r.Role+": "),
		})
	}
	return out
}

func formatBroadestSummary(role string, users, resources int, priv []string) string {
	if len(priv) == 0 {
		return fmt.Sprintf("%s: %s, %s", role, output.Plural(resources, "resource", "resources"), output.Plural(users, "user", "users"))
	}
	var parts []string
	for _, s := range priv {
		s = strings.TrimPrefix(s, role+" gives ")
		if i := strings.LastIndex(s, " to "); i > 0 {
			s = s[:i]
		}
		parts = append(parts, s)
	}
	return fmt.Sprintf("%s: %s, %s", role, strings.Join(parts, ", "), output.Plural(users, "user", "users"))
}

func buildCharts(snap *snapshot.Snapshot, grants []rbac.Grant, risks []analyze.Finding) ChartJSON {
	byRule := map[string]int{}
	for _, f := range risks {
		byRule[f.ID]++
	}
	var risksByRule []NameCount
	for id, n := range byRule {
		risksByRule = append(risksByRule, NameCount{Name: id, Count: n})
	}
	sort.Slice(risksByRule, func(i, j int) bool {
		if risksByRule[i].Count != risksByRule[j].Count {
			return risksByRule[i].Count > risksByRule[j].Count
		}
		return risksByRule[i].Name < risksByRule[j].Name
	})

	resByKind := []NameCount{
		{Name: "nodes", Count: len(snap.Nodes)},
		{Name: "apps", Count: len(snap.Apps)},
		{Name: "kube", Count: len(snap.KubeClusters)},
		{Name: "db", Count: len(snap.Databases)},
		{Name: "desktops", Count: len(snap.WindowsDesktops)},
	}

	privCount := map[string]int{}
	for _, u := range snap.Users {
		privCount[u.Name] = 0
	}
	for _, g := range grants {
		if grantPrivileged(g) {
			privCount[g.User]++
		}
	}
	buckets := []struct {
		name string
		min  int
		max  int
	}{
		{"0", 0, 0},
		{"1–5", 1, 5},
		{"6–20", 6, 20},
		{"21+", 21, 1 << 30},
	}
	usersByPriv := make([]NameCount, len(buckets))
	for i, b := range buckets {
		usersByPriv[i].Name = b.name
	}
	for _, n := range privCount {
		for i, b := range buckets {
			if n >= b.min && n <= b.max {
				usersByPriv[i].Count++
				break
			}
		}
	}

	return ChartJSON{RisksByRule: risksByRule, ResourcesByKind: resByKind, UsersByPriv: usersByPriv}
}

func grantPrivileged(g rbac.Grant) bool {
	for _, l := range g.Logins {
		if strings.EqualFold(l, "root") || strings.EqualFold(l, "Administrator") || l == "*" {
			return true
		}
	}
	for _, grp := range g.KubernetesGroups {
		if grp == "system:masters" || grp == "admins" || grp == "*" {
			return true
		}
	}
	return false
}

func packGraph(data *ReportData, snap *snapshot.Snapshot, grants []rbac.Grant) {
	userIdx, roleIdx, resIdx, intern := initGraphIndexes(data, snap)
	data.Grants = make([][4]int, 0, len(grants))
	for _, g := range grants {
		appendGraphGrant(data, userIdx, roleIdx, resIdx, intern, g)
	}
}

func packGraphFromEval(data *ReportData, snap *snapshot.Snapshot, eval *rbac.Evaluator, risks []analyze.Finding) {
	userIdx, roleIdx, resIdx, intern := initGraphIndexes(data, snap)
	privCount := map[string]int{}
	for _, name := range data.UserNames {
		privCount[name] = 0
	}
	type broadAcc struct {
		users                         map[string]struct{}
		res                           map[string]struct{}
		nodes, apps, kube, dbs, desks map[string]struct{}
	}
	byRole := map[string]*broadAcc{}
	roleByName := map[string]snapshot.Role{}
	for _, r := range snap.Roles {
		roleByName[r.Name] = r
	}
	ensureBroad := func(role string) *broadAcc {
		a := byRole[role]
		if a == nil {
			a = &broadAcc{
				users: map[string]struct{}{},
				res:   map[string]struct{}{},
				nodes: map[string]struct{}{},
				apps:  map[string]struct{}{},
				kube:  map[string]struct{}{},
				dbs:   map[string]struct{}{},
				desks: map[string]struct{}{},
			}
			byRole[role] = a
		}
		return a
	}
	addStats := func(g rbac.Grant) {
		if g.Denied || g.Uncertain {
			return
		}
		if grantPrivileged(g) {
			privCount[g.User]++
		}
		if r, ok := roleByName[g.Role]; ok && analyze.RoleIsListReadOnly(r) {
			return
		}
		a := ensureBroad(g.Role)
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

	data.Grants = data.Grants[:0]
	if data.Grants == nil {
		data.Grants = [][4]int{}
	}
	eval.EachAssignedGrant(func(g rbac.Grant) bool {
		appendGraphGrant(data, userIdx, roleIdx, resIdx, intern, g)
		addStats(g)
		return true
	})
	// Bot impersonation edges (not in EachAssignedGrant).
	seen := map[string]struct{}{}
	for _, u := range snap.Users {
		seen[u.Name] = struct{}{}
	}
	for _, b := range snap.Bots {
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
		for _, res := range append(append(append(append(append([]snapshot.Resource{}, snap.Nodes...), snap.KubeClusters...), snap.Databases...), snap.Apps...), snap.WindowsDesktops...) {
			for _, g := range eval.CanAccess(principal, res).Grants {
				appendGraphGrant(data, userIdx, roleIdx, resIdx, intern, g)
				addStats(g)
			}
		}
		seen[principal] = struct{}{}
	}

	data.AccessEdges = len(data.Grants)
	data.Charts = buildChartsFromPriv(snap, risks, privCount)

	ranked := make([]analyze.BroadestRole, 0, len(byRole))
	for role, a := range byRole {
		ranked = append(ranked, analyze.BroadestRole{
			Role: role, Users: len(a.users), Resources: len(a.res),
			Nodes: len(a.nodes), Apps: len(a.apps), Kube: len(a.kube), DBs: len(a.dbs), Desktops: len(a.desks),
			Preset: func() bool {
				if r, ok := roleByName[role]; ok {
					return analyze.IsPresetRole(r)
				}
				return analyze.IsTeleportPreset(role)
			}(),
		})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].Resources != ranked[j].Resources {
			return ranked[i].Resources > ranked[j].Resources
		}
		if ranked[i].Users != ranked[j].Users {
			return ranked[i].Users > ranked[j].Users
		}
		return ranked[i].Role < ranked[j].Role
	})
	priv := map[string][]string{}
	for _, f := range risks {
		if f.ID == analyze.RuleBroadPrivilegedGrant && f.Role != "" {
			priv[f.Role] = append(priv[f.Role], f.EvidenceSummary)
		}
	}
	limit := 12
	if len(ranked) < limit {
		limit = len(ranked)
	}
	out := make([]BroadestJSON, 0, limit)
	for i := 0; i < limit; i++ {
		r := ranked[i]
		sum := formatBroadestSummary(r.Role, r.Users, r.Resources, priv[r.Role])
		out = append(out, BroadestJSON{
			Role: r.Role, Users: r.Users, Resources: r.Resources,
			Nodes: r.Nodes, Apps: r.Apps, Kube: r.Kube, DBs: r.DBs, Desktops: r.Desktops,
			Preset: r.Preset, Summary: sum, Access: strings.TrimPrefix(sum, r.Role+": "),
		})
	}
	data.Broadest = out
}

func initGraphIndexes(data *ReportData, snap *snapshot.Snapshot) (userIdx, roleIdx, resIdx map[string]int, intern func(string) int) {
	userIdx = map[string]int{}
	data.UserNames = data.UserNames[:0]
	data.UserIsBot = data.UserIsBot[:0]
	for _, u := range snap.Users {
		userIdx[u.Name] = len(data.UserNames)
		data.UserNames = append(data.UserNames, u.Name)
		data.UserIsBot = append(data.UserIsBot, u.Bot)
	}
	for _, b := range snap.Bots {
		principal := b.PrincipalName()
		if principal == "" {
			continue
		}
		if _, ok := userIdx[principal]; ok {
			continue
		}
		if _, ok := userIdx[b.Name]; ok {
			continue
		}
		userIdx[principal] = len(data.UserNames)
		data.UserNames = append(data.UserNames, principal)
		data.UserIsBot = append(data.UserIsBot, true)
	}
	roleIdx = map[string]int{}
	data.RoleNames = data.RoleNames[:0]
	data.RolePreset = data.RolePreset[:0]
	for _, r := range snap.Roles {
		if _, ok := roleIdx[r.Name]; ok {
			continue
		}
		roleIdx[r.Name] = len(data.RoleNames)
		data.RoleNames = append(data.RoleNames, r.Name)
		data.RolePreset = append(data.RolePreset, analyze.IsPresetRole(r))
	}
	data.UserRoles = make([][]int, len(data.UserNames))
	for i, u := range snap.Users {
		for _, rn := range u.Roles {
			if id, ok := roleIdx[rn]; ok {
				data.UserRoles[i] = append(data.UserRoles[i], id)
			}
		}
	}
	for _, b := range snap.Bots {
		principal := b.PrincipalName()
		ui, ok := userIdx[principal]
		if !ok {
			ui, ok = userIdx[b.Name]
		}
		if !ok {
			continue
		}
		for _, rn := range b.Roles {
			if id, ok := roleIdx[rn]; ok {
				data.UserRoles[ui] = appendUniqueInt(data.UserRoles[ui], id)
			}
		}
	}

	resIdx = map[string]int{}
	data.ResKind = data.ResKind[:0]
	data.ResName = data.ResName[:0]
	data.ResID = data.ResID[:0]
	addRes := func(kind string, list []snapshot.Resource) {
		for _, r := range list {
			key := kind + "\x00" + r.Name
			if _, ok := resIdx[key]; ok {
				continue
			}
			resIdx[key] = len(data.ResName)
			data.ResKind = append(data.ResKind, kind)
			data.ResName = append(data.ResName, r.DisplayName())
			id := ""
			if r.DisplayName() != r.Name {
				id = r.Name
			}
			data.ResID = append(data.ResID, id)
		}
	}
	addRes("node", snap.Nodes)
	addRes("kube_cluster", snap.KubeClusters)
	addRes("db", snap.Databases)
	addRes("app", snap.Apps)
	addRes("windows_desktop", snap.WindowsDesktops)

	accessIdx := map[string]int{}
	data.AccessDict = data.AccessDict[:0]
	intern = func(s string) int {
		if i, ok := accessIdx[s]; ok {
			return i
		}
		i := len(data.AccessDict)
		accessIdx[s] = i
		data.AccessDict = append(data.AccessDict, s)
		return i
	}
	return userIdx, roleIdx, resIdx, intern
}

func appendGraphGrant(data *ReportData, userIdx, roleIdx, resIdx map[string]int, intern func(string) int, g rbac.Grant) {
	ui, okU := userIdx[g.User]
	ri, okR := roleIdx[g.Role]
	si, okS := resIdx[string(g.ResourceKind)+"\x00"+g.ResourceName]
	if !okU || !okR || !okS {
		return
	}
	data.Grants = append(data.Grants, [4]int{ui, ri, si, intern(grantAccessString(g))})
}

func buildChartsFromPriv(snap *snapshot.Snapshot, risks []analyze.Finding, privCount map[string]int) ChartJSON {
	base := buildCharts(snap, nil, risks)
	buckets := []struct {
		name string
		min  int
		max  int
	}{
		{"0", 0, 0},
		{"1–5", 1, 5},
		{"6–20", 6, 20},
		{"21+", 21, 1 << 30},
	}
	usersByPriv := make([]NameCount, len(buckets))
	for i, b := range buckets {
		usersByPriv[i].Name = b.name
	}
	for _, n := range privCount {
		for i, b := range buckets {
			if n >= b.min && n <= b.max {
				usersByPriv[i].Count++
				break
			}
		}
	}
	base.UsersByPriv = usersByPriv
	return base
}

func packRoleAssignments(data *ReportData, snap *snapshot.Snapshot) {
	roleIdx := map[string]int{}
	for i, name := range data.RoleNames {
		roleIdx[name] = i
	}
	members := make([]map[string]struct{}, len(data.RoleNames))
	for i := range members {
		members[i] = map[string]struct{}{}
	}
	add := func(role, principal string) {
		id, ok := roleIdx[role]
		if !ok || principal == "" {
			return
		}
		members[id][principal] = struct{}{}
	}
	userNames := map[string]struct{}{}
	for _, u := range snap.Users {
		userNames[u.Name] = struct{}{}
		for _, role := range u.Roles {
			add(role, u.Name)
		}
	}
	for _, b := range snap.Bots {
		if _, ok := userNames[b.Name]; ok {
			continue
		}
		for _, role := range b.Roles {
			add(role, b.Name)
		}
	}
	for _, gh := range snap.GitHubConnectors {
		for _, tm := range gh.TeamsToRoles {
			principal := tm.Team
			if tm.Organization != "" && tm.Team != "" {
				principal = tm.Organization + "/" + tm.Team
			}
			if principal == "" {
				principal = gh.Name
			}
			for _, role := range tm.Roles {
				add(role, principal)
			}
		}
	}
	for _, tok := range snap.Tokens {
		principal := tok.BotName
		if principal == "" {
			principal = tok.Name
		}
		if _, ok := userNames[principal]; ok {
			continue
		}
		for _, role := range tok.Roles {
			add(role, principal)
		}
	}
	data.RoleAssigned = make([]int, len(data.RoleNames))
	data.RoleMembers = make([][]string, len(data.RoleNames))
	for i := range data.RoleNames {
		names := make([]string, 0, len(members[i]))
		for name := range members[i] {
			names = append(names, name)
		}
		sort.Strings(names)
		data.RoleMembers[i] = names
		data.RoleAssigned[i] = len(names)
	}
}

func grantAccessString(g rbac.Grant) string {
	var parts []string
	if len(g.Logins) > 0 {
		parts = append(parts, "logins: "+joinComma(g.Logins))
	}
	if len(g.KubernetesGroups) > 0 {
		parts = append(parts, "k8s_groups: "+joinComma(g.KubernetesGroups))
	}
	if len(g.KubernetesUsers) > 0 {
		parts = append(parts, "k8s_users: "+joinComma(g.KubernetesUsers))
	}
	if len(g.DatabaseUsers) > 0 {
		parts = append(parts, "db_users: "+joinComma(g.DatabaseUsers))
	}
	if strings.Contains(g.Via, "via bot impersonation") {
		parts = append(parts, "via bot impersonation")
	}
	if g.Locked {
		parts = append(parts, "locked")
	}
	if g.Uncertain || g.Denied {
		parts = append(parts, "uncertain")
	}
	if len(parts) == 0 {
		return "allowed"
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += "; " + p
	}
	return out
}

func appendUniqueInt(xs []int, v int) []int {
	for _, x := range xs {
		if x == v {
			return xs
		}
	}
	return append(xs, v)
}

func rewriteFindings(data *ReportData, snap *snapshot.Snapshot) {
	repl := hostnameReplacer(snap)
	if repl == nil {
		return
	}
	apply := func(items []FindingJSON) {
		for i := range items {
			items[i].Evidence = repl.Replace(items[i].Evidence)
			items[i].Detail = repl.Replace(items[i].Detail)
			items[i].Subject = repl.Replace(items[i].Subject)
		}
	}
	apply(data.Risks)
	apply(data.Orphans)
	apply(data.Dormant.Findings)
	apply(data.TopFixes)
}

func packLastUsed(data *ReportData, snap *snapshot.Snapshot) {
	if snap == nil || snap.Activity == nil {
		return
	}
	idx := snapshot.IndexActivity(snap.Activity)
	data.UserLast = make([]string, len(data.UserNames))
	userMax := map[string]time.Time{}
	for _, ra := range snap.Activity.Resources {
		if t, ok := userMax[ra.User]; !ok || ra.LastSeen.After(t) {
			userMax[ra.User] = ra.LastSeen
		}
	}
	never := "never in " + snap.Activity.Window
	if snap.Activity.Window == "" && snap.Activity.WindowDays > 0 {
		never = fmt.Sprintf("never in %dd", snap.Activity.WindowDays)
	}
	for i, name := range data.UserNames {
		if u, ok := idx.Users[name]; ok {
			if u.LastSeen != nil {
				data.UserLast[i] = formatTime(*u.LastSeen)
				continue
			}
			if u.LastLogin != nil {
				data.UserLast[i] = formatTime(*u.LastLogin)
				continue
			}
		}
		if t, ok := userMax[name]; ok && !t.IsZero() {
			data.UserLast[i] = formatTime(t)
			continue
		}
		data.UserLast[i] = never
	}

	resIdx := map[string]int{}
	hostIdx := map[string]int{}
	for i, kind := range data.ResKind {
		name := data.ResName[i]
		orig := name
		if i < len(data.ResID) && data.ResID[i] != "" {
			orig = data.ResID[i]
		}
		resIdx[kind+"\x00"+orig] = i
		resIdx[kind+"\x00"+name] = i
		hostIdx[strings.ToLower(name)] = i
		if orig != "" {
			hostIdx[strings.ToLower(orig)] = i
		}
	}
	data.ResLast = make([]string, len(data.ResName))
	resMax := map[int]time.Time{}
	for _, ra := range snap.Activity.Resources {
		i, ok := resIdx[ra.Kind+"\x00"+ra.Name]
		if !ok && ra.Hostname != "" {
			i, ok = hostIdx[strings.ToLower(ra.Hostname)]
		}
		if !ok {
			i, ok = hostIdx[strings.ToLower(ra.Name)]
		}
		if !ok {
			continue
		}
		if t, seen := resMax[i]; !seen || ra.LastSeen.After(t) {
			resMax[i] = ra.LastSeen
		}
	}
	for i := range data.ResLast {
		if t, ok := resMax[i]; ok && !t.IsZero() {
			data.ResLast[i] = formatTime(t)
		} else {
			data.ResLast[i] = never
		}
	}
}

func hostnameReplacer(snap *snapshot.Snapshot) *strings.Replacer {
	var pairs []string
	add := func(list []snapshot.Resource) {
		for _, r := range list {
			host := r.DisplayName()
			if host != "" && host != r.Name {
				pairs = append(pairs, r.Name, host)
			}
		}
	}
	add(snap.Nodes)
	add(snap.WindowsDesktops)
	if len(pairs) == 0 {
		return nil
	}
	return strings.NewReplacer(pairs...)
}

func formatEvidence(ev map[string]string) string {
	if len(ev) == 0 {
		return ""
	}
	var parts []string
	for k, v := range ev {
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	out := parts[0]
	for _, p := range parts[1:] {
		out += "; " + p
	}
	return out
}

func joinComma(ss []string) string {
	if len(ss) == 0 {
		return ""
	}
	s := ss[0]
	for _, x := range ss[1:] {
		s += ", " + x
	}
	return s
}
