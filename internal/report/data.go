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
)

// ReportData is the HTML dashboard payload (embedded once as JSON).
type ReportData struct {
	GeneratedAt     string         `json:"generatedAt"`
	ClusterName     string         `json:"cluster"`
	ProxyAddr       string         `json:"proxy,omitempty"`
	TeleportVersion string         `json:"teleport,omitempty"`
	CapturedAt      string         `json:"capturedAt"`
	ToolVersion     string         `json:"tool,omitempty"`
	Users           int            `json:"users"`
	Roles           int            `json:"roles"`
	Resources       int            `json:"resources"`
	AccessEdges     int            `json:"edges"`
	SeverityCounts  map[string]int `json:"severity"`
	RiskSeverity    map[string]int `json:"riskSeverity"`
	Hygiene         int            `json:"hygiene"`
	Risks           []FindingJSON  `json:"risks"`
	Orphans         []FindingJSON  `json:"orphans"`
	TopFixes        []FindingJSON  `json:"topFixes"`
	Broadest        []BroadestJSON `json:"broadest"`
	Charts          ChartJSON      `json:"charts"`
	UserNames       []string       `json:"userNames"`
	UserRoles       [][]int        `json:"userRoles"`
	RoleNames       []string       `json:"roleNames"`
	RolePreset      []bool         `json:"rolePreset"`
	ResKind         []string       `json:"resKind"`
	ResName         []string       `json:"resName"`
	ResID           []string       `json:"resId,omitempty"`
	AccessDict      []string       `json:"accessDict"`
	Grants          [][4]int       `json:"grants"`
	KindTotals      map[string]int `json:"kindTotals"`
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
func BuildReportData(snap *snapshot.Snapshot, grants []rbac.Grant, risks, orphans []analyze.Finding) ReportData {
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
		Users:           len(snap.Users),
		Roles:           len(snap.Roles),
		Resources:       resCount,
		AccessEdges:     len(grants),
		SeverityCounts:  riskSevStr, // risks-only — matches CLI cards
		RiskSeverity:    riskSevStr,
		Hygiene:         len(orphans),
		Risks:           toFindingJSON(risks),
		Orphans:         toFindingJSON(orphans),
		KindTotals: map[string]int{
			"node":            len(snap.Nodes),
			"kube_cluster":    len(snap.KubeClusters),
			"db":              len(snap.Databases),
			"app":             len(snap.Apps),
			"windows_desktop": len(snap.WindowsDesktops),
		},
	}

	data.TopFixes = topFixes(risks, 5)
	data.Broadest = broadestJSON(snap, grants, risks)
	data.Charts = buildCharts(snap, grants, risks)
	packGraph(&data, snap, grants)
	rewriteFindings(&data, snap)
	return data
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
		}
	}
	return out
}

func topFixes(risks []analyze.Finding, n int) []FindingJSON {
	sorted := append([]analyze.Finding{}, risks...)
	analyze.SortFindings(sorted)
	var picked []analyze.Finding
	seenRuleRole := map[string]struct{}{}
	seenFix := map[string]struct{}{}
	add := func(f analyze.Finding) bool {
		role := f.Role
		if role == "" {
			role = f.Subject()
		}
		key := f.ID + "\x00" + role
		if _, ok := seenRuleRole[key]; ok {
			return false
		}
		seenRuleRole[key] = struct{}{}
		picked = append(picked, f)
		if f.Fix != "" {
			seenFix[f.Fix] = struct{}{}
		}
		return len(picked) >= n
	}
	// Prefer distinct fixes first (one per rule+role).
	for _, f := range sorted {
		if f.Severity == analyze.SeverityInfo {
			continue
		}
		if f.Fix != "" {
			if _, ok := seenFix[f.Fix]; ok {
				continue
			}
		}
		if add(f) {
			return toFindingJSON(picked)
		}
	}
	for _, f := range sorted {
		if f.Severity == analyze.SeverityInfo {
			continue
		}
		if add(f) {
			break
		}
	}
	return toFindingJSON(picked)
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
		return fmt.Sprintf("%s: %d resources, %d users", role, resources, users)
	}
	var parts []string
	for _, s := range priv {
		s = strings.TrimPrefix(s, role+" gives ")
		if i := strings.LastIndex(s, " to "); i > 0 {
			s = s[:i]
		}
		parts = append(parts, s)
	}
	userWord := "users"
	if users == 1 {
		userWord = "user"
	}
	return fmt.Sprintf("%s: %s, %d %s", role, strings.Join(parts, ", "), users, userWord)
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
	userIdx := map[string]int{}
	for i, u := range snap.Users {
		userIdx[u.Name] = i
		data.UserNames = append(data.UserNames, u.Name)
	}
	roleIdx := map[string]int{}
	for _, r := range snap.Roles {
		if _, ok := roleIdx[r.Name]; ok {
			continue
		}
		roleIdx[r.Name] = len(data.RoleNames)
		data.RoleNames = append(data.RoleNames, r.Name)
		data.RolePreset = append(data.RolePreset, analyze.IsTeleportPreset(r.Name))
	}
	data.UserRoles = make([][]int, len(snap.Users))
	for i, u := range snap.Users {
		for _, rn := range u.Roles {
			if id, ok := roleIdx[rn]; ok {
				data.UserRoles[i] = append(data.UserRoles[i], id)
			}
		}
	}

	resIdx := map[string]int{}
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
	intern := func(s string) int {
		if i, ok := accessIdx[s]; ok {
			return i
		}
		i := len(data.AccessDict)
		accessIdx[s] = i
		data.AccessDict = append(data.AccessDict, s)
		return i
	}

	data.Grants = make([][4]int, 0, len(grants))
	for _, g := range grants {
		ui, okU := userIdx[g.User]
		ri, okR := roleIdx[g.Role]
		si, okS := resIdx[string(g.ResourceKind)+"\x00"+g.ResourceName]
		if !okU || !okR || !okS {
			continue
		}
		data.Grants = append(data.Grants, [4]int{ui, ri, si, intern(grantAccessString(g))})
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
	if len(parts) == 0 {
		return "allowed"
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += "; " + p
	}
	return out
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
	apply(data.TopFixes)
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
