package report

import (
	"sort"
	"strings"
	"time"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/output"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

// ReportData aggregates everything shown in the HTML report.
type ReportData struct {
	GeneratedAt     time.Time
	ClusterName     string
	ProxyAddr       string
	TeleportVersion string
	CapturedAt      time.Time
	ToolVersion     string
	Users           int
	Roles           int
	Resources       int
	AccessEdges     int
	SeverityCounts  map[string]int
	HasRiskEvidence bool
	Risks           []FindingView
	Orphans         []FindingView
	Grants          []GrantView
	UsersList       []UserView
	ResourcesList   []ResourceView
	BroadestRoles   []BroadestRoleView
}

// BroadestRoleView is one row in the Broadest roles report section.
type BroadestRoleView struct {
	Role      string
	Users     int
	Resources int
	Nodes     int
	Apps      int
	Kube      int
	DBs       int
	Desktops  int
	Preset    bool
}

// FindingView is a presentation-friendly finding.
type FindingView struct {
	ID          string
	Severity    string
	Title       string
	Description string
	User        string
	Role        string
	Resource    string
	Kind        string
	Evidence    string
	Fix         string
	Tags        string
	Count       int
}

// GrantView is a matrix row.
type GrantView struct {
	User         string
	Role         string
	ResourceKind string
	ResourceName string
	Access       string
}

// UserView groups grants per user.
type UserView struct {
	Name   string
	Roles  []string
	Grants []GrantView
}

// ResourceView groups grants per resource.
type ResourceView struct {
	Kind   string
	Name   string
	Grants []GrantView
}

// BuildReportData constructs report payload from analysis results.
func BuildReportData(snap *snapshot.Snapshot, grants []rbac.Grant, risks, orphans []analyze.Finding) ReportData {
	all := append(append([]analyze.Finding{}, risks...), orphans...)
	sev := output.CountSeverities(all)
	sevStr := map[string]int{}
	for k, v := range sev {
		sevStr[string(k)] = v
	}

	resCount := len(snap.Nodes) + len(snap.KubeClusters) + len(snap.Databases) +
		len(snap.Apps) + len(snap.WindowsDesktops)

	data := ReportData{
		GeneratedAt:     time.Now().UTC(),
		ClusterName:     snap.Meta.ClusterName,
		ProxyAddr:       snap.Meta.ProxyAddr,
		TeleportVersion: snap.Meta.TeleportVersion,
		CapturedAt:      snap.Meta.CapturedAt,
		ToolVersion:     snap.Meta.ToolVersion,
		Users:           len(snap.Users),
		Roles:           len(snap.Roles),
		Resources:       resCount,
		AccessEdges:     len(grants),
		SeverityCounts:  sevStr,
		Risks:           toFindingViews(risks),
		Orphans:         toFindingViews(orphans),
		Grants:          toGrantViewsNamed(snap, grants),
	}
	for _, r := range analyze.RankBroadestRoles(snap, grants) {
		data.BroadestRoles = append(data.BroadestRoles, BroadestRoleView{
			Role: r.Role, Users: r.Users, Resources: r.Resources,
			Nodes: r.Nodes, Apps: r.Apps, Kube: r.Kube, DBs: r.DBs, Desktops: r.Desktops, Preset: r.Preset,
		})
	}

	for _, u := range snap.Users {
		uv := UserView{Name: u.Name, Roles: append([]string(nil), u.Roles...)}
		for _, g := range grants {
			if g.User == u.Name {
				uv.Grants = append(uv.Grants, grantViewNamed(snap, g))
			}
		}
		data.UsersList = append(data.UsersList, uv)
	}

	addRes := func(kind string, list []snapshot.Resource) {
		for _, r := range list {
			rv := ResourceView{Kind: kind, Name: r.DisplayName()}
			for _, g := range grants {
				if g.ResourceName == r.Name && string(g.ResourceKind) == kind {
					rv.Grants = append(rv.Grants, grantViewNamed(snap, g))
				}
			}
			data.ResourcesList = append(data.ResourcesList, rv)
		}
	}
	addRes("node", snap.Nodes)
	addRes("kube_cluster", snap.KubeClusters)
	addRes("db", snap.Databases)
	addRes("app", snap.Apps)
	addRes("windows_desktop", snap.WindowsDesktops)

	for _, f := range data.Risks {
		if f.Evidence != "" {
			data.HasRiskEvidence = true
			break
		}
	}

	return data
}

func toFindingViews(in []analyze.Finding) []FindingView {
	out := make([]FindingView, len(in))
	for i, f := range in {
		ev := f.EvidenceSummary
		if ev == "" {
			ev = formatEvidence(f.Evidence)
		}
		out[i] = FindingView{
			ID:          f.ID,
			Severity:    string(f.Severity),
			Title:       f.Title,
			Description: f.Description,
			User:        f.User,
			Role:        f.Role,
			Resource:    f.Resource,
			Kind:        f.ResourceKind,
			Evidence:    ev,
			Fix:         f.Fix,
			Tags:        strings.Join(f.Tags, ", "),
			Count:       f.Count,
		}
	}
	return out
}

func toGrantViewsNamed(snap *snapshot.Snapshot, grants []rbac.Grant) []GrantView {
	out := make([]GrantView, len(grants))
	for i, g := range grants {
		out[i] = grantViewNamed(snap, g)
	}
	return out
}

func grantViewNamed(snap *snapshot.Snapshot, g rbac.Grant) GrantView {
	name := g.ResourceName
	if snap != nil {
		name = snap.DisplayNameFor(string(g.ResourceKind), g.ResourceName)
	}
	return GrantView{
		User:         g.User,
		Role:         g.Role,
		ResourceKind: string(g.ResourceKind),
		ResourceName: name,
		Access:       grantAccessString(g),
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
