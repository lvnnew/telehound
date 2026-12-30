package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/list"
	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

type pane int

const (
	paneUsers pane = iota
	paneResources
	paneRisks
	paneOrphans
	paneDormant
)

type listItem struct {
	pane        pane
	title       string
	description string
	filterVal   string
	user        string
	resKind     rbac.ResourceKind
	resName     string
	finding     *analyze.Finding
}

func (i listItem) FilterValue() string { return i.filterVal }
func (i listItem) Title() string       { return i.title }
func (i listItem) Description() string { return i.description }

func buildUserItems(snap *snapshot.Snapshot) []list.Item {
	items := make([]list.Item, 0, len(snap.Users)+len(snap.Bots))
	seen := map[string]struct{}{}
	for _, u := range snap.Users {
		roles := strings.Join(u.Roles, ", ")
		if roles == "" {
			roles = "(no roles)"
		}
		tag := ""
		if u.Bot {
			tag = " [bot]"
		}
		items = append(items, listItem{
			pane:        paneUsers,
			title:       u.Name + tag,
			description: roles,
			filterVal:   u.Name + " " + roles,
			user:        u.Name,
		})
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
		roles := strings.Join(b.Roles, ", ")
		if roles == "" {
			roles = "(no roles)"
		} else {
			roles = roles + " (via bot impersonation)"
		}
		items = append(items, listItem{
			pane:        paneUsers,
			title:       principal + " [bot]",
			description: roles,
			filterVal:   principal + " " + b.Name + " " + roles,
			user:        principal,
		})
		seen[principal] = struct{}{}
	}
	return items
}

func buildResourceItems(snap *snapshot.Snapshot) []list.Item {
	add := func(kind string, resources []snapshot.Resource) []list.Item {
		out := make([]list.Item, 0, len(resources))
		for _, r := range resources {
			k := normalizeResourceKind(kind)
			labelHint := formatLabels(r.Labels)
			shown := r.DisplayName()
			items := listItem{
				pane:        paneResources,
				title:       fmt.Sprintf("%s/%s", k, shown),
				description: labelHint,
				filterVal:   string(k) + " " + r.Name + " " + shown + " " + labelHint,
				resKind:     k,
				resName:     r.Name,
			}
			out = append(out, items)
		}
		return out
	}
	var items []list.Item
	items = append(items, add("node", snap.Nodes)...)
	items = append(items, add("kube_cluster", snap.KubeClusters)...)
	items = append(items, add("db", snap.Databases)...)
	items = append(items, add("app", snap.Apps)...)
	items = append(items, add("windows_desktop", snap.WindowsDesktops)...)
	return items
}

func buildFindingItems(p pane, findings []analyze.Finding) []list.Item {
	items := make([]list.Item, 0, len(findings))
	for i := range findings {
		f := findings[i]
		subj := findingSubject(f)
		items = append(items, listItem{
			pane:        p,
			title:       f.Title,
			description: subj,
			filterVal:   f.ID + " " + f.Title + " " + subj + " " + string(f.Severity),
			finding:     &findings[i],
		})
	}
	return items
}

func findingSubject(f analyze.Finding) string {
	var parts []string
	if f.User != "" {
		parts = append(parts, "user:"+f.User)
	}
	if f.Role != "" {
		parts = append(parts, "role:"+f.Role)
	}
	if f.Resource != "" {
		parts = append(parts, f.ResourceKind+"/"+f.Resource)
	}
	return strings.Join(parts, " ")
}

func normalizeResourceKind(kind string) rbac.ResourceKind {
	switch strings.ToLower(kind) {
	case "node":
		return rbac.ResourceNode
	case "kube_cluster":
		return rbac.ResourceKubeCluster
	case "db", "database":
		return rbac.ResourceDB
	case "app":
		return rbac.ResourceApp
	case "windows_desktop":
		return rbac.ResourceWindowsDesktop
	default:
		return rbac.ResourceKind(kind)
	}
}

func formatLabels(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	var parts []string
	for k, v := range labels {
		parts = append(parts, k+"="+v)
		if len(parts) >= 3 {
			break
		}
	}
	return strings.Join(parts, ", ")
}
