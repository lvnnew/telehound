package diff

import (
	"sort"
	"strings"

	"github.com/lvnnew/telehound/internal/snapshot"
)

// resourceKey is a stable identity across UUID recreation.
// Nodes/desktops with a hostname key on kind|hostname; others on kind|name.
func resourceKey(r snapshot.Resource) string {
	kind := canonicalKind(r.Kind)
	switch kind {
	case "node", "windows_desktop":
		if h := strings.TrimSpace(r.Hostname); h != "" {
			return kind + "|" + strings.ToLower(h)
		}
	}
	return kind + "|" + r.Name
}

func displayResource(r snapshot.Resource) string {
	return r.DisplayName()
}

func canonicalKind(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "node", "nodes":
		return "node"
	case "kube", "kube_cluster", "kubernetes", "k8s":
		return "kube_cluster"
	case "db", "database":
		return "db"
	case "app", "application":
		return "app"
	case "windows", "windows_desktop", "win", "desktop":
		return "windows_desktop"
	default:
		return strings.ToLower(s)
	}
}

func allResources(s *snapshot.Snapshot) []snapshot.Resource {
	if s == nil {
		return nil
	}
	out := make([]snapshot.Resource, 0, len(s.Nodes)+len(s.KubeClusters)+len(s.Databases)+len(s.Apps)+len(s.WindowsDesktops))
	out = append(out, s.Nodes...)
	out = append(out, s.KubeClusters...)
	out = append(out, s.Databases...)
	out = append(out, s.Apps...)
	out = append(out, s.WindowsDesktops...)
	return out
}

func indexResources(s *snapshot.Snapshot) map[string]snapshot.Resource {
	m := make(map[string]snapshot.Resource)
	for _, r := range allResources(s) {
		m[resourceKey(r)] = r
	}
	return m
}

func indexUsers(s *snapshot.Snapshot) map[string]snapshot.User {
	m := make(map[string]snapshot.User, len(s.Users))
	for _, u := range s.Users {
		m[u.Name] = u
	}
	return m
}

func indexRoles(s *snapshot.Snapshot) map[string]snapshot.Role {
	m := make(map[string]snapshot.Role, len(s.Roles))
	for _, r := range s.Roles {
		m[r.Name] = r
	}
	return m
}

func indexBots(s *snapshot.Snapshot) map[string]snapshot.Bot {
	m := make(map[string]snapshot.Bot, len(s.Bots))
	for _, b := range s.Bots {
		m[b.Name] = b
	}
	return m
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}

func sortStrings(s []string) {
	sort.Strings(s)
}
