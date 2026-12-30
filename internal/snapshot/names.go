package snapshot

import "strings"

// DisplayName returns a human-readable resource identifier.
// Nodes and desktops prefer Hostname when set; other kinds use Name.
func (r Resource) DisplayName() string {
	switch strings.ToLower(r.Kind) {
	case "node", "nodes", "windows_desktop", "windows":
		if r.Hostname != "" {
			return r.Hostname
		}
	}
	return r.Name
}

// MatchesQuery reports whether query equals the resource Name or Hostname (case-insensitive).
func (r Resource) MatchesQuery(query string) bool {
	if query == "" {
		return false
	}
	if r.Name == query || strings.EqualFold(r.Name, query) {
		return true
	}
	if r.Hostname != "" && (r.Hostname == query || strings.EqualFold(r.Hostname, query)) {
		return true
	}
	return false
}

// LookupResources finds resources whose Name or Hostname matches query.
// If kind is non-empty, results are limited to that snapshot kind (node, kube_cluster, …).
func (s *Snapshot) LookupResources(kind, query string) []Resource {
	if s == nil || query == "" {
		return nil
	}
	var out []Resource
	for _, res := range s.allResources() {
		if kind != "" && !kindEqual(res.Kind, kind) {
			continue
		}
		if res.MatchesQuery(query) {
			out = append(out, res)
		}
	}
	return out
}

// ResourceByKindName returns the resource for kind+name, matching Name or Hostname.
func (s *Snapshot) ResourceByKindName(kind, name string) (Resource, bool) {
	matches := s.LookupResources(kind, name)
	if len(matches) == 0 {
		return Resource{}, false
	}
	return matches[0], true
}

// DisplayNameFor returns the display name for a grant's kind/name pair.
func (s *Snapshot) DisplayNameFor(kind, name string) string {
	if s == nil {
		return name
	}
	res, ok := s.ResourceByKindName(kind, name)
	if !ok {
		return name
	}
	return res.DisplayName()
}

func (s *Snapshot) allResources() []Resource {
	var out []Resource
	out = append(out, s.Nodes...)
	out = append(out, s.KubeClusters...)
	out = append(out, s.Databases...)
	out = append(out, s.Apps...)
	out = append(out, s.WindowsDesktops...)
	return out
}

func kindEqual(a, b string) bool {
	return canonicalKind(a) == canonicalKind(b)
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
