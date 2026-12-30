package snapshot

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Activity holds aggregated audit-log usage for dormant-access analysis.
// Raw events, IPs, commands, queries, and URLs are never stored.
type Activity struct {
	Window           string             `json:"window"` // e.g. "90d"
	WindowDays       int                `json:"window_days"`
	From             time.Time          `json:"from"`
	To               time.Time          `json:"to"`
	EffectiveFrom    time.Time          `json:"effective_from,omitempty"`
	LogAvailableFrom time.Time          `json:"log_available_from,omitempty"`
	Partial          bool               `json:"partial,omitempty"`
	CorePartial      bool               `json:"core_partial,omitempty"`
	KubePartial      bool               `json:"kube_partial,omitempty"`
	EventsScanned    int                `json:"events_scanned,omitempty"`
	CoreScanned      int                `json:"core_scanned,omitempty"`
	KubeScanned      int                `json:"kube_scanned,omitempty"`
	MaxEvents        int                `json:"max_events,omitempty"`
	CoverageNote     string             `json:"coverage_note,omitempty"`
	Users            []UserActivity     `json:"users,omitempty"`
	Resources        []ResourceActivity `json:"resources,omitempty"`
}

// UserActivity aggregates login/session activity for one principal.
type UserActivity struct {
	User       string     `json:"user"`
	LastLogin  *time.Time `json:"last_login,omitempty"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
	EventCount int        `json:"event_count,omitempty"`
}

// ResourceActivity aggregates usage of one resource by one principal.
type ResourceActivity struct {
	User     string    `json:"user"`
	Kind     string    `json:"kind"` // node, kube_cluster, db, app, windows_desktop
	Name     string    `json:"name"`
	Hostname string    `json:"hostname,omitempty"`
	LastSeen time.Time `json:"last_seen"`
	Count    int       `json:"count"`
	Logins   []string  `json:"logins,omitempty"`
	Groups   []string  `json:"groups,omitempty"`
}

var windowRE = regexp.MustCompile(`(?i)^(\d+)(d|w|h)$`)

// ParseWindow parses durations like 90d, 30d, 12w, 720h.
func ParseWindow(s string) (time.Duration, string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, "", fmt.Errorf("empty activity window")
	}
	m := windowRE.FindStringSubmatch(s)
	if m == nil {
		return 0, "", fmt.Errorf("invalid activity window %q; use Nd, Nw, or Nh (e.g. 90d, 12w, 720h)", s)
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0, "", fmt.Errorf("invalid activity window %q", s)
	}
	unit := strings.ToLower(m[2])
	var d time.Duration
	switch unit {
	case "d":
		d = time.Duration(n) * 24 * time.Hour
	case "w":
		d = time.Duration(n) * 7 * 24 * time.Hour
	case "h":
		d = time.Duration(n) * time.Hour
	default:
		return 0, "", fmt.Errorf("invalid activity window %q", s)
	}
	norm := fmt.Sprintf("%d%s", n, unit)
	return d, norm, nil
}

// WindowDaysApprox returns whole days covered by d (rounded up for display).
func WindowDaysApprox(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	days := int(d / (24 * time.Hour))
	if d%(24*time.Hour) != 0 {
		days++
	}
	if days < 1 {
		days = 1
	}
	return days
}

// ActivityIndex supports fast lookups over Activity aggregates.
type ActivityIndex struct {
	Users    map[string]UserActivity
	ByKey    map[string]ResourceActivity // user\x00kind\x00name
	ByHost   map[string]ResourceActivity // user\x00hostname
	HasData  bool
	Activity *Activity
}

// IndexActivity builds lookup maps. nil/empty activity yields HasData=false.
func IndexActivity(a *Activity) ActivityIndex {
	idx := ActivityIndex{
		Users:    map[string]UserActivity{},
		ByKey:    map[string]ResourceActivity{},
		ByHost:   map[string]ResourceActivity{},
		Activity: a,
	}
	if a == nil {
		return idx
	}
	idx.HasData = true
	for _, u := range a.Users {
		idx.Users[u.User] = u
	}
	for _, r := range a.Resources {
		idx.ByKey[r.User+"\x00"+r.Kind+"\x00"+r.Name] = r
		if r.Hostname != "" && hostFallbackKind(r.Kind) {
			idx.ByHost[r.User+"\x00"+r.Kind+"\x00"+strings.ToLower(r.Hostname)] = r
		}
	}
	return idx
}

func hostFallbackKind(kind string) bool {
	return kind == "node" || kind == "windows_desktop"
}

// LastSeenFor returns the last resource activity for user on kind/name,
// falling back to hostname match for nodes/desktops only (never across kinds).
func (idx ActivityIndex) LastSeenFor(user, kind, name, hostname string) (ResourceActivity, bool) {
	if r, ok := idx.ByKey[user+"\x00"+kind+"\x00"+name]; ok {
		return r, true
	}
	if !hostFallbackKind(kind) {
		return ResourceActivity{}, false
	}
	if hostname != "" {
		if r, ok := idx.ByHost[user+"\x00"+kind+"\x00"+strings.ToLower(hostname)]; ok {
			return r, true
		}
	}
	// name might itself be a hostname after resource recreation
	if name != "" {
		if r, ok := idx.ByHost[user+"\x00"+kind+"\x00"+strings.ToLower(name)]; ok {
			return r, true
		}
	}
	return ResourceActivity{}, false
}

// UserHasAnyActivity reports whether the principal appears in aggregates.
func (idx ActivityIndex) UserHasAnyActivity(user string) bool {
	if u, ok := idx.Users[user]; ok && (u.EventCount > 0 || u.LastSeen != nil || u.LastLogin != nil) {
		return true
	}
	prefix := user + "\x00"
	for k := range idx.ByKey {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

// CoverageShort reports whether the audit log itself starts meaningfully after
// the requested window. Quiet periods at the start of the window do not count —
// only LogAvailableFrom from the ascending probe (or EffectiveFrom when that
// was set from the probe). Partial collection is tracked separately via Partial.
func (a *Activity) CoverageShort() bool {
	if a == nil || a.From.IsZero() {
		return false
	}
	start := a.LogAvailableFrom
	if start.IsZero() {
		// Without a probe result do not treat a quiet usage gap as short coverage.
		return false
	}
	return start.After(a.From.Add(24 * time.Hour))
}
