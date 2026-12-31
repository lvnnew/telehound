package rbac

import (
	"strings"
	"time"

	"github.com/lvnnew/telehound/internal/snapshot"
)

// GrantLockMatch reports whether an in-force lock applies to this grant.
// Teleport lock targets are conjunctive: every set field must match.
// User/role/login/node/server_id/windows_desktop are evaluated against the grant.
// MFA, access-request, and trusted-device targets are recorded on the lock but
// do not mark resource grants (those vectors are not in the access matrix).
func GrantLockMatch(g Grant, lock snapshot.Lock, res snapshot.Resource, now time.Time) bool {
	if !lock.InForce(now) {
		return false
	}
	t := lock.Targets
	if t.IsEmpty() {
		return false
	}
	if !grantRelevantTarget(t) {
		return false
	}
	if t.User != "" && t.User != g.User {
		return false
	}
	if t.Role != "" && t.Role != g.Role {
		return false
	}
	if t.Login != "" && !loginInGrant(t.Login, g.Logins) {
		return false
	}
	if t.Node != "" && !nodeTargetMatches(g, res, t.Node) {
		return false
	}
	if t.ServerID != "" && !serverIDMatches(g, res, t.ServerID) {
		return false
	}
	if t.WindowsDesktop != "" && !desktopTargetMatches(g, res, t.WindowsDesktop) {
		return false
	}
	return true
}

func grantRelevantTarget(t snapshot.LockTarget) bool {
	return t.User != "" || t.Role != "" || t.Login != "" ||
		t.Node != "" || t.ServerID != "" || t.WindowsDesktop != ""
}

func loginInGrant(login string, logins []string) bool {
	for _, l := range logins {
		if l == login || strings.EqualFold(l, login) {
			return true
		}
	}
	return false
}

func nodeTargetMatches(g Grant, res snapshot.Resource, node string) bool {
	if g.ResourceKind != ResourceNode {
		return false
	}
	return resourceIDMatches(g, res, node)
}

func desktopTargetMatches(g Grant, res snapshot.Resource, desktop string) bool {
	if g.ResourceKind != ResourceWindowsDesktop {
		return false
	}
	return resourceIDMatches(g, res, desktop)
}

func serverIDMatches(g Grant, res snapshot.Resource, serverID string) bool {
	// ServerID is the Teleport host id; node and desktop names are those ids.
	switch g.ResourceKind {
	case ResourceNode, ResourceWindowsDesktop:
		return resourceIDMatches(g, res, serverID)
	default:
		return g.ResourceName == serverID
	}
}

func resourceIDMatches(g Grant, res snapshot.Resource, id string) bool {
	if id == "" {
		return false
	}
	if g.ResourceName == id || strings.EqualFold(g.ResourceName, id) {
		return true
	}
	if res.Name == id || strings.EqualFold(res.Name, id) {
		return true
	}
	if res.Hostname != "" && (res.Hostname == id || strings.EqualFold(res.Hostname, id)) {
		return true
	}
	return false
}

// MatchingLocks returns in-force locks that apply to the grant.
func MatchingLocks(g Grant, res snapshot.Resource, locks []snapshot.Lock, now time.Time) []snapshot.Lock {
	var out []snapshot.Lock
	for _, lock := range locks {
		if GrantLockMatch(g, lock, res, now) {
			out = append(out, lock)
		}
	}
	return out
}

func (e *Evaluator) annotateGrantLock(g *Grant, res snapshot.Resource) {
	if e == nil || e.Snap == nil || g == nil || len(e.Snap.Locks) == 0 {
		return
	}
	now := time.Now().UTC()
	matched := MatchingLocks(*g, res, e.Snap.Locks, now)
	if len(matched) == 0 {
		return
	}
	g.Locked = true
	names := make([]string, 0, len(matched))
	for _, lock := range matched {
		names = append(names, lock.Name)
	}
	g.LockNames = names
	note := "locked by " + strings.Join(names, ",")
	if g.Via == "" {
		g.Via = note
		return
	}
	if !strings.Contains(g.Via, "locked by ") {
		g.Via = strings.TrimSpace(g.Via + "; " + note)
	}
}
