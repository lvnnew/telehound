package snapshot

import (
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// IsEmpty reports whether no target field is set.
func (t LockTarget) IsEmpty() bool {
	return t.User == "" &&
		t.Role == "" &&
		t.Login == "" &&
		t.Node == "" &&
		t.MFADevice == "" &&
		t.WindowsDesktop == "" &&
		t.AccessRequest == "" &&
		t.Device == "" &&
		t.ServerID == ""
}

// Summary is a compact "user=… role=…" rendering of set target fields.
func (t LockTarget) Summary() string {
	type pair struct{ k, v string }
	fields := []pair{
		{"user", t.User},
		{"role", t.Role},
		{"login", t.Login},
		{"node", t.Node},
		{"server_id", t.ServerID},
		{"windows_desktop", t.WindowsDesktop},
		{"mfa_device", t.MFADevice},
		{"access_request", t.AccessRequest},
		{"device", t.Device},
	}
	var parts []string
	for _, f := range fields {
		if f.v == "" {
			continue
		}
		parts = append(parts, f.k+"="+f.v)
	}
	return strings.Join(parts, " ")
}

// InForce reports whether the lock is active at t. Nil Expires means no expiry.
func (l Lock) InForce(t time.Time) bool {
	if l.Expires == nil || l.Expires.IsZero() {
		return true
	}
	return t.Before(*l.Expires)
}

// Equal reports whether two locks have the same inventory fields.
func (l Lock) Equal(o Lock) bool {
	if l.Name != o.Name || l.Message != o.Message || l.Targets != o.Targets {
		return false
	}
	return equalTimePtr(l.Expires, o.Expires)
}

func equalTimePtr(a, b *time.Time) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.UTC().Equal(b.UTC())
}

// lockJSON accepts nested targets and a flat lock object (fields on the lock itself).
type lockJSON struct {
	Name           string     `json:"name"`
	Targets        LockTarget `json:"targets"`
	Message        string     `json:"message,omitempty"`
	Expires        *time.Time `json:"expires,omitempty"`
	User           string     `json:"user,omitempty"`
	Role           string     `json:"role,omitempty"`
	Login          string     `json:"login,omitempty"`
	Node           string     `json:"node,omitempty"`
	MFADevice      string     `json:"mfa_device,omitempty"`
	WindowsDesktop string     `json:"windows_desktop,omitempty"`
	AccessRequest  string     `json:"access_request,omitempty"`
	Device         string     `json:"device,omitempty"`
	ServerID       string     `json:"server_id,omitempty"`
}

// UnmarshalJSON loads nested targets and, when those are empty, flat target fields.
func (l *Lock) UnmarshalJSON(data []byte) error {
	var raw lockJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	l.Name = raw.Name
	l.Message = raw.Message
	l.Expires = raw.Expires
	l.Targets = raw.Targets
	if l.Targets.IsEmpty() {
		l.Targets = LockTarget{
			User:           raw.User,
			Role:           raw.Role,
			Login:          raw.Login,
			Node:           raw.Node,
			MFADevice:      raw.MFADevice,
			WindowsDesktop: raw.WindowsDesktop,
			AccessRequest:  raw.AccessRequest,
			Device:         raw.Device,
			ServerID:       raw.ServerID,
		}
	}
	return nil
}

// SortLocks orders locks by name for stable snapshots.
func SortLocks(locks []Lock) {
	sort.Slice(locks, func(i, j int) bool { return locks[i].Name < locks[j].Name })
}
