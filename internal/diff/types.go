package diff

import (
	"time"

	"github.com/lvnnew/telehound/internal/config"
)

// Change kinds.
const (
	KindUserAdded       = "user_added"
	KindUserRemoved     = "user_removed"
	KindUserChanged     = "user_changed"
	KindRoleAdded       = "role_added"
	KindRoleRemoved     = "role_removed"
	KindRoleChanged     = "role_changed"
	KindResourceAdded   = "resource_added"
	KindResourceRemoved = "resource_removed"
	KindBotAdded        = "bot_added"
	KindBotRemoved      = "bot_removed"
	KindBotChanged      = "bot_changed"
	KindAccessGained    = "access_gained"
	KindAccessLost      = "access_lost"
	KindFindingNew      = "finding_new"
	KindFindingChanged  = "finding_changed"
	KindFindingResolved = "finding_resolved"
	KindLockAdded       = "lock_added"
	KindLockRemoved     = "lock_removed"
	KindLockChanged     = "lock_changed"
)

// Cause explains why access changed.
const (
	CauseRoleAssigned    = "role_assigned"
	CauseRoleRemoved     = "role_removed"
	CauseRoleChanged     = "role_changed"
	CauseResourceAdded   = "resource_added"
	CauseResourceRemoved = "resource_removed"
	CauseLabelsChanged   = "labels_changed"
	CauseTraitsChanged   = "traits_changed"
	CauseUnknown         = "unknown"
)

// Options control Compare and rendering filters.
type Options struct {
	Force             bool // allow different cluster names
	User              string
	Role              string
	Kind              string // resource kind filter
	Summary           bool
	Full              bool
	PrivilegedOnly    bool
	Risks             config.RiskConfig
	DangerousLogins   []string
	DangerousKubeGrps []string
	EscalationRes     []string
	EscalationVerbs   []string
}

// Result is a deterministic snapshot comparison.
type Result struct {
	Cluster   string    `json:"cluster"`
	OldTime   time.Time `json:"old_captured_at"`
	NewTime   time.Time `json:"new_captured_at"`
	OldPath   string    `json:"old_path,omitempty"`
	NewPath   string    `json:"new_path,omitempty"`
	Warnings  []string  `json:"warnings,omitempty"`
	Summary   Summary   `json:"summary"`
	Changes   []Change  `json:"changes"`
	HasChange bool      `json:"has_change"`
}

// Summary holds headline counts.
type Summary struct {
	UsersAdded       int `json:"users_added"`
	UsersRemoved     int `json:"users_removed"`
	UsersChanged     int `json:"users_changed"`
	RolesAdded       int `json:"roles_added"`
	RolesRemoved     int `json:"roles_removed"`
	RolesChanged     int `json:"roles_changed"`
	ResourcesAdded   int `json:"resources_added"`
	ResourcesRemoved int `json:"resources_removed"`
	BotsAdded        int `json:"bots_added"`
	BotsRemoved      int `json:"bots_removed"`
	BotsChanged      int `json:"bots_changed"`
	LocksAdded       int `json:"locks_added"`
	LocksRemoved     int `json:"locks_removed"`
	LocksChanged     int `json:"locks_changed"`
	AccessGained     int `json:"access_gained"`
	AccessLost       int `json:"access_lost"`
	PrivilegedGained int `json:"privileged_gained"`
	FindingsNew      int `json:"findings_new"`
	FindingsChanged  int `json:"findings_changed"`
	FindingsResolved int `json:"findings_resolved"`
	Total            int `json:"total"`
}

// Change is one grouped, human-readable delta.
type Change struct {
	Kind         string        `json:"kind"`
	Cause        string        `json:"cause,omitempty"`
	Privileged   bool          `json:"privileged,omitempty"`
	Severity     string        `json:"severity,omitempty"`
	Title        string        `json:"title"`
	Detail       string        `json:"detail,omitempty"`
	User         string        `json:"user,omitempty"`
	Role         string        `json:"role,omitempty"`
	Resource     string        `json:"resource,omitempty"`
	ResourceKind string        `json:"resource_kind,omitempty"`
	Count        int           `json:"count,omitempty"`
	Examples     []string      `json:"examples,omitempty"`
	Fields       []FieldChange `json:"fields,omitempty"`
}

// FieldChange is a readable role/user field-level delta.
type FieldChange struct {
	Path string `json:"path"`
	Old  string `json:"old,omitempty"`
	New  string `json:"new,omitempty"`
}
