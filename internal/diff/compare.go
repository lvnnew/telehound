package diff

import (
	"fmt"
	"sort"
	"strings"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/snapshot"
)

// Compare returns a deterministic diff of two snapshots.
// Activity, captured_at, tool_version, and slice ordering are ignored for equality.
func Compare(oldSnap, newSnap *snapshot.Snapshot, opts Options) (Result, error) {
	if oldSnap == nil || newSnap == nil {
		return Result{}, fmt.Errorf("both snapshots are required")
	}
	if err := oldSnap.Validate(); err != nil {
		return Result{}, fmt.Errorf("old snapshot: %w", err)
	}
	if err := newSnap.Validate(); err != nil {
		return Result{}, fmt.Errorf("new snapshot: %w", err)
	}

	normalizeSnapshot(oldSnap)
	normalizeSnapshot(newSnap)

	var warnings []string
	if w := compatNormalizePair(oldSnap, newSnap); w != "" {
		warnings = append(warnings, w)
	}
	if oldSnap.Meta.ClusterName != newSnap.Meta.ClusterName {
		if !opts.Force {
			return Result{}, fmt.Errorf("cluster mismatch: old=%q new=%q (pass --force to compare anyway)",
				oldSnap.Meta.ClusterName, newSnap.Meta.ClusterName)
		}
		warnings = append(warnings, fmt.Sprintf("comparing different clusters: %q vs %q",
			oldSnap.Meta.ClusterName, newSnap.Meta.ClusterName))
	}
	if !oldSnap.Meta.CapturedAt.IsZero() && !newSnap.Meta.CapturedAt.IsZero() &&
		oldSnap.Meta.CapturedAt.After(newSnap.Meta.CapturedAt) {
		warnings = append(warnings, fmt.Sprintf("OLD snapshot is newer than NEW (%s > %s)",
			oldSnap.Meta.CapturedAt.UTC().Format("2006-01-02 15:04:05"),
			newSnap.Meta.CapturedAt.UTC().Format("2006-01-02 15:04:05")))
	}
	if w := toolVersionWarning(oldSnap, newSnap); w != "" {
		warnings = append(warnings, w)
	}

	logins, kube, escRes, escVerbs := privilegedSets(opts)
	cfg := config.Config{Risks: opts.Risks}
	if len(cfg.Risks.DangerousLogins) == 0 {
		cfg = config.DefaultConfig()
		if opts.Risks.DangerousLogins != nil || opts.Risks.DangerousKubeGroups != nil {
			cfg.Risks = opts.Risks
		}
	}

	skipUsers := usersUnchangedAccessInputs(oldSnap, newSnap)
	oldEdges := buildEdges(oldSnap, logins, kube, skipUsers)
	newEdges := buildEdges(newSnap, logins, kube, skipUsers)

	access := diffAccess(oldSnap, newSnap, oldEdges, newEdges, opts, logins, kube)
	access = enrichAndSynthesizeAssignments(oldSnap, newSnap, access, opts, logins, kube, escRes, escVerbs)
	inv := diffInventory(oldSnap, newSnap, opts, logins, kube, escRes, escVerbs)
	inv = dropCoveredInventory(inv, access)
	findings := diffFindings(oldSnap, newSnap, cfg, opts, accessHasPrivilegedGain(append(append([]Change{}, inv...), access...)))

	var changes []Change
	changes = append(changes, inv...)
	changes = append(changes, access...)
	changes = append(changes, findings...)

	changes = filterChanges(changes, opts)
	sortChanges(changes)

	res := Result{
		Cluster:  newSnap.Meta.ClusterName,
		OldTime:  oldSnap.Meta.CapturedAt,
		NewTime:  newSnap.Meta.CapturedAt,
		Warnings: warnings,
		Changes:  changes,
	}
	res.Summary = summarize(changes)
	res.HasChange = res.Summary.Total > 0
	return res, nil
}

// dropCoveredInventory removes inventory lines already explained by access groups.
func dropCoveredInventory(inv, access []Change) []Change {
	coveredRes := map[string]struct{}{}
	coveredUsers := map[string]struct{}{} // users/bots whose role assign/remove is shown
	for _, c := range access {
		if (c.Cause == CauseResourceAdded || c.Cause == CauseResourceRemoved) && c.Resource != "" {
			coveredRes[canonicalKind(c.ResourceKind)+"|"+c.Resource] = struct{}{}
		}
		if c.Cause == CauseRoleAssigned || c.Cause == CauseRoleRemoved {
			for _, u := range c.Examples {
				coveredUsers[u] = struct{}{}
			}
			if c.User != "" {
				coveredUsers[c.User] = struct{}{}
			}
		}
	}
	var out []Change
	for _, c := range inv {
		switch c.Kind {
		case KindResourceAdded, KindResourceRemoved:
			key := canonicalKind(c.ResourceKind) + "|" + c.Resource
			if _, ok := coveredRes[key]; ok {
				continue
			}
		case KindUserAdded:
			if _, ok := coveredUsers[c.User]; ok {
				continue
			}
		case KindUserChanged:
			if stringsContainsRolesOnly(c.Title) {
				if _, ok := coveredUsers[c.User]; ok {
					continue
				}
			}
		case KindBotAdded:
			// Fold when role assignment already covers the bot (or its user_name).
			if _, ok := coveredUsers[c.User]; ok && strings.Contains(c.Title, "roles:") {
				continue
			}
		case KindBotChanged:
			if stringsContainsRolesOnly(c.Title) {
				if _, ok := coveredUsers[c.User]; ok {
					continue
				}
			}
		}
		out = append(out, c)
	}
	return out
}

func stringsContainsRolesOnly(title string) bool {
	// Drop when the only signal is role ± (already shown as access assign/remove).
	hasRoles := strings.Contains(title, "roles +") || strings.Contains(title, "roles -")
	hasTraits := strings.Contains(title, "traits")
	return hasRoles && !hasTraits
}

func filterChanges(changes []Change, opts Options) []Change {
	if !opts.PrivilegedOnly && opts.User == "" && opts.Role == "" && opts.Kind == "" {
		return changes
	}
	var out []Change
	for _, c := range changes {
		if opts.PrivilegedOnly && !c.Privileged {
			continue
		}
		if opts.User != "" && c.User != "" && c.User != opts.User {
			if c.Kind == KindAccessGained || c.Kind == KindAccessLost {
				if !containsStr(c.Examples, opts.User) {
					continue
				}
			} else {
				continue
			}
		}
		if opts.Role != "" && c.Role != "" && c.Role != opts.Role {
			continue
		}
		if opts.Kind != "" && c.ResourceKind != "" && canonicalKind(c.ResourceKind) != canonicalKind(opts.Kind) {
			continue
		}
		out = append(out, c)
	}
	return out
}

func sortChanges(changes []Change) {
	rank := func(c Change) int {
		if c.Privileged && (c.Kind == KindAccessGained || c.Kind == KindRoleAdded || c.Kind == KindRoleChanged ||
			c.Kind == KindFindingNew || c.Kind == KindBotAdded || c.Kind == KindBotChanged ||
			c.Kind == KindUserAdded || c.Kind == KindUserChanged) {
			return 0
		}
		switch c.Kind {
		case KindFindingNew:
			return 1
		case KindFindingChanged:
			return 2
		case KindAccessGained:
			return 3
		case KindUserAdded, KindRoleAdded, KindResourceAdded, KindBotAdded:
			return 4
		case KindUserChanged, KindRoleChanged, KindBotChanged:
			return 5
		case KindAccessLost:
			return 6
		case KindFindingResolved:
			return 7
		case KindUserRemoved, KindRoleRemoved, KindResourceRemoved, KindBotRemoved:
			return 8
		default:
			return 9
		}
	}
	sort.SliceStable(changes, func(i, j int) bool {
		ri, rj := rank(changes[i]), rank(changes[j])
		if ri != rj {
			return ri < rj
		}
		if changes[i].Privileged != changes[j].Privileged {
			return changes[i].Privileged
		}
		if changes[i].Kind != changes[j].Kind {
			return changes[i].Kind < changes[j].Kind
		}
		if changes[i].Role != changes[j].Role {
			return changes[i].Role < changes[j].Role
		}
		if changes[i].Resource != changes[j].Resource {
			return changes[i].Resource < changes[j].Resource
		}
		return changes[i].Title < changes[j].Title
	})
}

func summarize(changes []Change) Summary {
	var s Summary
	for _, c := range changes {
		s.Total++
		switch c.Kind {
		case KindUserAdded:
			s.UsersAdded++
			if c.Privileged {
				s.PrivilegedGained++
			}
		case KindUserRemoved:
			s.UsersRemoved++
		case KindUserChanged:
			s.UsersChanged++
			if c.Privileged {
				s.PrivilegedGained++
			}
		case KindRoleAdded:
			s.RolesAdded++
			if c.Privileged {
				s.PrivilegedGained++
			}
		case KindRoleRemoved:
			s.RolesRemoved++
		case KindRoleChanged:
			s.RolesChanged++
			if c.Privileged {
				s.PrivilegedGained++
			}
		case KindResourceAdded:
			s.ResourcesAdded++
		case KindResourceRemoved:
			s.ResourcesRemoved++
		case KindBotAdded:
			s.BotsAdded++
			if c.Privileged {
				s.PrivilegedGained++
			}
		case KindBotRemoved:
			s.BotsRemoved++
		case KindBotChanged:
			s.BotsChanged++
			if c.Privileged {
				s.PrivilegedGained++
			}
		case KindAccessGained:
			if c.Privileged {
				s.PrivilegedGained++
			} else {
				s.AccessGained++
			}
		case KindAccessLost:
			s.AccessLost++
		case KindFindingNew:
			s.FindingsNew++
			if c.Privileged {
				s.PrivilegedGained++
			}
		case KindFindingChanged:
			s.FindingsChanged++
		case KindFindingResolved:
			s.FindingsResolved++
		case KindLockAdded:
			s.LocksAdded++
		case KindLockRemoved:
			s.LocksRemoved++
		case KindLockChanged:
			s.LocksChanged++
		}
	}
	return s
}
