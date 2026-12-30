package diff

import (
	"fmt"
	"sort"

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

	var warnings []string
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

	logins, kube, escRes, escVerbs := privilegedSets(opts)
	cfg := config.Config{Risks: opts.Risks}
	if len(cfg.Risks.DangerousLogins) == 0 {
		cfg = config.DefaultConfig()
		if opts.Risks.DangerousLogins != nil || opts.Risks.DangerousKubeGroups != nil {
			cfg.Risks = opts.Risks
		}
	}

	oldEdges := buildEdges(oldSnap, logins, kube)
	newEdges := buildEdges(newSnap, logins, kube)

	access := diffAccess(oldSnap, newSnap, oldEdges, newEdges, opts, logins, kube)
	inv := diffInventory(oldSnap, newSnap, opts, logins, kube, escRes, escVerbs)
	inv = dropCoveredResourceInventory(inv, access)
	var changes []Change
	changes = append(changes, inv...)
	changes = append(changes, access...)
	changes = append(changes, diffFindings(oldSnap, newSnap, cfg, opts)...)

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

// dropCoveredResourceInventory removes bare resource add/remove lines when an
// access change already explains the same resource (keeps one grouped line).
func dropCoveredResourceInventory(inv, access []Change) []Change {
	covered := map[string]struct{}{}
	for _, c := range access {
		if c.Cause != CauseResourceAdded && c.Cause != CauseResourceRemoved {
			continue
		}
		if c.Resource == "" {
			continue
		}
		covered[canonicalKind(c.ResourceKind)+"|"+c.Resource] = struct{}{}
	}
	if len(covered) == 0 {
		return inv
	}
	var out []Change
	for _, c := range inv {
		if c.Kind == KindResourceAdded || c.Kind == KindResourceRemoved {
			key := canonicalKind(c.ResourceKind) + "|" + c.Resource
			if _, ok := covered[key]; ok {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func filterChanges(changes []Change, opts Options) []Change {
	if !opts.PrivilegedOnly && opts.User == "" && opts.Role == "" && opts.Kind == "" {
		return changes
	}
	var out []Change
	for _, c := range changes {
		if opts.PrivilegedOnly && !c.Privileged && c.Kind != KindFindingNew {
			// keep privileged access / role / finding_new only
			if c.Kind == KindAccessGained || c.Kind == KindRoleAdded || c.Kind == KindRoleChanged {
				continue
			}
			if !c.Privileged {
				continue
			}
		}
		if opts.PrivilegedOnly && !c.Privileged {
			continue
		}
		if opts.User != "" && c.User != "" && c.User != opts.User {
			// access groups list users in Examples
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
		if c.Privileged && (c.Kind == KindAccessGained || c.Kind == KindRoleAdded || c.Kind == KindRoleChanged || c.Kind == KindFindingNew) {
			return 0
		}
		switch c.Kind {
		case KindFindingNew:
			return 1
		case KindAccessGained:
			return 2
		case KindUserAdded, KindRoleAdded, KindResourceAdded, KindBotAdded:
			return 3
		case KindUserChanged, KindRoleChanged, KindBotChanged:
			return 4
		case KindAccessLost:
			return 5
		case KindFindingResolved:
			return 6
		case KindUserRemoved, KindRoleRemoved, KindResourceRemoved, KindBotRemoved:
			return 7
		default:
			return 8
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
		case KindUserRemoved:
			s.UsersRemoved++
		case KindRoleAdded:
			s.RolesAdded++
		case KindRoleRemoved:
			s.RolesRemoved++
		case KindRoleChanged:
			s.RolesChanged++
		case KindResourceAdded:
			s.ResourcesAdded++
		case KindResourceRemoved:
			s.ResourcesRemoved++
		case KindBotAdded:
			s.BotsAdded++
		case KindBotRemoved:
			s.BotsRemoved++
		case KindAccessGained:
			s.AccessGained++
			if c.Privileged {
				s.PrivilegedGained++
			}
			if c.Cause == CauseResourceAdded {
				s.ResourcesAdded++
			}
		case KindAccessLost:
			s.AccessLost++
			if c.Cause == CauseResourceRemoved {
				s.ResourcesRemoved++
			}
		case KindFindingNew:
			s.FindingsNew++
		case KindFindingResolved:
			s.FindingsResolved++
		}
		if c.Privileged && c.Kind != KindAccessGained {
			// role/finding privileged gains also counted
			if c.Kind == KindRoleAdded || c.Kind == KindRoleChanged || c.Kind == KindFindingNew {
				s.PrivilegedGained++
			}
		}
	}
	return s
}
