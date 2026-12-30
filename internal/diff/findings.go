package diff

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

var roleEvidencePrefix = regexp.MustCompile(`(?i)^role\s+[^:]+:\s*`)

// findingKey is a stable identity: rule + subject + login/kind (not evidence text).
func findingKey(f analyze.Finding) string {
	login := f.Evidence["login"]
	if login == "" {
		login = f.Evidence["group"]
	}
	if login == "" {
		login = f.Evidence["kubernetes_group"]
	}
	return strings.Join([]string{
		f.ID,
		f.User,
		f.Role,
		f.ResourceKind,
		login,
	}, "|")
}

func collectFindings(snap *snapshot.Snapshot, cfg config.Config) []analyze.Finding {
	if snap == nil {
		return nil
	}
	eval := &rbac.Evaluator{Snap: snap}
	risks := analyze.FindRisks(snap, cfg.Risks, eval)
	orphans := analyze.FindOrphans(snap, eval)
	out := append(append([]analyze.Finding{}, risks...), orphans...)
	analyze.SortFindings(out)
	return out
}

func diffFindings(oldSnap, newSnap *snapshot.Snapshot, cfg config.Config, opts Options, accessPrivileged bool) []Change {
	oldF := collectFindings(oldSnap, cfg)
	newF := collectFindings(newSnap, cfg)
	oldMap := map[string]analyze.Finding{}
	newMap := map[string]analyze.Finding{}
	for _, f := range oldF {
		oldMap[findingKey(f)] = f
	}
	for _, f := range newF {
		newMap[findingKey(f)] = f
	}

	var out []Change
	keys := map[string]struct{}{}
	for k := range oldMap {
		keys[k] = struct{}{}
	}
	for k := range newMap {
		keys[k] = struct{}{}
	}
	for _, k := range sortedKeys(keys) {
		of, oOK := oldMap[k]
		nf, nOK := newMap[k]
		switch {
		case !oOK && nOK:
			if skipFindingFilter(nf, opts) {
				continue
			}
			if opts.PrivilegedOnly && !findingPrivileged(nf) {
				continue
			}
			c := Change{
				Kind:         KindFindingNew,
				Title:        fmt.Sprintf("new %s: %s — %s", nf.ID, nf.Subject(), shortEvidence(nf)),
				Severity:     string(nf.Severity),
				User:         nf.User,
				Role:         nf.Role,
				Resource:     nf.Resource,
				ResourceKind: nf.ResourceKind,
				Count:        maxInt(nf.Count, 1),
				// Don't mark privileged when access already listed the gain —
				// avoids double-counting privileged gains in the header.
				Privileged: findingPrivileged(nf) && !accessPrivileged,
			}
			if opts.Full {
				c.Detail = nf.DisplayEvidence()
				if nf.Fix != "" {
					c.Detail += "\nfix: " + nf.Fix
				}
			}
			out = append(out, c)
		case oOK && !nOK:
			if skipFindingFilter(of, opts) {
				continue
			}
			if opts.PrivilegedOnly {
				continue
			}
			c := Change{
				Kind:         KindFindingResolved,
				Title:        fmt.Sprintf("resolved %s: %s — %s", of.ID, of.Subject(), shortEvidence(of)),
				Severity:     string(of.Severity),
				User:         of.User,
				Role:         of.Role,
				Resource:     of.Resource,
				ResourceKind: of.ResourceKind,
				Count:        maxInt(of.Count, 1),
			}
			out = append(out, c)
		case oOK && nOK:
			if skipFindingFilter(nf, opts) {
				continue
			}
			material := findingMaterialChange(of, nf)
			if material == "" {
				continue
			}
			if opts.PrivilegedOnly && !findingPrivileged(nf) {
				continue
			}
			c := Change{
				Kind:         KindFindingChanged,
				Title:        fmt.Sprintf("changed %s: %s — %s", nf.ID, nf.Subject(), material),
				Severity:     string(nf.Severity),
				User:         nf.User,
				Role:         nf.Role,
				Resource:     nf.Resource,
				ResourceKind: nf.ResourceKind,
				Count:        maxInt(nf.Count, 1),
				// Material changes are not privileged "gains" for counting.
				Privileged: false,
			}
			if opts.Full {
				c.Detail = fmt.Sprintf("was: %s\nnow: %s", shortEvidence(of), shortEvidence(nf))
			}
			out = append(out, c)
		}
	}
	return out
}

func skipFindingFilter(f analyze.Finding, opts Options) bool {
	if opts.User != "" && f.User != "" && f.User != opts.User {
		return true
	}
	if opts.Role != "" && f.Role != "" && f.Role != opts.Role {
		return true
	}
	return false
}

func findingMaterialChange(old, new analyze.Finding) string {
	var parts []string
	if old.Severity != new.Severity {
		if severityRank(new.Severity) < severityRank(old.Severity) {
			parts = append(parts, fmt.Sprintf("severity %s → %s", old.Severity, new.Severity))
		}
	}
	if new.Count > old.Count {
		parts = append(parts, fmt.Sprintf("holders %d → %d", old.Count, new.Count))
	}
	oldHolders := holdersFromEvidence(old)
	newHolders := holdersFromEvidence(new)
	added, _ := sliceDiff(oldHolders, newHolders)
	if len(added) > 0 {
		parts = append(parts, "new holders: "+formatExamples(added, 3))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "; ")
}

func holdersFromEvidence(f analyze.Finding) []string {
	if len(f.Examples) > 0 {
		return append([]string(nil), f.Examples...)
	}
	return nil
}

func severityRank(s analyze.Severity) int {
	switch s {
	case analyze.SeverityCritical:
		return 0
	case analyze.SeverityHigh:
		return 1
	case analyze.SeverityMedium:
		return 2
	case analyze.SeverityLow:
		return 3
	default:
		return 4
	}
}

func shortEvidence(f analyze.Finding) string {
	s := f.DisplayEvidence()
	s = roleEvidencePrefix.ReplaceAllString(s, "")
	return truncateAtWord(s, 80)
}

// truncateAtWord cuts s to at most max runes, preferring a word/list boundary.
func truncateAtWord(s string, max int) string {
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	runes := []rune(s)
	if max < 4 {
		return string(runes[:max])
	}
	cut := runes[:max-1] // room for …
	// Prefer break after space, comma, or semicolon.
	for i := len(cut) - 1; i >= max/2; i-- {
		switch cut[i] {
		case ' ', ',', ';':
			return strings.TrimRight(string(cut[:i+1]), " ,;") + "…"
		}
	}
	return string(cut) + "…"
}

func findingPrivileged(f analyze.Finding) bool {
	switch f.ID {
	case analyze.RuleDangerousLogin, analyze.RuleSystemMasters,
		analyze.RuleDangerousKubeGroup, analyze.RulePrivEscalation,
		analyze.RuleImpersonate, analyze.RuleBroadPrivilegedGrant:
		return true
	default:
		return f.Severity == analyze.SeverityCritical || f.Severity == analyze.SeverityHigh
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func accessHasPrivilegedGain(changes []Change) bool {
	for _, c := range changes {
		if c.Privileged && (c.Kind == KindAccessGained || c.Kind == KindRoleAdded || c.Kind == KindRoleChanged) {
			return true
		}
	}
	return false
}
