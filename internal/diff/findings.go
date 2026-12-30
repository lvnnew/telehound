package diff

import (
	"fmt"
	"strings"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func findingKey(f analyze.Finding) string {
	return strings.Join([]string{
		f.ID,
		f.User,
		f.Role,
		f.ResourceKind,
		f.Resource,
		f.EvidenceSummary,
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

func diffFindings(oldSnap, newSnap *snapshot.Snapshot, cfg config.Config, opts Options) []Change {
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
			if opts.User != "" && nf.User != "" && nf.User != opts.User {
				continue
			}
			if opts.Role != "" && nf.Role != "" && nf.Role != opts.Role {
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
				Privileged:   findingPrivileged(nf),
			}
			if opts.Full {
				c.Detail = nf.DisplayEvidence()
				if nf.Fix != "" {
					c.Detail += "\nfix: " + nf.Fix
				}
			}
			out = append(out, c)
		case oOK && !nOK:
			if opts.User != "" && of.User != "" && of.User != opts.User {
				continue
			}
			if opts.Role != "" && of.Role != "" && of.Role != opts.Role {
				continue
			}
			if opts.PrivilegedOnly {
				continue // resolved findings are not privileged gains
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
		}
	}
	return out
}

func shortEvidence(f analyze.Finding) string {
	s := f.DisplayEvidence()
	if len(s) > 80 {
		return s[:77] + "…"
	}
	return s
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
