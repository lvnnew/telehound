package diff

import (
	"fmt"
	"strings"

	"github.com/lvnnew/telehound/internal/snapshot"
)

// Volatile resource labels ignored for equality / cause inference.
var volatileLabels = map[string]struct{}{
	"teleport.dev/dynamic":          {},
	"teleport.internal/resource-id": {},
}

// normalizeSnapshot fills fields older tool versions may omit so equality is stable.
func normalizeSnapshot(s *snapshot.Snapshot) {
	if s == nil {
		return
	}
	s.NormalizeBots()
	for i := range s.Bots {
		b := &s.Bots[i]
		if b.UserName == "" {
			b.UserName = b.Name
		}
		if b.Status == "" {
			b.Status = "unknown"
		}
	}
	for i := range s.Roles {
		if s.Roles[i].Labels == nil {
			s.Roles[i].Labels = map[string]string{}
		}
	}
	for i := range s.Users {
		if s.Users[i].Traits == nil {
			s.Users[i].Traits = map[string][]string{}
		}
	}
}

func snapshotHasLabelExpressions(s *snapshot.Snapshot) bool {
	if s == nil {
		return false
	}
	for _, r := range s.Roles {
		if roleHasAnyLabelExpression(r) {
			return true
		}
	}
	return false
}

func roleHasAnyLabelExpression(r snapshot.Role) bool {
	for _, c := range []snapshot.RoleConditions{r.Allow, r.Deny} {
		if c.NodeLabelsExpression != "" ||
			c.KubernetesLabelsExpression != "" ||
			c.DatabaseLabelsExpression != "" ||
			c.AppLabelsExpression != "" ||
			c.WindowsDesktopLabelsExpression != "" ||
			c.ClusterLabelsExpression != "" {
			return true
		}
	}
	return false
}

func clearLabelExpressions(s *snapshot.Snapshot) {
	if s == nil {
		return
	}
	for i := range s.Roles {
		clearCondExpressions(&s.Roles[i].Allow)
		clearCondExpressions(&s.Roles[i].Deny)
	}
}

func clearCondExpressions(c *snapshot.RoleConditions) {
	c.NodeLabelsExpression = ""
	c.KubernetesLabelsExpression = ""
	c.DatabaseLabelsExpression = ""
	c.AppLabelsExpression = ""
	c.WindowsDesktopLabelsExpression = ""
	c.ClusterLabelsExpression = ""
}

// compatNormalizePair avoids false floods when diffing a pre-expression /
// pre-locks snapshot against one that newly collects those fields.
func compatNormalizePair(oldSnap, newSnap *snapshot.Snapshot) string {
	var parts []string
	if !snapshotHasLabelExpressions(oldSnap) && snapshotHasLabelExpressions(newSnap) {
		clearLabelExpressions(newSnap)
		parts = append(parts, "old snapshot has no labels_expression fields; ignoring newly collected expressions to avoid false role/access churn")
	}
	if !snapshotHasLocks(oldSnap) && snapshotHasLocks(newSnap) {
		newSnap.Locks = nil
		parts = append(parts, "old snapshot has no locks; ignoring newly collected locks to avoid false lock churn")
	}
	return strings.Join(parts, "; ")
}

func snapshotHasLocks(s *snapshot.Snapshot) bool {
	return s != nil && len(s.Locks) > 0
}

func toolVersionWarning(old, new *snapshot.Snapshot) string {
	ov := strings.TrimSpace(old.Meta.ToolVersion)
	nv := strings.TrimSpace(new.Meta.ToolVersion)
	if ov == "" || nv == "" || ov == nv {
		return ""
	}
	return fmt.Sprintf("tool versions differ: old=%q new=%q (fields absent in older snapshots are normalized)", ov, nv)
}

func stableLabels(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if _, skip := volatileLabels[k]; skip {
			continue
		}
		if strings.HasPrefix(k, "teleport.internal/") && k != "teleport.internal/resource-type" {
			continue
		}
		out[k] = v
	}
	return out
}

func equalStableLabels(a, b map[string]string) bool {
	return equalStringMap(stableLabels(a), stableLabels(b))
}
