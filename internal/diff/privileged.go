package diff

import (
	"slices"
	"strconv"
	"strings"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func privilegedSets(opts Options) (logins, kubeGroups, escRes, escVerbs map[string]struct{}) {
	cfg := opts.Risks
	def := config.DefaultConfig().Risks
	loginList := opts.DangerousLogins
	if len(loginList) == 0 {
		loginList = cfg.DangerousLogins
	}
	if len(loginList) == 0 {
		loginList = def.DangerousLogins
	}
	kubeList := opts.DangerousKubeGrps
	if len(kubeList) == 0 {
		kubeList = cfg.DangerousKubeGroups
	}
	if len(kubeList) == 0 {
		kubeList = def.DangerousKubeGroups
	}
	resList := opts.EscalationRes
	if len(resList) == 0 {
		resList = cfg.EscalationResources
	}
	if len(resList) == 0 {
		resList = def.EscalationResources
	}
	verbList := opts.EscalationVerbs
	if len(verbList) == 0 {
		verbList = cfg.EscalationVerbs
	}
	if len(verbList) == 0 {
		verbList = def.EscalationVerbs
	}
	logins = toSet(loginList)
	kubeGroups = toSet(kubeList)
	escRes = toSet(resList)
	escVerbs = toSet(verbList)
	return logins, kubeGroups, escRes, escVerbs
}

func toSet(ss []string) map[string]struct{} {
	m := make(map[string]struct{}, len(ss))
	for _, s := range ss {
		m[s] = struct{}{}
	}
	return m
}

func grantPrivileged(g rbac.Grant, logins, kube map[string]struct{}) (bool, []string) {
	var hits []string
	for _, l := range g.Logins {
		if _, ok := logins[l]; ok {
			hits = append(hits, "login "+l)
		}
	}
	for _, grp := range g.KubernetesGroups {
		if _, ok := kube[grp]; ok {
			hits = append(hits, "kube group "+grp)
		}
	}
	return len(hits) > 0, hits
}

func roleHasPrivEsc(role snapshot.Role, escRes, escVerbs map[string]struct{}) bool {
	for _, rule := range role.Allow.Rules {
		resHit := false
		for _, r := range rule.Resources {
			if r == "*" {
				resHit = true
				break
			}
			if _, ok := escRes[r]; ok {
				resHit = true
				break
			}
		}
		if !resHit {
			continue
		}
		for _, v := range rule.Verbs {
			if v == "*" {
				return true
			}
			if _, ok := escVerbs[v]; ok {
				return true
			}
		}
	}
	return false
}

func rolePrivilegedBits(role snapshot.Role, logins, kube, escRes, escVerbs map[string]struct{}) []string {
	var hits []string
	for _, l := range role.Allow.Logins {
		if _, ok := logins[l]; ok {
			hits = append(hits, "login "+l)
		}
	}
	for _, l := range role.Allow.WindowsDesktopLogins {
		if _, ok := logins[l]; ok {
			hits = append(hits, "desktop login "+l)
		}
	}
	for _, g := range role.Allow.KubernetesGroups {
		if _, ok := kube[g]; ok {
			hits = append(hits, "kube group "+g)
		}
	}
	if roleHasPrivEsc(role, escRes, escVerbs) {
		hits = append(hits, "privilege-escalation rules")
	}
	return hits
}

func sliceDiff(old, new []string) (added, removed []string) {
	om := toSet(old)
	nm := toSet(new)
	for _, s := range new {
		if _, ok := om[s]; !ok {
			added = append(added, s)
		}
	}
	for _, s := range old {
		if _, ok := nm[s]; !ok {
			removed = append(removed, s)
		}
	}
	sortStrings(added)
	sortStrings(removed)
	return added, removed
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]string(nil), a...)
	bb := append([]string(nil), b...)
	sortStrings(aa)
	sortStrings(bb)
	return slices.Equal(aa, bb)
}

func equalStringMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func equalLabelMap(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		bv, ok := b[k]
		if !ok || !equalStringSlices(av, bv) {
			return false
		}
	}
	return true
}

func equalTraits(a, b map[string][]string) bool {
	return equalLabelMap(a, b)
}

func joinExamples(items []string, n int) (shown []string, more int) {
	if n <= 0 {
		n = 3
	}
	if len(items) <= n {
		return append([]string(nil), items...), 0
	}
	return append([]string(nil), items[:n]...), len(items) - n
}

func formatExamples(items []string, n int) string {
	shown, more := joinExamples(items, n)
	s := strings.Join(shown, ", ")
	if more > 0 {
		s += ", +" + strconv.Itoa(more) + " more"
	}
	return s
}
