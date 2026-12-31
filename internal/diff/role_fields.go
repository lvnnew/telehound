package diff

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func diffRoleFields(old, new snapshot.Role) []FieldChange {
	var out []FieldChange
	if old.Version != new.Version {
		out = append(out, FieldChange{Path: "version", Old: old.Version, New: new.Version})
	}
	out = append(out, diffStringMap("labels", old.Labels, new.Labels)...)
	out = append(out, diffConditions("allow", old.Allow, new.Allow)...)
	out = append(out, diffConditions("deny", old.Deny, new.Deny)...)
	out = append(out, diffOptions("options", old.Options, new.Options)...)
	return out
}

func diffConditions(prefix string, old, new snapshot.RoleConditions) []FieldChange {
	var out []FieldChange
	out = append(out, diffStringSlice(prefix+".logins", old.Logins, new.Logins)...)
	out = append(out, diffLabelSelector(prefix+".node_labels", old.NodeLabels, new.NodeLabels)...)
	out = append(out, diffLabelSelector(prefix+".kubernetes_labels", old.KubernetesLabels, new.KubernetesLabels)...)
	out = append(out, diffLabelSelector(prefix+".db_labels", old.DatabaseLabels, new.DatabaseLabels)...)
	out = append(out, diffLabelSelector(prefix+".app_labels", old.AppLabels, new.AppLabels)...)
	out = append(out, diffLabelSelector(prefix+".windows_desktop_labels", old.WindowsDesktopLabels, new.WindowsDesktopLabels)...)
	out = append(out, diffLabelSelector(prefix+".cluster_labels", old.ClusterLabels, new.ClusterLabels)...)
	out = append(out, diffStringField(prefix+".node_labels_expression", old.NodeLabelsExpression, new.NodeLabelsExpression)...)
	out = append(out, diffStringField(prefix+".kubernetes_labels_expression", old.KubernetesLabelsExpression, new.KubernetesLabelsExpression)...)
	out = append(out, diffStringField(prefix+".db_labels_expression", old.DatabaseLabelsExpression, new.DatabaseLabelsExpression)...)
	out = append(out, diffStringField(prefix+".app_labels_expression", old.AppLabelsExpression, new.AppLabelsExpression)...)
	out = append(out, diffStringField(prefix+".windows_desktop_labels_expression", old.WindowsDesktopLabelsExpression, new.WindowsDesktopLabelsExpression)...)
	out = append(out, diffStringField(prefix+".cluster_labels_expression", old.ClusterLabelsExpression, new.ClusterLabelsExpression)...)
	out = append(out, diffStringSlice(prefix+".kubernetes_groups", old.KubernetesGroups, new.KubernetesGroups)...)
	out = append(out, diffStringSlice(prefix+".kubernetes_users", old.KubernetesUsers, new.KubernetesUsers)...)
	out = append(out, diffStringSlice(prefix+".db_users", old.DatabaseUsers, new.DatabaseUsers)...)
	out = append(out, diffStringSlice(prefix+".db_names", old.DatabaseNames, new.DatabaseNames)...)
	out = append(out, diffStringSlice(prefix+".windows_desktop_logins", old.WindowsDesktopLogins, new.WindowsDesktopLogins)...)
	out = append(out, diffRules(prefix+".rules", old.Rules, new.Rules)...)
	out = append(out, diffRequest(prefix+".request", old.Request, new.Request)...)
	out = append(out, diffReview(prefix+".review_requests", old.ReviewRequests, new.ReviewRequests)...)
	out = append(out, diffImpersonate(prefix+".impersonate", old.Impersonate, new.Impersonate)...)
	return out
}

func diffOptions(prefix string, old, new snapshot.RoleOptions) []FieldChange {
	var out []FieldChange
	if old.MaxSessionTTL != new.MaxSessionTTL {
		out = append(out, FieldChange{Path: prefix + ".max_session_ttl", Old: old.MaxSessionTTL, New: new.MaxSessionTTL})
	}
	if boolPtrStr(old.PortForwarding) != boolPtrStr(new.PortForwarding) {
		out = append(out, FieldChange{Path: prefix + ".port_forwarding", Old: boolPtrStr(old.PortForwarding), New: boolPtrStr(new.PortForwarding)})
	}
	if old.ForwardAgent != new.ForwardAgent {
		out = append(out, FieldChange{Path: prefix + ".forward_agent", Old: fmt.Sprintf("%v", old.ForwardAgent), New: fmt.Sprintf("%v", new.ForwardAgent)})
	}
	out = append(out, diffStringSlice(prefix+".cert_extensions", old.CertExtensions, new.CertExtensions)...)
	return out
}

func boolPtrStr(p *bool) string {
	if p == nil {
		return ""
	}
	return fmt.Sprintf("%v", *p)
}

func diffStringField(path, old, new string) []FieldChange {
	if old == new {
		return nil
	}
	o, n := old, new
	if o == "" {
		o = "(none)"
	}
	if n == "" {
		n = "(none)"
	}
	return []FieldChange{{Path: path, Old: o, New: n}}
}

func diffStringSlice(path string, old, new []string) []FieldChange {
	if equalStringSlices(old, new) {
		return nil
	}
	return []FieldChange{{Path: path, Old: compactList(old), New: compactList(new)}}
}

func diffStringMap(path string, old, new map[string]string) []FieldChange {
	if equalStringMap(old, new) {
		return nil
	}
	return []FieldChange{{Path: path, Old: compactMap(old), New: compactMap(new)}}
}

func diffLabelSelector(path string, old, new map[string][]string) []FieldChange {
	if equalLabelMap(old, new) {
		return nil
	}
	return []FieldChange{{Path: path, Old: compactLabelMap(old), New: compactLabelMap(new)}}
}

func diffRules(path string, old, new []snapshot.Rule) []FieldChange {
	if reflect.DeepEqual(normalizeRules(old), normalizeRules(new)) {
		return nil
	}
	return []FieldChange{{Path: path, Old: compactJSON(old), New: compactJSON(new)}}
}

func normalizeRules(rules []snapshot.Rule) []snapshot.Rule {
	out := make([]snapshot.Rule, len(rules))
	copy(out, rules)
	for i := range out {
		sortStrings(out[i].Resources)
		sortStrings(out[i].Verbs)
	}
	return out
}

func diffRequest(path string, old, new snapshot.RequestConditions) []FieldChange {
	if equalStringSlices(old.Roles, new.Roles) && reflect.DeepEqual(old.ClaimsToRoles, new.ClaimsToRoles) {
		return nil
	}
	return []FieldChange{{Path: path, Old: compactJSON(old), New: compactJSON(new)}}
}

func diffReview(path string, old, new snapshot.ReviewConditions) []FieldChange {
	if equalStringSlices(old.Roles, new.Roles) && old.Where == new.Where {
		return nil
	}
	return []FieldChange{{Path: path, Old: compactJSON(old), New: compactJSON(new)}}
}

func diffImpersonate(path string, old, new *snapshot.ImpersonateConditions) []FieldChange {
	if old == nil && new == nil {
		return nil
	}
	if old == nil {
		return []FieldChange{{Path: path, New: compactJSON(new)}}
	}
	if new == nil {
		return []FieldChange{{Path: path, Old: compactJSON(old)}}
	}
	if equalStringSlices(old.Users, new.Users) && equalStringSlices(old.Roles, new.Roles) {
		return nil
	}
	return []FieldChange{{Path: path, Old: compactJSON(old), New: compactJSON(new)}}
}

func compactList(ss []string) string {
	if len(ss) == 0 {
		return "(none)"
	}
	cp := append([]string(nil), ss...)
	sortStrings(cp)
	return strings.Join(cp, ", ")
}

func compactMap(m map[string]string) string {
	if len(m) == 0 {
		return "(none)"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sortStrings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, ", ")
}

func compactLabelMap(m map[string][]string) string {
	if len(m) == 0 {
		return "(none)"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sortStrings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		vals := append([]string(nil), m[k]...)
		sortStrings(vals)
		parts = append(parts, k+"=["+strings.Join(vals, ",")+"]")
	}
	return strings.Join(parts, ", ")
}

func compactJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	s := string(b)
	if s == "null" || s == "{}" || s == "[]" {
		return "(none)"
	}
	return s
}

func rolesEqual(a, b snapshot.Role) bool {
	return len(diffRoleFields(a, b)) == 0
}

func botsEqual(a, b snapshot.Bot) bool {
	if a.UserName != b.UserName || a.Status != b.Status {
		return false
	}
	if !equalStringSlices(a.Roles, b.Roles) {
		return false
	}
	if (a.Expires == nil) != (b.Expires == nil) {
		return false
	}
	if a.Expires != nil && b.Expires != nil && !a.Expires.Equal(*b.Expires) {
		return false
	}
	return true
}

func usersRolesTraitsEqual(a, b snapshot.User) bool {
	return equalStringSlices(a.Roles, b.Roles) && equalTraits(a.Traits, b.Traits)
}
