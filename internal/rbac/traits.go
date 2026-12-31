package rbac

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/lvnnew/telehound/internal/snapshot"
)

// ErrTraitNotFound indicates a referenced trait is absent; callers skip expanding that value.
var ErrTraitNotFound = errors.New("trait not found")

var templateRE = regexp.MustCompile(`\{\{([^}]+)\}\}`)

// Expand resolves Teleport-style trait templates in value, returning one or more expanded strings.
func Expand(value string, traits map[string][]string) ([]string, error) {
	if !strings.Contains(value, "{{") {
		return []string{value}, nil
	}

	loc := templateRE.FindStringSubmatchIndex(value)
	if loc == nil {
		return []string{value}, nil
	}

	prefix := value[:loc[0]]
	suffix := value[loc[1]:]
	expr := strings.TrimSpace(value[loc[2]:loc[3]])

	replacements, err := evalTemplate(expr, traits)
	if err != nil {
		return nil, err
	}

	rest, err := Expand(suffix, traits)
	if err != nil {
		return nil, err
	}

	var out []string
	for _, r := range replacements {
		for _, tail := range rest {
			out = append(out, prefix+r+tail)
		}
	}
	return out, nil
}

func evalTemplate(expr string, traits map[string][]string) ([]string, error) {
	if strings.HasPrefix(expr, "email.local(") && strings.HasSuffix(expr, ")") {
		inner := strings.TrimSpace(expr[len("email.local(") : len(expr)-1])
		inner = wrapBareTraitRef(inner)
		emails, err := Expand(inner, traits)
		if err != nil {
			return nil, err
		}
		var locals []string
		for _, e := range emails {
			if at := strings.Index(e, "@"); at >= 0 {
				locals = append(locals, e[:at])
			} else {
				locals = append(locals, e)
			}
		}
		return locals, nil
	}

	if strings.HasPrefix(expr, "regexp.replace(") && strings.HasSuffix(expr, ")") {
		args, err := parseCommaArgs(expr[len("regexp.replace(") : len(expr)-1])
		if err != nil || len(args) != 3 {
			return nil, fmt.Errorf("invalid regexp.replace template: %s", expr)
		}
		src, err := Expand(wrapBareTraitRef(args[0]), traits)
		if err != nil {
			return nil, err
		}
		pattern := trimQuotes(args[1])
		replacement := trimQuotes(args[2])
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, s := range src {
			out = append(out, re.ReplaceAllString(s, replacement))
		}
		return out, nil
	}

	return lookupTraitValues(expr, traits)
}

func parseCommaArgs(inner string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inQuote := byte(0)
	depth := 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if inQuote != 0 {
			cur.WriteByte(c)
			if c == inQuote && (i == 0 || inner[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = c
			cur.WriteByte(c)
		case '(':
			depth++
			cur.WriteByte(c)
		case ')':
			depth--
			cur.WriteByte(c)
		case ',':
			if depth == 0 {
				args = append(args, strings.TrimSpace(cur.String()))
				cur.Reset()
				continue
			}
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		args = append(args, strings.TrimSpace(cur.String()))
	}
	return args, nil
}

func trimQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

var internalAliases = map[string][]string{
	"internal.logins":            {"logins", "internal.logins"},
	"internal.kubernetes_groups": {"kubernetes_groups", "internal.kubernetes_groups"},
	"internal.kubernetes_users":  {"kubernetes_users", "internal.kubernetes_users"},
	"internal.db_users":          {"db_users", "internal.db_users"},
	"internal.db_names":          {"db_names", "internal.db_names"},
	"internal.windows_logins":    {"windows_logins", "internal.windows_logins"},
}

func lookupTraitValues(expr string, traits map[string][]string) ([]string, error) {
	keys := traitLookupKeys(expr)
	for _, k := range keys {
		if vals, ok := traits[k]; ok && len(vals) > 0 {
			return vals, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrTraitNotFound, expr)
}

func wrapBareTraitRef(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "{{") {
		return s
	}
	if strings.HasPrefix(s, "external.") || strings.HasPrefix(s, "internal.") {
		return "{{" + s + "}}"
	}
	return s
}

func traitLookupKeys(expr string) []string {
	if aliases, ok := internalAliases[expr]; ok {
		return aliases
	}
	if strings.HasPrefix(expr, "external.") {
		short := strings.TrimPrefix(expr, "external.")
		return []string{short, expr}
	}
	if strings.HasPrefix(expr, "internal.") {
		short := strings.TrimPrefix(expr, "internal.")
		return []string{short, expr}
	}
	return []string{expr}
}

// ExpandString expands a single template string. On failure or multi-value
// expansion, returns the original value unchanged (caller may still evaluate it).
func ExpandString(value string, traits map[string][]string) string {
	if value == "" || !strings.Contains(value, "{{") {
		return value
	}
	expanded, err := Expand(value, traits)
	if err != nil || len(expanded) != 1 {
		return value
	}
	return expanded[0]
}

// ExpandStrings expands each input string; skips values whose expansion fails with ErrTraitNotFound.
func ExpandStrings(values []string, traits map[string][]string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, v := range values {
		expanded, err := Expand(v, traits)
		if err != nil {
			if errors.Is(err, ErrTraitNotFound) {
				continue
			}
			continue
		}
		for _, e := range expanded {
			if _, ok := seen[e]; ok {
				continue
			}
			seen[e] = struct{}{}
			out = append(out, e)
		}
	}
	return out
}

// ApplyTraitsToRole returns a deep copy of role with trait templates expanded in allow/deny fields.
func ApplyTraitsToRole(role snapshot.Role, traits map[string][]string) snapshot.Role {
	out := snapshot.Role{
		Name:    role.Name,
		Version: role.Version,
		Options: role.Options,
		Allow:   expandConditions(role.Allow, traits),
		Deny:    expandConditions(role.Deny, traits),
	}
	return out
}

func expandConditions(c snapshot.RoleConditions, traits map[string][]string) snapshot.RoleConditions {
	return snapshot.RoleConditions{
		Logins:                         ExpandStrings(c.Logins, traits),
		NodeLabels:                     expandLabelMap(c.NodeLabels, traits),
		KubernetesLabels:               expandLabelMap(c.KubernetesLabels, traits),
		DatabaseLabels:                 expandLabelMap(c.DatabaseLabels, traits),
		AppLabels:                      expandLabelMap(c.AppLabels, traits),
		WindowsDesktopLabels:           expandLabelMap(c.WindowsDesktopLabels, traits),
		ClusterLabels:                  expandLabelMap(c.ClusterLabels, traits),
		NodeLabelsExpression:           ExpandString(c.NodeLabelsExpression, traits),
		KubernetesLabelsExpression:     ExpandString(c.KubernetesLabelsExpression, traits),
		DatabaseLabelsExpression:       ExpandString(c.DatabaseLabelsExpression, traits),
		AppLabelsExpression:            ExpandString(c.AppLabelsExpression, traits),
		WindowsDesktopLabelsExpression: ExpandString(c.WindowsDesktopLabelsExpression, traits),
		ClusterLabelsExpression:        ExpandString(c.ClusterLabelsExpression, traits),
		KubernetesGroups:               ExpandStrings(c.KubernetesGroups, traits),
		KubernetesUsers:                ExpandStrings(c.KubernetesUsers, traits),
		DatabaseUsers:                  ExpandStrings(c.DatabaseUsers, traits),
		DatabaseNames:                  ExpandStrings(c.DatabaseNames, traits),
		WindowsDesktopLogins:           ExpandStrings(c.WindowsDesktopLogins, traits),
		Rules:                          c.Rules,
		Request:                        c.Request,
		ReviewRequests:                 c.ReviewRequests,
		Impersonate:                    c.Impersonate,
	}
}

func expandLabelMap(m map[string][]string, traits map[string][]string) map[string][]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string][]string)
	for k, vals := range m {
		keys := ExpandStrings([]string{k}, traits)
		if len(keys) == 0 {
			keys = []string{k}
		}
		expVals := ExpandStrings(vals, traits)
		if len(expVals) == 0 {
			expVals = vals
		}
		for _, ek := range keys {
			out[ek] = append(out[ek], expVals...)
		}
	}
	return out
}
