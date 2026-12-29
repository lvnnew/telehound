package rbac

import (
	"fmt"
	"regexp"
	"strings"
)

// MatchLabels evaluates whether target labels satisfy selector semantics aligned with
// Teleport Community Edition RBAC label matching.
func MatchLabels(selector map[string][]string, target map[string]string) (matched bool, reason string) {
	if len(selector) == 0 {
		return false, "empty selector does not match"
	}

	if isMatchAllSelector(selector) {
		return true, "wildcard selector *:* matches all labels"
	}

	for key, values := range selector {
		targetVal, ok := target[key]
		if !ok {
			return false, fmt.Sprintf("target missing label key %q", key)
		}
		if !anyValueMatches(values, targetVal) {
			return false, fmt.Sprintf("label %q value %q did not match selector %v", key, targetVal, values)
		}
	}
	return true, "all selector keys matched"
}

func isMatchAllSelector(selector map[string][]string) bool {
	if len(selector) != 1 {
		return false
	}
	for k, vals := range selector {
		if k != "*" {
			return false
		}
		if len(vals) == 1 && vals[0] == "*" {
			return true
		}
	}
	return false
}

func anyValueMatches(selectorValues []string, targetValue string) bool {
	for _, sv := range selectorValues {
		if matchSelectorValue(sv, targetValue) {
			return true
		}
	}
	return false
}

func matchSelectorValue(selectorValue, targetValue string) bool {
	if selectorValue == "*" {
		return true
	}
	if isRegexPattern(selectorValue) {
		re, err := regexp.Compile(selectorValue)
		if err != nil {
			return false
		}
		return re.MatchString(targetValue)
	}
	return selectorValue == targetValue
}

func isRegexPattern(v string) bool {
	return len(v) >= 2 && strings.HasPrefix(v, "^") && strings.HasSuffix(v, "$")
}
