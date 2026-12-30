package cli

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/output"
	"github.com/lvnnew/telehound/internal/rbac"
)

var (
	grantFormats = []string{
		string(output.FormatAuto), string(output.FormatCompact), string(output.FormatTree), string(output.FormatTable),
		string(output.FormatJSON), string(output.FormatCSV), string(output.FormatMarkdown),
	}
	findingFormats = []string{
		string(output.FormatAuto), string(output.FormatTable),
		string(output.FormatJSON), string(output.FormatCSV), string(output.FormatMarkdown),
	}
)

var riskRuleIDs = []string{
	analyze.RuleBroadPrivilegedGrant,
	analyze.RuleDangerousKubeGroup,
	analyze.RuleDangerousLogin,
	analyze.RuleImpersonate,
	analyze.RulePrivEscalation,
	analyze.RuleSelfApproval,
	analyze.RuleShadowedRoles,
	analyze.RuleSystemMasters,
	analyze.RuleWildcardDBUsers,
	analyze.RuleWildcardLabels,
	analyze.RuleWildcardLogin,
}

// validateGlobalFlags rejects bad persistent flag values before any command
// loads a snapshot or prints.
func validateGlobalFlags(command string) error {
	formats := grantFormats
	switch command {
	case "risks", "orphans", "dormant", "report":
		formats = findingFormats
	case "diff":
		formats = []string{
			string(output.FormatAuto), "text",
			string(output.FormatJSON), string(output.FormatCSV), string(output.FormatMarkdown),
			string(output.FormatCompact), string(output.FormatTable), string(output.FormatTree),
		}
	}
	format, err := parseChoice("--format", flagFormat, formats)
	if err != nil {
		return err
	}
	flagFormat = format
	if flagFailOn != "" {
		if _, ok := analyze.ParseSeverityThreshold(flagFailOn); !ok {
			return fmt.Errorf("invalid --fail-on %q; valid values: critical, high, medium, low, info", flagFailOn)
		}
	}
	_, err = loadRiskConfig()
	return err
}

func parseChoice(flag, value string, valid []string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	if !slices.Contains(valid, v) {
		return "", fmt.Errorf("invalid %s %q; valid values: %s", flag, value, strings.Join(valid, ", "))
	}
	return v, nil
}

func parseKind(value string) (rbac.ResourceKind, error) {
	if value == "" {
		return "", nil
	}
	k, ok := lookupKind(value)
	if !ok {
		return "", fmt.Errorf("invalid --kind %q; %s", value, validKinds)
	}
	return k, nil
}

func parseBy(value string, valid ...string) (string, error) {
	return parseChoice("--by", value, valid)
}

func parseRule(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	return parseChoice("--rule", value, riskRuleIDs)
}

func validateMatch(pattern string) error {
	if !strings.ContainsAny(pattern, "*?[") {
		return nil
	}
	if _, err := path.Match(pattern, ""); err != nil {
		return fmt.Errorf("invalid --match glob %q: %w", pattern, err)
	}
	return nil
}

func parseActivityTimeout(value string) (time.Duration, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return 0, nil // collector default
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid --activity-timeout %q; use a Go duration like 2m or 90s", value)
	}
	return d, nil
}
