package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config holds telehound analysis configuration.
type Config struct {
	Risks   RiskConfig    `yaml:"risks" json:"risks"`
	Dormant DormantConfig `yaml:"dormant" json:"dormant"`
}

// RiskConfig tunes security risk detection rules.
type RiskConfig struct {
	// Dangerous SSH/Windows logins (defaults: root, Administrator, '*').
	DangerousLogins []string `yaml:"dangerous_logins" json:"dangerous_logins"`
	// Dangerous k8s groups (default: system:masters).
	DangerousKubeGroups []string `yaml:"dangerous_kube_groups" json:"dangerous_kube_groups"`
	// Resources whose create/update/delete is privilege escalation.
	EscalationResources []string `yaml:"escalation_resources" json:"escalation_resources"`
	EscalationVerbs     []string `yaml:"escalation_verbs" json:"escalation_verbs"`
	// Ignore findings matching these (user, role, rule id).
	Ignore []IgnoreRule `yaml:"ignore" json:"ignore"`
	// Override severities: map rule_id -> critical|high|medium|low|info.
	SeverityOverrides map[string]string `yaml:"severity_overrides" json:"severity_overrides"`
	// Treat wildcard label selectors as this severity (default high).
	WildcardLabelsSeverity string `yaml:"wildcard_labels_severity" json:"wildcard_labels_severity"`
	// Enable/disable rule ids.
	DisabledRules []string `yaml:"disabled_rules" json:"disabled_rules"`
	// When true, suppress findings tagged as Teleport presets.
	IgnorePresets bool `yaml:"ignore_presets" json:"ignore_presets"`
}

// DormantConfig tunes dormant-access analysis (activity window + exclusions).
type DormantConfig struct {
	// Window is the default activity lookback when collecting live (e.g. 90d).
	Window string `yaml:"window" json:"window"`
	// ExcludeUsers are principals never reported as dormant (plus collector identity).
	ExcludeUsers []string `yaml:"exclude_users" json:"exclude_users"`
	// ExcludeRoles are roles skipped for dormant-role / privilege analysis.
	ExcludeRoles []string `yaml:"exclude_roles" json:"exclude_roles"`
	// IncludeBots reports bot principals as dormant (default false — bots often emit no session events).
	IncludeBots bool `yaml:"include_bots" json:"include_bots"`
}

// IgnoreRule suppresses matching findings when fields are set they must match.
type IgnoreRule struct {
	ID   string `yaml:"id" json:"id"`
	User string `yaml:"user" json:"user"`
	Role string `yaml:"role" json:"role"`
}

// DefaultConfig returns built-in defaults for risk analysis.
func DefaultConfig() Config {
	return Config{
		Risks: RiskConfig{
			DangerousLogins: []string{"root", "Administrator", "*"},
			DangerousKubeGroups: []string{
				"system:masters",
			},
			EscalationResources: []string{
				"role", "user", "token", "bot", "github", "oidc", "saml",
				"cluster_auth_preference", "trusted_cluster", "access_list",
			},
			EscalationVerbs:        []string{"create", "update", "delete", "upsert", "*"},
			WildcardLabelsSeverity: "high",
		},
		Dormant: DormantConfig{
			Window: "90d",
		},
	}
}

// Load reads a YAML or JSON config file and merges it onto defaults.
func Load(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var file Config
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(data, &file); err != nil {
			return Config{}, fmt.Errorf("parse json config: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &file); err != nil {
			return Config{}, fmt.Errorf("parse yaml config: %w", err)
		}
	}
	Merge(&cfg, &file)
	return cfg, nil
}

// Merge overlays non-empty fields from overlay onto base (in place).
func Merge(base, overlay *Config) {
	if base == nil || overlay == nil {
		return
	}
	MergeRiskConfig(&base.Risks, &overlay.Risks)
	MergeDormantConfig(&base.Dormant, &overlay.Dormant)
}

// MergeRiskConfig overlays non-empty risk fields onto base.
func MergeRiskConfig(base, overlay *RiskConfig) {
	if base == nil || overlay == nil {
		return
	}
	if len(overlay.DangerousLogins) > 0 {
		base.DangerousLogins = append([]string(nil), overlay.DangerousLogins...)
	}
	if len(overlay.DangerousKubeGroups) > 0 {
		base.DangerousKubeGroups = append([]string(nil), overlay.DangerousKubeGroups...)
	}
	if len(overlay.EscalationResources) > 0 {
		base.EscalationResources = append([]string(nil), overlay.EscalationResources...)
	}
	if len(overlay.EscalationVerbs) > 0 {
		base.EscalationVerbs = append([]string(nil), overlay.EscalationVerbs...)
	}
	if len(overlay.Ignore) > 0 {
		base.Ignore = append(base.Ignore, overlay.Ignore...)
	}
	if len(overlay.SeverityOverrides) > 0 {
		if base.SeverityOverrides == nil {
			base.SeverityOverrides = make(map[string]string)
		}
		for k, v := range overlay.SeverityOverrides {
			base.SeverityOverrides[k] = v
		}
	}
	if overlay.WildcardLabelsSeverity != "" {
		base.WildcardLabelsSeverity = overlay.WildcardLabelsSeverity
	}
	if len(overlay.DisabledRules) > 0 {
		base.DisabledRules = appendUniqueStrings(base.DisabledRules, overlay.DisabledRules...)
	}
	if overlay.IgnorePresets {
		base.IgnorePresets = true
	}
}

// MergeDormantConfig overlays non-empty dormant fields onto base.
func MergeDormantConfig(base, overlay *DormantConfig) {
	if base == nil || overlay == nil {
		return
	}
	if overlay.Window != "" {
		base.Window = overlay.Window
	}
	if len(overlay.ExcludeUsers) > 0 {
		base.ExcludeUsers = appendUniqueStrings(base.ExcludeUsers, overlay.ExcludeUsers...)
	}
	if len(overlay.ExcludeRoles) > 0 {
		base.ExcludeRoles = appendUniqueStrings(base.ExcludeRoles, overlay.ExcludeRoles...)
	}
	if overlay.IncludeBots {
		base.IncludeBots = true
	}
}

func appendUniqueStrings(base []string, extra ...string) []string {
	seen := make(map[string]struct{}, len(base))
	for _, s := range base {
		seen[s] = struct{}{}
	}
	for _, s := range extra {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		base = append(base, s)
	}
	return base
}
