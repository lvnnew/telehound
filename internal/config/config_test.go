package config

import "testing"

func TestDefaultConfigHasEscalationDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if len(cfg.Risks.DangerousLogins) == 0 {
		t.Fatal("expected dangerous logins defaults")
	}
	if _, ok := stringSetLocal(cfg.Risks.EscalationResources)["role"]; !ok {
		t.Fatal("expected role in escalation resources")
	}
}

func TestMergeOverridesSlices(t *testing.T) {
	base := DefaultConfig()
	overlay := Config{
		Risks: RiskConfig{
			DangerousLogins: []string{"root"},
		},
	}
	Merge(&base, &overlay)
	if len(base.Risks.DangerousLogins) != 1 || base.Risks.DangerousLogins[0] != "root" {
		t.Fatalf("got %v", base.Risks.DangerousLogins)
	}
}

func stringSetLocal(ss []string) map[string]struct{} {
	m := make(map[string]struct{})
	for _, s := range ss {
		m[s] = struct{}{}
	}
	return m
}
