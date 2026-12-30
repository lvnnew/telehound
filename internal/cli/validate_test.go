package cli

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	resetCLIFlags()
	var err error
	out := captureStdout(t, func() {
		root := newRootCmd()
		root.SetArgs(args)
		err = root.Execute()
	})
	return out, err
}

func demoPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "examples", "demo.json"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestInvalidFlagValuesFailBeforeOutput(t *testing.T) {
	demo := demoPath(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"what-can", "bob", "--kind", "vm"}, "valid values: node, kube, app, db, desktop"},
		{[]string{"who-can", "node/prod-db-01", "--kind", "vm"}, "invalid --kind"},
		{[]string{"who-can", "vm/prod-db-01"}, "invalid resource kind"},
		{[]string{"what-can", "bob", "--by", "user"}, "valid values: role, resource"},
		{[]string{"who-can", "node/prod-db-01", "--by", "team"}, "valid values: role, user, resource"},
		{[]string{"what-can", "bob", "--match", "["}, "invalid --match"},
		{[]string{"risks", "--rule", "nope"}, "dangerous-login"},
		{[]string{"risks", "--format", "tree"}, "invalid --format"},
		{[]string{"what-can", "bob", "--format", "yaml"}, "invalid --format"},
		{[]string{"orphans", "--fail-on", "urgent"}, "invalid --fail-on"},
		{[]string{"orphans", "--config", "missing.yaml"}, "config file not found"},
	} {
		out, err := runCLI(t, append(tc.args, "--snapshot", demo)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: error %v, want %q", tc.args, err, tc.want)
		}
		if out != "" {
			t.Errorf("%v: printed before failing:\n%s", tc.args, out)
		}
	}
}

func TestKindAliases(t *testing.T) {
	for alias, want := range map[string]rbac.ResourceKind{
		"k8s": rbac.ResourceKubeCluster, "Kube": rbac.ResourceKubeCluster, "node": rbac.ResourceNode,
		"app": rbac.ResourceApp, "db": rbac.ResourceDB, "desktop": rbac.ResourceWindowsDesktop,
	} {
		if got, err := parseKind(alias); err != nil || got != want {
			t.Errorf("parseKind(%q) = %q, %v", alias, got, err)
		}
	}
}

func TestRiskRuleIDsCoverFindings(t *testing.T) {
	demo, err := snapshot.Load(demoPath(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, snap := range []*snapshot.Snapshot{demo, snapshot.ScaleCluster()} {
		for _, f := range analyze.FindRisks(snap, config.DefaultConfig().Risks, &rbac.Evaluator{Snap: snap}) {
			if !slices.Contains(riskRuleIDs, f.ID) {
				t.Errorf("rule %q missing from --rule values", f.ID)
			}
		}
	}
}

func TestTextReportTreeOnlyWithFull(t *testing.T) {
	demo := demoPath(t)
	short, err := runCLI(t, "report", "--snapshot", demo, "--no-color")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nSecurity risks\n", "\nOrphans & hygiene\n", "Fix: ", "use --full"} {
		if !strings.Contains(short, want) {
			t.Errorf("report: missing %q", want)
		}
	}
	for _, bad := range []string{"(summary)", "Severity │", "└── "} {
		if strings.Contains(short, bad) {
			t.Errorf("report: unexpected %q", bad)
		}
	}
	full, err := runCLI(t, "report", "--snapshot", demo, "--no-color", "--full")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(full, "└── ") {
		t.Errorf("report --full: missing grant tree")
	}
}
