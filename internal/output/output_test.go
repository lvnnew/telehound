package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/rbac"
)

func TestSeverityBadgeNoPanic(t *testing.T) {
	for _, s := range []analyze.Severity{
		analyze.SeverityCritical,
		analyze.SeverityHigh,
		analyze.SeverityMedium,
		analyze.SeverityLow,
		analyze.SeverityInfo,
		"",
	} {
		_ = SeverityBadge(s, true)
		_ = SeverityBadge(s, false)
	}
}

func TestPrintGrantTreeGrouping(t *testing.T) {
	var buf bytes.Buffer
	grants := []rbac.Grant{
		{User: "bob", Role: "sre", ResourceKind: rbac.ResourceNode, ResourceName: "prod-db-01", Logins: []string{"root", "ubuntu"}, Via: "matched labels env=prod"},
		{User: "bob", Role: "sre", ResourceKind: rbac.ResourceKubeCluster, ResourceName: "prod-gke", KubernetesGroups: []string{"system:masters"}},
		{User: "alice", Role: "viewer", ResourceKind: rbac.ResourceNode, ResourceName: "prod-db-01", Logins: []string{"ubuntu"}},
	}
	PrintGrantTree(Options{Writer: &buf, NoColor: true}, grants, "")
	out := buf.String()
	if !strings.Contains(out, "bob") || !strings.Contains(out, "alice") {
		t.Fatalf("missing users in tree: %q", out)
	}
	if !strings.Contains(out, "role:sre") || !strings.Contains(out, "node/prod-db-01") {
		t.Fatalf("missing role/resource: %q", out)
	}
	if !strings.Contains(out, "logins: root, ubuntu") {
		t.Fatalf("missing access line: %q", out)
	}
}

func TestEffectiveFormats(t *testing.T) {
	if EffectiveGrantFormat(FormatAuto) != FormatCompact {
		t.Fatal("auto grants -> compact")
	}
	if EffectiveFindingsFormat(FormatAuto) != FormatTable {
		t.Fatal("auto findings -> table")
	}
}

func TestFindingRowCompactDropsSubjectRole(t *testing.T) {
	for in, want := range map[string]string{
		"role shop-k8s-view: login root on 1 node":   "login root on 1 node",
		"role shop-k8s-view is redundant for 1 user": "redundant for 1 user",
		"shop-k8s-view gives root on 2/2 nodes":      "gives root on 2/2 nodes",
		"role shop is redundant for 1 user":          "role shop is redundant for 1 user",
	} {
		row := FindingRowCompact(analyze.Finding{Role: "shop-k8s-view", EvidenceSummary: in})
		if row[1] != want {
			t.Errorf("evidence %q: got %q, want %q", in, row[1], want)
		}
	}
}

func TestCompactHidesZeroKindsAndPlainReasons(t *testing.T) {
	grants := []rbac.Grant{{
		User: "bot-ci-runner", Role: "billing-db-ro", ResourceKind: rbac.ResourceDB, ResourceName: "billing-db",
		Via: `role "billing-db-ro": all selector keys matched`,
	}}
	var buf bytes.Buffer
	PrintWhatCanCompact(Options{Writer: &buf, NoColor: true}, GrantQuery{}, "bot-ci-runner", grants, "")
	out := buf.String()
	for _, bad := range []string{"matching:", " 0 ", "apps", "nodes", "1 resources", "1 databases"} {
		if strings.Contains(out, bad) {
			t.Fatalf("unexpected %q in:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, "1 database") || !strings.Contains(out, "(1 resource)") {
		t.Fatalf("missing singular counts:\n%s", out)
	}
}

func TestGrantTreeHostnames(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	grants := []rbac.Grant{{User: "bob", Role: "sre", ResourceKind: rbac.ResourceNode, ResourceName: id}}
	display := func(_, _ string) string { return "node-01.example" }
	for _, full := range []bool{false, true} {
		var buf bytes.Buffer
		PrintGrantTreeDisplay(Options{Writer: &buf, NoColor: true}, grants, "", display, full)
		want := "node/node-01.example\n"
		if full {
			want = "node/node-01.example (" + id + ")\n"
		}
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("full=%v: missing %q in:\n%s", full, want, buf.String())
		}
	}
}

func TestViaReason(t *testing.T) {
	for in, want := range map[string]string{
		`role "shop": all selector keys matched`:                                       "",
		`role "shop": all selector keys matched; via bot impersonation`:                "",
		`role "shop": wildcard selector *:* matches all labels`:                        "*:* wildcard",
		`role "shop": wildcard selector *:* matches all labels; via bot impersonation`: "*:* wildcard",
	} {
		if got := viaReason(in); got != want {
			t.Errorf("viaReason(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFindingRowShowsUnassignedTag(t *testing.T) {
	f := analyze.Finding{
		Severity: analyze.SeverityInfo,
		ID:       analyze.RulePrivEscalation,
		Title:    "Privilege escalation rule",
		Role:     "terraform-provider",
		Tags:     []string{analyze.TagPreset, analyze.TagUnassigned},
	}
	row := FindingRowCompact(f)
	if !strings.Contains(row[0], "[preset]") || !strings.Contains(row[0], "[unassigned]") {
		t.Fatalf("subject tags = %q", row[0])
	}
}

func TestWhoCanMarksOnlyBotPrincipals(t *testing.T) {
	grants := []rbac.Grant{
		{User: "alice", Role: "ssh", ResourceKind: rbac.ResourceNode, ResourceName: "n1",
			Via: `role "ssh": all selector keys matched`},
		{User: "bot-ci", Role: "ssh", ResourceKind: rbac.ResourceNode, ResourceName: "n1",
			Via: `role "ssh": all selector keys matched; via bot impersonation`},
	}
	var buf bytes.Buffer
	PrintWhoCanCompact(Options{Writer: &buf, NoColor: true}, GrantQuery{}, grants, "")
	out := buf.String()
	if strings.Contains(out, "matching: via bot impersonation") {
		t.Fatalf("role matching should not carry bot mark:\n%s", out)
	}
	if !strings.Contains(out, "bot-ci (bot)") {
		t.Fatalf("bot principal should be marked:\n%s", out)
	}
	if strings.Contains(out, "alice (bot)") {
		t.Fatalf("ordinary user must not be marked bot:\n%s", out)
	}
}

func TestFitExamplesLineRespectsWidth(t *testing.T) {
	names := []string{"prod-node-01.example", "prod-node-02.example", "prod-node-03.example", "prod-node-04.example", "prod-node-05.example", "prod-node-06.example"}
	got := fitExamplesLine(Options{NoColor: true}, "  nodes: ", names, 5)
	if displayWidth(got) > fallbackTerminalWidth {
		t.Fatalf("line too wide (%d): %q", displayWidth(got), got)
	}
	if !strings.Contains(got, "more") {
		t.Fatalf("expected +N more, got %q", got)
	}
}
