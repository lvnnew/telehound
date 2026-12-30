package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestWriteHTMLDashboardCompact(t *testing.T) {
	snap, err := snapshot.Load("../../examples/demo.json")
	if err != nil {
		t.Fatal(err)
	}
	eval := &rbac.Evaluator{Snap: snap}
	grants := eval.AccessMatrixDisplay()
	risks := analyze.FindRisks(snap, config.DefaultConfig().Risks, eval)
	orphans := analyze.FindOrphans(snap, eval)
	data := BuildReportData(snap, grants, risks, orphans)
	if data.AccessEdges != len(grants) {
		t.Fatalf("edges %d != grants %d", data.AccessEdges, len(grants))
	}
	var buf bytes.Buffer
	if err := WriteHTML(&buf, data); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	if strings.Count(html, "<tr") > 80 {
		t.Fatalf("dashboard should not server-render the access matrix, got %d <tr", strings.Count(html, "<tr"))
	}
	if !strings.Contains(html, `"grants"`) {
		t.Fatal("expected embedded grant payload")
	}
	if strings.Contains(html, "access-matrix") {
		t.Fatal("legacy access matrix markup still present")
	}
	for _, h := range []string{"Overview", "Risks", "Broadest roles", "Users", "Resources", "Roles", "Orphans"} {
		if !strings.Contains(html, h) {
			t.Fatalf("missing nav %q", h)
		}
	}
	if !strings.Contains(html, "Scanned by") || !strings.Contains(html, "Report by") {
		t.Fatal("header should distinguish scanned-by and report-by versions")
	}
	if !strings.Contains(html, `"reportBy"`) {
		t.Fatal("payload missing reportBy")
	}
	if !strings.Contains(html, "hashchange") || !strings.Contains(html, "#") {
		t.Fatal("expected hash routing hooks in the dashboard script")
	}
	if !strings.Contains(html, "principals") {
		t.Fatal("roles view should count assigned principals")
	}
	if data.ReportVersion == "" {
		t.Fatal("report version empty")
	}
}

func TestTopFixesOneRowPerRule(t *testing.T) {
	snap, err := snapshot.Load("../../examples/demo.json")
	if err != nil {
		t.Fatal(err)
	}
	eval := &rbac.Evaluator{Snap: snap}
	grants := eval.AccessMatrixDisplay()
	risks := analyze.FindRisks(snap, config.DefaultConfig().Risks, eval)
	orphans := analyze.FindOrphans(snap, eval)
	data := BuildReportData(snap, grants, risks, orphans)
	if len(data.TopFixes) == 0 {
		t.Fatal("expected top fixes")
	}
	if len(data.TopFixes) > 5 {
		t.Fatalf("top fixes %d > 5", len(data.TopFixes))
	}
	seen := map[string]struct{}{}
	var prev analyze.Severity
	for i, f := range data.TopFixes {
		if f.Severity == string(analyze.SeverityInfo) {
			t.Fatalf("INFO finding in top fixes: %+v", f)
		}
		if _, ok := seen[f.ID]; ok {
			t.Fatalf("duplicate rule %s in top fixes", f.ID)
		}
		seen[f.ID] = struct{}{}
		sev := analyze.Severity(f.Severity)
		if i > 0 && severityRankForTest(sev) < severityRankForTest(prev) {
			t.Fatalf("top fixes not ordered by severity: %s then %s", prev, sev)
		}
		prev = sev
	}
	multi := false
	for _, f := range data.TopFixes {
		if f.Count > 1 {
			multi = true
			if f.Subject == "" {
				t.Fatalf("multi-finding rule %s missing summary subject", f.ID)
			}
		}
	}
	if !multi {
		t.Log("demo fixture had no multi-finding top rule; grouping still unique by rule")
	}
}

func severityRankForTest(s analyze.Severity) int {
	switch s {
	case analyze.SeverityCritical:
		return 0
	case analyze.SeverityHigh:
		return 1
	case analyze.SeverityMedium:
		return 2
	case analyze.SeverityLow:
		return 3
	default:
		return 4
	}
}

func TestRoleAssignedCountsPrincipalsNotOnlyGrants(t *testing.T) {
	snap, err := snapshot.Load("../../examples/demo.json")
	if err != nil {
		t.Fatal(err)
	}
	eval := &rbac.Evaluator{Snap: snap}
	grants := eval.AccessMatrixDisplay()
	risks := analyze.FindRisks(snap, config.DefaultConfig().Risks, eval)
	orphans := analyze.FindOrphans(snap, eval)
	data := BuildReportData(snap, grants, risks, orphans)
	idx := -1
	for i, name := range data.RoleNames {
		if name == "unused-role" {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatal("unused-role missing from report roles")
	}
	if data.RoleAssigned[idx] < 1 {
		t.Fatalf("unused-role assigned principals = %d, want at least 1", data.RoleAssigned[idx])
	}
	grantUsers := map[int]struct{}{}
	roleID := idx
	for _, g := range data.Grants {
		if g[1] == roleID {
			grantUsers[g[0]] = struct{}{}
		}
	}
	if len(grantUsers) != 0 {
		t.Fatalf("unused-role unexpectedly has %d grant users", len(grantUsers))
	}
}

func TestWriteHTMLScaleSize(t *testing.T) {
	snap, err := snapshot.Load("../../examples/scale.json")
	if err != nil {
		t.Fatal(err)
	}
	eval := &rbac.Evaluator{Snap: snap}
	grants := eval.AccessMatrixDisplay()
	if len(grants) < 3000 {
		t.Fatalf("scale fixture too small: %d edges", len(grants))
	}
	risks := analyze.FindRisks(snap, config.DefaultConfig().Risks, eval)
	orphans := analyze.FindOrphans(snap, eval)
	data := BuildReportData(snap, grants, risks, orphans)
	var buf bytes.Buffer
	if err := WriteHTML(&buf, data); err != nil {
		t.Fatal(err)
	}
	if buf.Len() > 900_000 {
		t.Fatalf("scale HTML is %d bytes, want a few hundred KB", buf.Len())
	}
	html := buf.String()
	if strings.Count(html, "<tr") > 20 {
		t.Fatalf("scale report still has server-rendered rows: %d", strings.Count(html, "<tr"))
	}
	// Hostnames, not raw node UUIDs, in the resource name table.
	uuidLike := 0
	for i, kind := range data.ResKind {
		if kind == "node" && data.ResID[i] != "" && data.ResName[i] == data.ResID[i] {
			uuidLike++
		}
	}
	if uuidLike > 0 {
		t.Fatalf("%d nodes still display UUID as the primary name", uuidLike)
	}
	for _, f := range data.Risks {
		if strings.Contains(f.Evidence, "00000000-") {
			t.Fatalf("risk evidence still uses node UUID: %s", f.Evidence)
		}
	}
}

func TestHTMLReportIncludesBotImpersonationGrants(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{ClusterName: "demo", ToolVersion: "0.2.2"},
		Roles: []snapshot.Role{{
			Name: "billing-db-ro",
			Allow: snapshot.RoleConditions{
				DatabaseLabels: map[string][]string{"name": {"billing-db"}},
				DatabaseUsers:  []string{"readonly"},
			},
		}},
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"billing-db-ro"}},
		},
		Databases: []snapshot.Resource{
			{Kind: "db", Name: "billing-db", Labels: map[string]string{"name": "billing-db"}},
		},
		Bots: []snapshot.Bot{
			{Name: "ci", UserName: "bot-ci", Roles: []string{"billing-db-ro"}},
		},
	}
	eval := &rbac.Evaluator{Snap: snap}
	grants := eval.AccessMatrixDisplay()
	data := BuildReportData(snap, grants, nil, nil)
	var botIdx = -1
	for i, name := range data.UserNames {
		if name == "bot-ci" {
			botIdx = i
			break
		}
	}
	if botIdx < 0 {
		t.Fatalf("bot principal missing from userNames: %v", data.UserNames)
	}
	if botIdx >= len(data.UserIsBot) || !data.UserIsBot[botIdx] {
		t.Fatal("bot principal should be flagged userIsBot")
	}
	var saw bool
	for _, g := range data.Grants {
		if g[0] == botIdx {
			saw = true
			if !strings.Contains(data.AccessDict[g[3]], "via bot impersonation") {
				t.Fatalf("grant access missing impersonation mark: %q", data.AccessDict[g[3]])
			}
		}
	}
	if !saw {
		t.Fatal("expected bot grants in HTML payload")
	}
}
