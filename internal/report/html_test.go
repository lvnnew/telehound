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
	grants := eval.AccessMatrix()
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
}

func TestWriteHTMLScaleSize(t *testing.T) {
	snap, err := snapshot.Load("../../examples/scale.json")
	if err != nil {
		t.Fatal(err)
	}
	eval := &rbac.Evaluator{Snap: snap}
	grants := eval.AccessMatrix()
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
