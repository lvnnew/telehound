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
