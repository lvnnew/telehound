package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lvnnew/telehound/internal/rbac"
)

func TestWhatCanSplitsUncertainFromEffective(t *testing.T) {
	grants := []rbac.Grant{
		{User: "lea", Role: "access", ResourceKind: rbac.ResourceNode, ResourceName: "n1", Logins: []string{"ubuntu"}},
		{User: "lea", Role: "bad-deny", ResourceKind: rbac.ResourceNode, ResourceName: "n2", Logins: []string{"ubuntu"},
			Denied: true, Uncertain: true, DenyReason: "unevaluable deny expression"},
	}
	var buf bytes.Buffer
	PrintWhatCanCompact(Options{Writer: &buf, NoColor: true}, GrantQuery{}, "lea", grants, "What lea can access")
	out := buf.String()
	if !strings.Contains(out, "Effective access") {
		t.Fatalf("missing Effective access:\n%s", out)
	}
	if !strings.Contains(out, "Uncertain access [uncertain]") {
		t.Fatalf("missing Uncertain access section:\n%s", out)
	}
	if strings.Contains(out, "fail-closed") || strings.Contains(out, "treating as deny") {
		t.Fatalf("must not use fail-closed wording:\n%s", out)
	}
	effIdx := strings.Index(out, "Effective access")
	uncIdx := strings.Index(out, "Uncertain access")
	if effIdx < 0 || uncIdx < 0 || uncIdx < effIdx {
		t.Fatalf("ordering:\n%s", out)
	}
	// Confirmed block before uncertain should mention 1 node, not both.
	confirmedBlock := out[effIdx:uncIdx]
	if strings.Contains(confirmedBlock, "2 nodes") {
		t.Fatalf("confirmed must not count uncertain grants:\n%s", confirmedBlock)
	}
}

func TestWhoCanMarksUncertainUsers(t *testing.T) {
	grants := []rbac.Grant{
		{User: "lea", Role: "bad-deny", ResourceKind: rbac.ResourceNode, ResourceName: "n1", Logins: []string{"ubuntu"},
			Denied: true, Uncertain: true},
	}
	var buf bytes.Buffer
	PrintWhoCanCompact(Options{Writer: &buf, NoColor: true}, GrantQuery{}, grants, "Who can")
	out := buf.String()
	if !strings.Contains(out, "Uncertain access [uncertain]") {
		t.Fatalf("missing uncertain summary:\n%s", out)
	}
	if !strings.Contains(out, "lea [uncertain]") && !strings.Contains(out, "[uncertain]") {
		t.Fatalf("expected [uncertain] mark:\n%s", out)
	}
}
