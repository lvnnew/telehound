package cli

import (
	"testing"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestRelevantGrantWarningsWhatCanScoped(t *testing.T) {
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{
			{Name: "moe", Roles: []string{"role-rv-expr-allow-uneval"}},
			{Name: "other", Roles: []string{"role-other-bad"}},
		},
		Warnings: []string{
			`ALLOW node_labels_expression on role "role-rv-expr-allow-uneval" could not be evaluated (unsupported function: unknown_fn); skipping grants for this kind`,
			`ALLOW node_labels_expression on role "role-other-bad" could not be evaluated (unsupported function: equals); skipping grants for this kind`,
			`DENY node_labels_expression on role "role-rv-expr-deny-uneval" could not be evaluated (x); access marked uncertain`,
		},
	}
	got := relevantGrantWarnings(snap, nil, "moe", false, "")
	if len(got) != 1 || got[0] != snap.Warnings[0] {
		t.Fatalf("what-can warnings = %v", got)
	}
}

func TestRelevantGrantWarningsWhoCanKind(t *testing.T) {
	snap := &snapshot.Snapshot{
		Users: []snapshot.User{
			{Name: "moe", Roles: []string{"role-rv-expr-allow-uneval"}},
		},
		Warnings: []string{
			`ALLOW node_labels_expression on role "role-rv-expr-allow-uneval" could not be evaluated (unsupported function: unknown_fn); skipping grants for this kind`,
			`ALLOW app_labels_expression on role "role-rv-expr-allow-uneval" could not be evaluated (unsupported function: unknown_fn); skipping grants for this kind`,
		},
	}
	got := relevantGrantWarnings(snap, nil, "", true, "node")
	if len(got) != 1 {
		t.Fatalf("who-can node warnings = %v", got)
	}
}
