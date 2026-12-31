package diff

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestHumanizeCauseAndKind(t *testing.T) {
	if HumanizeCause(CauseRoleAssigned) != "Role assigned" {
		t.Fatalf("cause: %q", HumanizeCause(CauseRoleAssigned))
	}
	if HumanizeKind(KindRoleAdded) != "Role added" {
		t.Fatalf("kind: %q", HumanizeKind(KindRoleAdded))
	}
	if strings.Contains(HumanizeCause(CauseRoleAssigned), "_") {
		t.Fatal("humanized cause must not contain underscores")
	}
}

func TestBotNonPrivilegedRoleCountsAccessGained(t *testing.T) {
	old := baseSnap()
	old.Bots = []snapshot.Bot{{Name: "ci", Roles: []string{}}}
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	newSnap.Bots = []snapshot.Bot{{Name: "ci", Roles: []string{"developer"}}}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.AccessGained < 1 {
		t.Fatalf("ordinary bot role assign must count as access gained: summary=%+v changes=%v", res.Summary, titles(res))
	}
	found := false
	for _, c := range res.Changes {
		if c.Kind == KindAccessGained && !c.Privileged && c.Role == "developer" {
			found = true
		}
		if c.Kind == KindBotChanged && strings.Contains(c.Title, "developer") {
			t.Fatalf("bot_changed should fold into access gain: %s", c.Title)
		}
	}
	if !found {
		t.Fatalf("missing access_gained for developer on bot: %v", titles(res))
	}
}

func TestEditorAssignNotLabeledAdminRules(t *testing.T) {
	old := baseSnap()
	newSnap := baseSnap()
	newSnap.Meta.CapturedAt = old.Meta.CapturedAt.Add(time.Hour)
	editor := snapshot.Role{
		Name: "editor",
		Allow: snapshot.RoleConditions{
			Rules: []snapshot.Rule{
				{Resources: []string{"*"}, Verbs: []string{"read", "list"}},
			},
		},
	}
	old.Roles = append(old.Roles, editor)
	newSnap.Roles = append(newSnap.Roles, editor)
	for i := range newSnap.Users {
		if newSnap.Users[i].Name == "alice" {
			newSnap.Users[i].Roles = append(newSnap.Users[i].Roles, "editor")
		}
	}
	res, err := Compare(old, newSnap, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Changes {
		if c.Role == "editor" && strings.Contains(strings.ToLower(c.Title), "admin rules") {
			t.Fatalf("read-only editor must not be labeled admin rules: %s", c.Title)
		}
	}
}

func TestWriteHTMLHumanizesCauseAndOmitsZeroSummaryCards(t *testing.T) {
	res := Result{
		Cluster:   "c",
		HasChange: true,
		Summary:   Summary{Total: 1, AccessGained: 1},
		Changes: []Change{{
			Kind:  KindAccessGained,
			Cause: CauseRoleAssigned,
			Title: "role dev assigned to alice",
		}},
	}
	var buf bytes.Buffer
	if err := WriteHTML(&buf, res, Options{}); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	if strings.Contains(html, "role_assigned") {
		t.Fatal("HTML must not expose raw cause codes in payload")
	}
	if !strings.Contains(html, "Role assigned") {
		t.Fatal("expected humanized cause in payload")
	}
	if strings.Contains(html, `<div class="n">0</div>`) {
		t.Fatal("HTML must not render zero summary counters")
	}
}
