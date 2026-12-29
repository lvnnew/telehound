package rbac

import (
	"errors"
	"testing"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestExpandLiteral(t *testing.T) {
	got, err := Expand("ubuntu", nil)
	if err != nil || len(got) != 1 || got[0] != "ubuntu" {
		t.Fatalf("got %v, err %v", got, err)
	}
}

func TestExpandInternalLogins(t *testing.T) {
	traits := map[string][]string{"logins": {"root", "ubuntu"}}
	got, err := Expand("{{internal.logins}}", traits)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 expansions, got %v", got)
	}
}

func TestExpandExternalTrait(t *testing.T) {
	traits := map[string][]string{"email": {"alice@example.com"}}
	got, err := Expand("user-{{external.email}}", traits)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "user-alice@example.com" {
		t.Fatalf("got %v", got)
	}
}

func TestExpandEmailLocal(t *testing.T) {
	traits := map[string][]string{"email": {"bob@corp.io"}}
	got, err := Expand("{{email.local(external.email)}}", traits)
	if err != nil || got[0] != "bob" {
		t.Fatalf("got %v, err %v", got, err)
	}
}

func TestExpandMissingTrait(t *testing.T) {
	_, err := Expand("{{external.missing}}", map[string][]string{})
	if !errors.Is(err, ErrTraitNotFound) {
		t.Fatalf("want ErrTraitNotFound, got %v", err)
	}
}

func TestExpandRegexpReplace(t *testing.T) {
	traits := map[string][]string{"foo": {"prod-eu-1"}}
	got, err := Expand(`{{regexp.replace(external.foo, "prod-", "")}}`, traits)
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != "eu-1" {
		t.Fatalf("got %v", got)
	}
}

func TestExpandCartesian(t *testing.T) {
	traits := map[string][]string{
		"logins": {"a", "b"},
		"teams":  {"x"},
	}
	got, err := Expand("{{internal.logins}}-{{external.teams}}", traits)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2, got %v", got)
	}
}

func TestApplyTraitsToRole(t *testing.T) {
	role := snapshot.Role{
		Name: "dev",
		Allow: snapshot.RoleConditions{
			Logins:       []string{"{{internal.logins}}"},
			NodeLabels:   map[string][]string{"owner": {"{{external.team}}"}},
			KubernetesGroups: []string{"system:masters"},
		},
	}
	traits := map[string][]string{
		"logins": []string{"ubuntu"},
		"team":   []string{"eng"},
	}
	out := ApplyTraitsToRole(role, traits)
	if len(out.Allow.Logins) != 1 || out.Allow.Logins[0] != "ubuntu" {
		t.Fatalf("logins %v", out.Allow.Logins)
	}
	if out.Allow.NodeLabels["owner"][0] != "eng" {
		t.Fatalf("labels %v", out.Allow.NodeLabels)
	}
	if out.Allow.KubernetesGroups[0] != "system:masters" {
		t.Fatalf("kube groups %v", out.Allow.KubernetesGroups)
	}
}