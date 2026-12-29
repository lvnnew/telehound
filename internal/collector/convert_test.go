package collector

import (
	"testing"

	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/api/utils"
)

func TestLabelsToSnapshot(t *testing.T) {
	t.Parallel()
	got := labelsToSnapshot(types.Labels{
		"env":     utils.Strings{"prod", "staging"},
		"tier":    utils.Strings{"app"},
		"empty":   utils.Strings{},
	})
	if len(got["env"]) != 2 || got["env"][0] != "prod" {
		t.Fatalf("env: %#v", got["env"])
	}
	if got["tier"][0] != "app" {
		t.Fatalf("tier: %#v", got["tier"])
	}
	if labelsToSnapshot(nil) != nil {
		t.Fatal("nil input should yield nil map")
	}
}