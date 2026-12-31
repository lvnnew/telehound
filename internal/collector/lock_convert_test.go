package collector

import (
	"testing"
	"time"

	"github.com/gravitational/teleport/api/types"
)

func TestConvertLockCopiesTargetsAndExpiry(t *testing.T) {
	t.Parallel()
	exp := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	in, err := types.NewLock("hold-priya", types.LockSpecV2{
		Target: types.LockTarget{
			User:           "priya-natarajan",
			Role:           "ops-reader",
			Login:          "deploy",
			Node:           "harbor-node-7",
			MFADevice:      "mfa-priya",
			WindowsDesktop: "desk-harbor",
			AccessRequest:  "req-42",
			Device:         "dev-9",
			ServerID:       "harbor-node-7",
		},
		Message: "rotate credentials",
		Expires: &exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := convertLock(in)
	if got.Name != "hold-priya" {
		t.Fatalf("name=%q", got.Name)
	}
	if got.Message != "rotate credentials" {
		t.Fatalf("message=%q", got.Message)
	}
	if got.Expires == nil || !got.Expires.Equal(exp) {
		t.Fatalf("expires=%v", got.Expires)
	}
	tg := got.Targets
	if tg.User != "priya-natarajan" || tg.Role != "ops-reader" || tg.Login != "deploy" {
		t.Fatalf("principal targets: %+v", tg)
	}
	if tg.Node != "harbor-node-7" || tg.ServerID != "harbor-node-7" || tg.WindowsDesktop != "desk-harbor" {
		t.Fatalf("resource targets: %+v", tg)
	}
	if tg.MFADevice != "mfa-priya" || tg.AccessRequest != "req-42" || tg.Device != "dev-9" {
		t.Fatalf("other targets: %+v", tg)
	}
}

func TestCollectStepResourceLock(t *testing.T) {
	t.Parallel()
	if got := collectStepResource("locks"); got != "lock" {
		t.Fatalf("resource=%q", got)
	}
}
