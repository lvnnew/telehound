package collector

import (
	"testing"
	"time"

	headerv1 "github.com/gravitational/teleport/api/gen/proto/go/teleport/header/v1"
	machineidv1 "github.com/gravitational/teleport/api/gen/proto/go/teleport/machineid/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestConvertBotUsesUserNameNotStatus(t *testing.T) {
	t.Parallel()
	exp := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	in := &machineidv1.Bot{
		Metadata: &headerv1.Metadata{
			Name:    "ci",
			Expires: timestamppb.New(exp),
		},
		Spec: &machineidv1.BotSpec{Roles: []string{"access", "editor"}},
		Status: &machineidv1.BotStatus{
			UserName: "bot-ci",
			RoleName: "bot-ci",
		},
	}
	got := convertBot(in)
	if got.Name != "ci" {
		t.Fatalf("name=%q", got.Name)
	}
	if got.UserName != "bot-ci" {
		t.Fatalf("UserName=%q", got.UserName)
	}
	if got.Status != "" {
		t.Fatalf("Status must stay empty for live API bots, got %q", got.Status)
	}
	if got.Expires == nil || !got.Expires.Equal(exp) {
		t.Fatalf("expires=%v", got.Expires)
	}
	if len(got.Roles) != 2 || got.Roles[0] != "access" {
		t.Fatalf("roles=%v", got.Roles)
	}
}
