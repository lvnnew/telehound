package collector

import (
	"testing"
	"time"

	"github.com/gravitational/teleport/api/types/events"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestEventSuccessfulFilters(t *testing.T) {
	okLogin := &events.UserLogin{Status: events.Status{Success: true}}
	badLogin := &events.UserLogin{Status: events.Status{Success: false}}
	if !eventSuccessful(okLogin) || eventSuccessful(badLogin) {
		t.Fatal("user.login success filter")
	}
	okKube := &events.KubeRequest{ResponseCode: 200}
	badKube := &events.KubeRequest{ResponseCode: 403}
	if !eventSuccessful(okKube) || eventSuccessful(badKube) {
		t.Fatal("kube.request status filter")
	}
	okDesk := &events.WindowsDesktopSessionStart{Status: events.Status{Success: true}}
	badDesk := &events.WindowsDesktopSessionStart{Status: events.Status{Success: false}}
	if !eventSuccessful(okDesk) || eventSuccessful(badDesk) {
		t.Fatal("windows desktop success filter")
	}
}

func TestPrincipalBotAttribution(t *testing.T) {
	if got := principalFromUser(events.UserMetadata{User: "alice", BotName: "ci"}); got != "bot-ci" {
		t.Fatalf("BotName → bot-ci, got %q", got)
	}
	if got := principalFromUser(events.UserMetadata{User: "bot-deploy", BotName: "deploy"}); got != "bot-deploy" {
		t.Fatalf("bot user preserved: %q", got)
	}
	if got := principalFromUser(events.UserMetadata{User: "alice", Impersonator: "bot-ci"}); got != "bot-ci" {
		t.Fatalf("impersonator bot: %q", got)
	}
	if got := principalFromUser(events.UserMetadata{User: "alice"}); got != "alice" {
		t.Fatalf("plain user: %q", got)
	}
}

func TestAggregatorNodeHostname(t *testing.T) {
	agg := newActivityAggregator()
	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ev := &events.SessionStart{}
	ev.Time = ts
	ev.User = "alice"
	ev.Login = "ubuntu"
	ev.ServerID = "uuid-1"
	ev.ServerHostname = "prod-db-01"
	agg.ingest(ev)
	act := agg.build("30d", 30, ts.Add(-30*24*time.Hour), ts, ts, ts.Add(-30*24*time.Hour), 1, 1000, false, "")
	if len(act.Resources) != 1 {
		t.Fatalf("resources: %+v", act.Resources)
	}
	r := act.Resources[0]
	if r.Name != "uuid-1" || r.Hostname != "prod-db-01" || r.Kind != "node" {
		t.Fatalf("unexpected resource: %+v", r)
	}
	idx := snapshot.IndexActivity(act)
	if _, ok := idx.LastSeenFor("alice", "node", "uuid-1", "prod-db-01"); !ok {
		t.Fatal("lookup by id failed")
	}
	if _, ok := idx.LastSeenFor("alice", "node", "other-id", "prod-db-01"); !ok {
		t.Fatal("hostname fallback failed")
	}
}
