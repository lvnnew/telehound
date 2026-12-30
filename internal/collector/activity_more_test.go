package collector

import (
	"testing"
	"time"

	"github.com/gravitational/teleport/api/types/events"
)

func TestEventSuccessfulCodes(t *testing.T) {
	if eventSuccessful(&events.SessionStart{}) != true {
		t.Fatal("session.start without failure code should pass")
	}
	fail := &events.SessionStart{}
	fail.Code = "T2000E"
	if eventSuccessful(fail) {
		t.Fatal("…E code must fail")
	}
	execBadExit := &events.Exec{CommandMetadata: events.CommandMetadata{ExitCode: "1"}}
	if !eventSuccessful(execBadExit) {
		t.Fatal("nonzero exit must still count as usage")
	}
	execFailCode := &events.Exec{}
	execFailCode.Code = "T3000E"
	if eventSuccessful(execFailCode) {
		t.Fatal("exec with …E code must fail")
	}
	sftpErr := &events.SFTP{Error: "permission denied"}
	if !eventSuccessful(sftpErr) {
		t.Fatal("sftp Error field alone must still count as usage")
	}
	sftpFail := &events.SFTP{}
	sftpFail.Code = "T3000F"
	if eventSuccessful(sftpFail) {
		t.Fatal("sftp …F code must fail")
	}
	dbOK := &events.DatabaseSessionStart{Status: events.Status{Success: true}}
	dbBad := &events.DatabaseSessionStart{Status: events.Status{Success: false}}
	if !eventSuccessful(dbOK) || eventSuccessful(dbBad) {
		t.Fatal("db session Status.Success")
	}
	kube404 := &events.KubeRequest{ResponseCode: 404}
	if !eventSuccessful(kube404) {
		t.Fatal("kube 404 must count as usage")
	}
	kube403 := &events.KubeRequest{ResponseCode: 403}
	if eventSuccessful(kube403) {
		t.Fatal("kube 403 must not count")
	}
	portOK := &events.PortForward{Status: events.Status{Success: true}}
	if !eventSuccessful(portOK) {
		t.Fatal("port forward success")
	}
}

func TestExtractActivityDBServiceOnly(t *testing.T) {
	ev := &events.DatabaseSessionStart{}
	ev.Time = time.Now()
	ev.User = "alice"
	ev.DatabaseService = "prod-pg"
	ev.DatabaseName = "appdb" // must NOT be used as resource name
	ev.DatabaseUser = "alice"
	user, login, kind, name, _ := extractActivity(ev)
	if user != "alice" || kind != "db" || name != "prod-pg" || login != "alice" {
		t.Fatalf("expected db service name, got user=%s kind=%s name=%s login=%s", user, kind, name, login)
	}
	ev2 := &events.DatabaseSessionStart{}
	ev2.User = "alice"
	ev2.DatabaseName = "only-name"
	ev2.DatabaseUser = "alice"
	_, _, kind, name, _ = extractActivity(ev2)
	if kind != "" || name != "" {
		t.Fatalf("without db_service must not fall back to db_name, got kind=%s name=%s", kind, name)
	}
}

func TestExtractActivityNoKubeGroups(t *testing.T) {
	ev := &events.KubeRequest{}
	ev.User = "bob"
	ev.KubernetesCluster = "prod"
	ev.KubernetesGroups = []string{"system:masters"}
	ev.ResponseCode = 200
	user, _, kind, name, _ := extractActivity(ev)
	if user != "bob" || kind != "kube_cluster" || name != "prod" {
		t.Fatalf("unexpected extract: %s %s %s", user, kind, name)
	}
	agg := newActivityAggregator()
	ev.Time = time.Now()
	agg.ingest(ev)
	act := agg.build("30d", 30, time.Now().Add(-time.Hour), time.Now(), time.Now(), time.Now().Add(-time.Hour), 1, 100, false, "")
	if len(act.Resources) != 1 {
		t.Fatalf("resources: %+v", act.Resources)
	}
	if len(act.Resources[0].Groups) != 0 {
		t.Fatalf("kube groups must not be stored: %+v", act.Resources[0].Groups)
	}
}

func TestExtractActivityPortForward(t *testing.T) {
	ev := &events.PortForward{}
	ev.Time = time.Now()
	ev.User = "alice"
	ev.Login = "ubuntu"
	ev.Success = true
	user, login, kind, name, _ := extractActivity(ev)
	if user != "alice" || login != "ubuntu" {
		t.Fatalf("port user/login: %s %s", user, login)
	}
	if kind != "" || name != "" {
		t.Fatalf("port without server metadata must not invent a node: kind=%s name=%s", kind, name)
	}
	agg := newActivityAggregator()
	agg.ingest(ev)
	act := agg.build("30d", 30, time.Now().Add(-time.Hour), time.Now(), time.Now(), time.Now().Add(-time.Hour), 1, 100, false, "")
	if len(act.Users) != 1 || act.Users[0].User != "alice" {
		t.Fatalf("port must count as user activity: %+v", act.Users)
	}
}

func TestCodeFailed(t *testing.T) {
	if codeFailed("T1000I") || codeFailed("") {
		t.Fatal("info/empty should pass")
	}
	if !codeFailed("T1000E") || !codeFailed("T1000F") {
		t.Fatal("E/F should fail")
	}
}

func TestEventsReachNearFrom(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !eventsReachNearFrom(from.Add(12*time.Hour), from) {
		t.Fatal("within 24h slack should reach")
	}
	if eventsReachNearFrom(from.Add(48*time.Hour), from) {
		t.Fatal("far from window start should not skip probe")
	}
	if eventsReachNearFrom(time.Time{}, from) {
		t.Fatal("zero oldest must not skip")
	}
}

func TestSplitTimeBudget(t *testing.T) {
	c, k := splitTimeBudget(2 * time.Minute)
	if c+k != 2*time.Minute {
		t.Fatalf("shares must sum to total: %v+%v", c, k)
	}
	if c < 15*time.Second || k < 15*time.Second {
		t.Fatalf("shares too small: core=%v kube=%v", c, k)
	}
}
