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
	execBad := &events.Exec{CommandMetadata: events.CommandMetadata{ExitCode: "1"}}
	if eventSuccessful(execBad) {
		t.Fatal("nonzero exit must fail")
	}
	execOK := &events.Exec{CommandMetadata: events.CommandMetadata{ExitCode: "0"}}
	if !eventSuccessful(execOK) {
		t.Fatal("exit 0 should pass")
	}
	sftpBad := &events.SFTP{Error: "permission denied"}
	if eventSuccessful(sftpBad) {
		t.Fatal("sftp error must fail")
	}
	dbOK := &events.DatabaseSessionStart{Status: events.Status{Success: true}}
	dbBad := &events.DatabaseSessionStart{Status: events.Status{Success: false}}
	if !eventSuccessful(dbOK) || eventSuccessful(dbBad) {
		t.Fatal("db session Status.Success")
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

func TestCodeFailed(t *testing.T) {
	if codeFailed("T1000I") || codeFailed("") {
		t.Fatal("info/empty should pass")
	}
	if !codeFailed("T1000E") || !codeFailed("T1000F") {
		t.Fatal("E/F should fail")
	}
}
