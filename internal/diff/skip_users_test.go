package diff

import (
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestUsersUnchangedAccessInputsIdentical(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{ClusterName: "lab", CapturedAt: time.Now().UTC(), ToolVersion: "test"},
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"access"}, Traits: map[string][]string{"email": {"a@x"}}},
			{Name: "bob", Roles: []string{"access"}},
		},
		Roles: []snapshot.Role{
			{Name: "access", Allow: snapshot.RoleConditions{
				Logins: []string{"ubuntu"}, NodeLabels: map[string][]string{"*": {"*"}},
			}},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Hostname: "n1.host", Labels: map[string]string{"env": "lab"}},
		},
	}
	other := cloneSnap(snap)
	other.Meta.CapturedAt = snap.Meta.CapturedAt.Add(time.Hour)
	skip := usersUnchangedAccessInputs(snap, other)
	if len(skip) != 2 {
		t.Fatalf("skip=%v want both users", skip)
	}
	if !allUsersSkipped(snap, skip) {
		t.Fatal("expected allUsersSkipped")
	}
	edges := buildEdges(snap, nil, nil, skip)
	if len(edges) != 0 {
		t.Fatalf("identical skip must not build edges, got %d", len(edges))
	}
}

func TestCompareIdenticalSkipsAccessWork(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Meta:    snapshot.Meta{ClusterName: "lab", CapturedAt: time.Now().UTC(), ToolVersion: "test"},
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"access"}},
		},
		Roles: []snapshot.Role{
			{Name: "access", Allow: snapshot.RoleConditions{
				Logins: []string{"ubuntu"}, NodeLabels: map[string][]string{"*": {"*"}},
			}},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Hostname: "n1", Labels: map[string]string{"env": "lab"}},
		},
	}
	other := cloneSnap(snap)
	other.Meta.CapturedAt = snap.Meta.CapturedAt.Add(time.Minute)
	res, err := Compare(snap, other, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.HasChange {
		t.Fatalf("identical inventory must be quiet: %v", titles(res))
	}
}

func cloneSnap(s *snapshot.Snapshot) *snapshot.Snapshot {
	out := *s
	out.Users = append([]snapshot.User(nil), s.Users...)
	out.Roles = append([]snapshot.Role(nil), s.Roles...)
	out.Nodes = append([]snapshot.Resource(nil), s.Nodes...)
	return &out
}
