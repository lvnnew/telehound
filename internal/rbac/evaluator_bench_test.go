package rbac

import (
	"fmt"
	"testing"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func benchSnapshot(users, nodes int) *snapshot.Snapshot {
	snap := &snapshot.Snapshot{
		Users: make([]snapshot.User, 0, users),
		Roles: []snapshot.Role{
			{
				Name: "access",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"ubuntu", "{{internal.logins}}"},
					NodeLabels: map[string][]string{"env": {"prod", "lab"}},
				},
			},
			{
				Name: "deny-root",
				Deny: snapshot.RoleConditions{
					Logins: []string{"root"},
				},
			},
			{
				Name: "lab-expr",
				Allow: snapshot.RoleConditions{
					Logins:               []string{"ubuntu"},
					NodeLabelsExpression: `labels["env"] == "lab"`,
				},
			},
		},
		Nodes: make([]snapshot.Resource, 0, nodes),
	}
	for i := 0; i < users; i++ {
		roles := []string{"access", "deny-root"}
		if i%10 == 0 {
			roles = append(roles, "lab-expr")
		}
		snap.Users = append(snap.Users, snapshot.User{
			Name:  fmt.Sprintf("user-%04d", i),
			Roles: roles,
			Traits: map[string][]string{
				"logins": {"ubuntu", "deploy"},
			},
		})
	}
	for i := 0; i < nodes; i++ {
		env := "prod"
		if i%5 == 0 {
			env = "lab"
		}
		snap.Nodes = append(snap.Nodes, snapshot.Resource{
			Kind:     "node",
			Name:     fmt.Sprintf("node-%04d", i),
			Hostname: fmt.Sprintf("host-%04d", i),
			Labels:   map[string]string{"env": env},
		})
	}
	return snap
}

func BenchmarkAccessMatrix_500x2000(b *testing.B) {
	snap := benchSnapshot(500, 2000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev := &Evaluator{Snap: snap}
		grants := ev.AccessMatrix()
		if len(grants) == 0 {
			b.Fatal("expected grants")
		}
	}
}

func BenchmarkAccessMatrix_50x200(b *testing.B) {
	snap := benchSnapshot(50, 200)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev := &Evaluator{Snap: snap}
		_ = ev.AccessMatrix()
	}
}
