//go:build ignore

package main

import (
  "encoding/json"
  "fmt"
  "os"
  "time"
  "github.com/lvnnew/telehound/internal/snapshot"
)

func main() {
  const users, nodes = 500, 2000
  snap := &snapshot.Snapshot{
    Version: snapshot.SchemaVersion,
    Meta: snapshot.Meta{ClusterName: "scale500", ToolVersion: "dev", CapturedAt: time.Now().UTC()},
    Roles: []snapshot.Role{
      {Name: "role-sre-wild", Allow: snapshot.RoleConditions{
        Logins: []string{"root", "ubuntu"}, NodeLabels: map[string][]string{"*": {"*"}},
        KubernetesLabels: map[string][]string{"*": {"*"}}, KubernetesGroups: []string{"system:masters"},
        DatabaseLabels: map[string][]string{"*": {"*"}}, DatabaseUsers: []string{"*"},
      }},
      {Name: "role-access", Allow: snapshot.RoleConditions{
        Logins: []string{"ubuntu"}, NodeLabels: map[string][]string{"env": {"prod", "lab"}},
      }},
    },
  }
  for i := 0; i < users; i++ {
    snap.Users = append(snap.Users, snapshot.User{
      Name: fmt.Sprintf("user-%03d", i), Roles: []string{"role-sre-wild", "role-access"},
    })
  }
  // match QA naming user-010
  snap.Users[10].Name = "user-010"
  for i := 0; i < nodes; i++ {
    snap.Nodes = append(snap.Nodes, snapshot.Resource{
      Kind: "node", Name: fmt.Sprintf("node-%04d", i+1),
      Hostname: fmt.Sprintf("node-%04d.aurora", i+1),
      Labels: map[string]string{"env": "prod"},
    })
  }
  for i := 0; i < 50; i++ {
    snap.Apps = append(snap.Apps, snapshot.Resource{Kind: "app", Name: fmt.Sprintf("app-%d", i), Labels: map[string]string{"env": "prod"}})
  }
  enc := json.NewEncoder(os.Stdout)
  if err := enc.Encode(snap); err != nil { panic(err) }
}
