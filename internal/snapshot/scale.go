package snapshot

import (
	"fmt"
	"time"
)

// ScaleCluster builds a large synthetic snapshot (~50 nodes with UUID names
// and hostnames, ~300 apps, preset access plus narrow roles) for scale tests.
func ScaleCluster() *Snapshot {
	const (
		nNodes = 50
		nApps  = 300
		nUsers = 40
	)
	snap := &Snapshot{
		Version: SchemaVersion,
		Meta: Meta{
			ClusterName:     "scale.example",
			ProxyAddr:       "teleport.scale.example:443",
			TeleportVersion: "16.4.0",
			CapturedAt:      time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC),
			ToolVersion:     "telehound-dev",
		},
	}

	snap.Roles = []Role{
		{
			Name: "access", Version: "v7",
			Allow: RoleConditions{
				Logins:               []string{"{{internal.logins}}"},
				NodeLabels:           map[string][]string{"*": {"*"}},
				AppLabels:            map[string][]string{"*": {"*"}},
				KubernetesLabels:     map[string][]string{"*": {"*"}},
				KubernetesGroups:     []string{"admins"},
				DatabaseLabels:       map[string][]string{"*": {"*"}},
				DatabaseUsers:        []string{"{{internal.db_users}}"},
				WindowsDesktopLabels: map[string][]string{"*": {"*"}},
			},
		},
		{
			Name: "db-prod-rw", Version: "v7",
			Allow: RoleConditions{
				DatabaseLabels: map[string][]string{"env": {"prod"}, "engine": {"postgres"}},
				DatabaseUsers:  []string{"app"},
				DatabaseNames:  []string{"app"},
			},
		},
		{
			Name: "billing-db-ro", Version: "v7",
			Allow: RoleConditions{
				DatabaseLabels: map[string][]string{"name": {"billing-db"}},
				DatabaseUsers:  []string{"readonly"},
			},
		},
		{
			Name: "shop-k8s-view", Version: "v7",
			Allow: RoleConditions{
				KubernetesLabels: map[string][]string{"app": {"shop"}},
				KubernetesGroups: []string{"view"},
			},
		},
		{
			Name: "ssh-prod-web", Version: "v7",
			Allow: RoleConditions{
				Logins:     []string{"ubuntu"},
				NodeLabels: map[string][]string{"tier": {"web"}},
			},
		},
		{
			Name: "editor", Version: "v7",
			Allow: RoleConditions{
				Rules: []Rule{{Resources: []string{"role"}, Verbs: []string{"create", "update", "delete", "read"}}},
			},
		},
	}

	for i := 1; i <= nNodes; i++ {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
		host := fmt.Sprintf("prod-node-%02d.example", i)
		tier := "web"
		if i%5 == 0 {
			tier = "db"
		}
		snap.Nodes = append(snap.Nodes, Resource{
			Kind: "node", Name: id, Hostname: host,
			Labels: map[string]string{"env": "prod", "tier": tier},
		})
	}
	for i := 1; i <= 4; i++ {
		app := "other"
		if i == 1 {
			app = "shop"
		}
		snap.KubeClusters = append(snap.KubeClusters, Resource{
			Kind: "kube_cluster", Name: fmt.Sprintf("kube-%d", i),
			Labels: map[string]string{"env": "prod", "app": app},
		})
	}
	snap.Databases = []Resource{
		{Kind: "db", Name: "db-prod", Protocol: "postgres", Labels: map[string]string{"env": "prod", "engine": "postgres", "name": "db-prod"}},
		{Kind: "db", Name: "billing-db", Protocol: "postgres", Labels: map[string]string{"env": "prod", "engine": "postgres", "name": "billing-db"}},
	}
	for i := 1; i <= nApps; i++ {
		snap.Apps = append(snap.Apps, Resource{
			Kind: "app", Name: fmt.Sprintf("app-%03d", i),
			Labels: map[string]string{"env": "prod"},
		})
	}

	narrow := []string{"db-prod-rw", "billing-db-ro", "shop-k8s-view", "ssh-prod-web"}
	for i := 1; i <= nUsers; i++ {
		u := User{
			Name:   fmt.Sprintf("user-%02d", i),
			Traits: map[string][]string{"logins": {"root"}, "db_users": {"app", "readonly"}},
		}
		if i <= 31 {
			u.Roles = append([]string{"access"}, narrow...)
		} else if i <= 36 {
			u.Roles = []string{"ssh-prod-web"}
			u.Traits = map[string][]string{"logins": {"ubuntu"}}
		} else {
			u.Roles = []string{"shop-k8s-view"}
		}
		snap.Users = append(snap.Users, u)
	}
	snap.Activity = scaleActivity(snap)
	return snap
}

func scaleActivity(snap *Snapshot) *Activity {
	to := snap.Meta.CapturedAt
	from := to.Add(-90 * 24 * time.Hour)
	act := &Activity{
		Window: "90d", WindowDays: 90, From: from, To: to,
		EffectiveFrom: from, LogAvailableFrom: from,
		EventsScanned: 25000, MaxEvents: 500000,
	}
	// First half of users are active on a few nodes/apps; rest stay dormant.
	for i, u := range snap.Users {
		if i >= len(snap.Users)/2 {
			break
		}
		ls := to.Add(-time.Duration(1+i%14) * 24 * time.Hour)
		act.Users = append(act.Users, UserActivity{User: u.Name, LastSeen: &ls, LastLogin: &ls, EventCount: 10 + i})
		if len(snap.Nodes) > 0 {
			n := snap.Nodes[i%len(snap.Nodes)]
			act.Resources = append(act.Resources, ResourceActivity{
				User: u.Name, Kind: "node", Name: n.Name, Hostname: n.Hostname,
				LastSeen: ls, Count: 5 + i%7, Logins: []string{"ubuntu"},
			})
		}
		if len(snap.Apps) > 0 && i%3 == 0 {
			a := snap.Apps[i%len(snap.Apps)]
			act.Resources = append(act.Resources, ResourceActivity{
				User: u.Name, Kind: "app", Name: a.Name, LastSeen: ls, Count: 3,
			})
		}
	}
	return act
}
