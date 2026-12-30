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
			Name: "pg_prod_access", Version: "v7",
			Allow: RoleConditions{
				DatabaseLabels: map[string][]string{"env": {"prod"}, "engine": {"postgres"}},
				DatabaseUsers:  []string{"app"},
				DatabaseNames:  []string{"app"},
			},
		},
		{
			Name: "aloyal-uz-postgres", Version: "v7",
			Allow: RoleConditions{
				DatabaseLabels: map[string][]string{"name": {"aloyal-uz"}},
				DatabaseUsers:  []string{"readonly"},
			},
		},
		{
			Name: "spa_k8s_access", Version: "v7",
			Allow: RoleConditions{
				KubernetesLabels: map[string][]string{"app": {"spa"}},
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
		id := fmt.Sprintf("012717ff-0000-4000-8000-%012d", i)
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
			app = "spa"
		}
		snap.KubeClusters = append(snap.KubeClusters, Resource{
			Kind: "kube_cluster", Name: fmt.Sprintf("kube-%d", i),
			Labels: map[string]string{"env": "prod", "app": app},
		})
	}
	snap.Databases = []Resource{
		{Kind: "db", Name: "pg-prod", Protocol: "postgres", Labels: map[string]string{"env": "prod", "engine": "postgres", "name": "pg-prod"}},
		{Kind: "db", Name: "aloyal-uz", Protocol: "postgres", Labels: map[string]string{"env": "prod", "engine": "postgres", "name": "aloyal-uz"}},
	}
	for i := 1; i <= nApps; i++ {
		snap.Apps = append(snap.Apps, Resource{
			Kind: "app", Name: fmt.Sprintf("app-%03d", i),
			Labels: map[string]string{"env": "prod"},
		})
	}

	narrow := []string{"pg_prod_access", "aloyal-uz-postgres", "spa_k8s_access", "ssh-prod-web"}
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
			u.Roles = []string{"spa_k8s_access"}
		}
		snap.Users = append(snap.Users, u)
	}
	return snap
}
