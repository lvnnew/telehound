package rbac

import (
	"strings"
	"testing"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestBotPrincipalWhatCanAndWhoCan(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users: []snapshot.User{
			{Name: "alice", Roles: []string{"ssh"}, Traits: map[string][]string{"logins": {"ubuntu"}}},
		},
		Roles: []snapshot.Role{
			{Name: "ssh", Allow: snapshot.RoleConditions{
				Logins:     []string{"ubuntu"},
				NodeLabels: map[string][]string{"env": {"prod"}},
			}},
			{Name: "billing-db-ro", Allow: snapshot.RoleConditions{
				DatabaseLabels: map[string][]string{"name": {"billing-db"}},
				DatabaseUsers:  []string{"readonly"},
			}},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "n1", Labels: map[string]string{"env": "prod"}},
		},
		Databases: []snapshot.Resource{
			{Kind: "db", Name: "billing-db", Labels: map[string]string{"name": "billing-db"}},
		},
		Bots: []snapshot.Bot{
			{Name: "ci", UserName: "bot-ci", Roles: []string{"billing-db-ro"}},
		},
	}
	ev := &Evaluator{Snap: snap}

	byUser := ev.WhatCan("bot-ci")
	if len(byUser) == 0 {
		t.Fatal("WhatCan(bot-ci) should see billing-db-ro")
	}
	byName := ev.WhatCan("ci")
	if len(byName) == 0 {
		t.Fatal("WhatCan(ci) should resolve bot name")
	}
	for _, g := range byUser {
		if g.ResourceName != "billing-db" {
			t.Fatalf("unexpected grant %+v", g)
		}
		if !strings.Contains(g.Via, "via bot impersonation") {
			t.Fatalf("missing impersonation mark: %q", g.Via)
		}
	}

	who := ev.WhoCan(ResourceDB, "billing-db")
	var sawBot bool
	for _, g := range who {
		if g.User == "bot-ci" {
			sawBot = true
			if !strings.Contains(g.Via, "via bot impersonation") {
				t.Fatalf("who-can via %q", g.Via)
			}
		}
	}
	if !sawBot {
		t.Fatalf("who-can should include bot principal, grants=%+v", who)
	}

	matrix := ev.AccessMatrix()
	for _, g := range matrix {
		if g.User == "bot-ci" || g.Role == "billing-db-ro" {
			t.Fatalf("AccessMatrix must not add bot-only grants: %+v", g)
		}
	}

	display := ev.AccessMatrixDisplay()
	var sawDisplay bool
	for _, g := range display {
		if g.User == "bot-ci" && g.Role == "billing-db-ro" {
			sawDisplay = true
			if !strings.Contains(g.Via, "via bot impersonation") {
				t.Fatalf("display matrix missing impersonation mark: %q", g.Via)
			}
		}
	}
	if !sawDisplay {
		t.Fatalf("AccessMatrixDisplay should include bot impersonation grants, got %+v", display)
	}
}

func TestOldSnapshotBotStatusAsUserName(t *testing.T) {
	snap := &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Roles: []snapshot.Role{
			{Name: "shop-k8s-view", Allow: snapshot.RoleConditions{
				KubernetesLabels: map[string][]string{"app": {"shop"}},
				KubernetesGroups: []string{"view"},
			}},
		},
		KubeClusters: []snapshot.Resource{
			{Kind: "kube_cluster", Name: "kube-1", Labels: map[string]string{"app": "shop"}},
		},
		Bots: []snapshot.Bot{
			{Name: "ci", Status: "bot-ci", Roles: []string{"shop-k8s-view"}},
		},
	}
	ev := &Evaluator{Snap: snap}
	grants := ev.WhatCan("bot-ci")
	if len(grants) == 0 {
		t.Fatal("old Status user name should still resolve bot principal")
	}
}
