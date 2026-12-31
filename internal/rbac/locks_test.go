package rbac

import (
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func lockSnap() *snapshot.Snapshot {
	return &snapshot.Snapshot{
		Version: snapshot.SchemaVersion,
		Users: []snapshot.User{
			{Name: "mira-solano", Roles: []string{"ops-reader"}},
			{Name: "jonas-okonkwo", Roles: []string{"ops-reader"}},
		},
		Roles: []snapshot.Role{
			{
				Name: "ops-reader",
				Allow: snapshot.RoleConditions{
					Logins:     []string{"deploy", "ubuntu"},
					NodeLabels: map[string][]string{"env": {"prod"}},
				},
			},
		},
		Nodes: []snapshot.Resource{
			{Kind: "node", Name: "harbor-node-7", Hostname: "harbor-7.example", Labels: map[string]string{"env": "prod"}},
			{Kind: "node", Name: "harbor-node-8", Hostname: "harbor-8.example", Labels: map[string]string{"env": "prod"}},
		},
	}
}

func TestGrantLockMatchUserRoleNode(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	res := snapshot.Resource{Kind: "node", Name: "harbor-node-7", Hostname: "harbor-7.example"}
	g := Grant{User: "mira-solano", Role: "ops-reader", ResourceKind: ResourceNode, ResourceName: "harbor-node-7", Logins: []string{"deploy", "ubuntu"}}

	userLock := snapshot.Lock{Name: "lock-user-mira", Targets: snapshot.LockTarget{User: "mira-solano"}}
	if !GrantLockMatch(g, userLock, res, now) {
		t.Fatal("user lock should match mira-solano grant")
	}
	other := g
	other.User = "jonas-okonkwo"
	if GrantLockMatch(other, userLock, res, now) {
		t.Fatal("user lock must not match another principal")
	}

	roleLock := snapshot.Lock{Name: "lock-role-ops", Targets: snapshot.LockTarget{Role: "ops-reader"}}
	if !GrantLockMatch(g, roleLock, res, now) {
		t.Fatal("role lock should match ops-reader grant")
	}

	nodeLock := snapshot.Lock{Name: "lock-node-harbor", Targets: snapshot.LockTarget{Node: "harbor-node-7"}}
	if !GrantLockMatch(g, nodeLock, res, now) {
		t.Fatal("node lock should match harbor-node-7")
	}
	hostLock := snapshot.Lock{Name: "lock-node-host", Targets: snapshot.LockTarget{Node: "harbor-7.example"}}
	if !GrantLockMatch(g, hostLock, res, now) {
		t.Fatal("node lock should match hostname")
	}

	combo := snapshot.Lock{Name: "lock-combo", Targets: snapshot.LockTarget{User: "mira-solano", Role: "ops-reader", Node: "harbor-node-7"}}
	if !GrantLockMatch(g, combo, res, now) {
		t.Fatal("conjunctive lock should match when all fields match")
	}
	combo.Targets.User = "jonas-okonkwo"
	if GrantLockMatch(g, combo, res, now) {
		t.Fatal("conjunctive lock must fail if one field differs")
	}
}

func TestGrantLockMatchLoginAndExpiry(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	res := snapshot.Resource{Kind: "node", Name: "harbor-node-7"}
	g := Grant{User: "mira-solano", Role: "ops-reader", ResourceKind: ResourceNode, ResourceName: "harbor-node-7", Logins: []string{"deploy"}}

	loginLock := snapshot.Lock{Name: "lock-login-deploy", Targets: snapshot.LockTarget{Login: "deploy"}}
	if !GrantLockMatch(g, loginLock, res, now) {
		t.Fatal("login lock should match deploy")
	}
	g.Logins = []string{"ubuntu"}
	if GrantLockMatch(g, loginLock, res, now) {
		t.Fatal("login lock must not match ubuntu-only grant")
	}

	expired := snapshot.Lock{Name: "lock-expired", Targets: snapshot.LockTarget{User: "mira-solano"}, Expires: &past}
	g.Logins = []string{"deploy"}
	if GrantLockMatch(g, expired, res, now) {
		t.Fatal("expired lock must not mark grant")
	}

	mfaOnly := snapshot.Lock{Name: "lock-mfa", Targets: snapshot.LockTarget{MFADevice: "mfa-priya"}}
	if GrantLockMatch(g, mfaOnly, res, now) {
		t.Fatal("mfa-only lock should not mark resource grants")
	}
}

func TestCanAccessMarksLockedGrant(t *testing.T) {
	snap := lockSnap()
	snap.Locks = []snapshot.Lock{
		{Name: "hold-mira", Targets: snapshot.LockTarget{User: "mira-solano"}, Message: "offboard"},
	}
	ev := &Evaluator{Snap: snap}
	res := snap.Nodes[0]
	got := ev.CanAccess("mira-solano", res)
	if !got.Allowed || len(got.Grants) == 0 {
		t.Fatalf("expected grants, got %+v", got)
	}
	for _, g := range got.Grants {
		if !g.Locked {
			t.Fatalf("mira-solano grant should be locked: %+v", g)
		}
		if len(g.LockNames) != 1 || g.LockNames[0] != "hold-mira" {
			t.Fatalf("lock names=%v", g.LockNames)
		}
	}
	other := ev.CanAccess("jonas-okonkwo", res)
	if !other.Allowed {
		t.Fatal("jonas-okonkwo should still have access")
	}
	for _, g := range other.Grants {
		if g.Locked {
			t.Fatalf("jonas-okonkwo must not be locked: %+v", g)
		}
	}
}

func TestCanAccessRoleAndNodeLocks(t *testing.T) {
	snap := lockSnap()
	snap.Locks = []snapshot.Lock{
		{Name: "hold-ops-role", Targets: snapshot.LockTarget{Role: "ops-reader"}},
	}
	ev := &Evaluator{Snap: snap}
	got := ev.CanAccess("jonas-okonkwo", snap.Nodes[1])
	if len(got.Grants) == 0 || !got.Grants[0].Locked {
		t.Fatalf("role lock should mark jonas grant: %+v", got)
	}

	snap.Locks = []snapshot.Lock{
		{Name: "hold-harbor-7", Targets: snapshot.LockTarget{Node: "harbor-node-7"}},
	}
	ev = &Evaluator{Snap: snap}
	onLocked := ev.CanAccess("mira-solano", snap.Nodes[0])
	onOpen := ev.CanAccess("mira-solano", snap.Nodes[1])
	if len(onLocked.Grants) == 0 || !onLocked.Grants[0].Locked {
		t.Fatalf("node lock should mark harbor-node-7: %+v", onLocked)
	}
	if len(onOpen.Grants) == 0 || onOpen.Grants[0].Locked {
		t.Fatalf("harbor-node-8 should stay unlocked: %+v", onOpen)
	}
}
