package diff

import (
	"strings"
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func TestCompareLocksAddedRemovedChanged(t *testing.T) {
	old := baseSnap()
	neu := baseSnap()
	neu.Meta.CapturedAt = time.Date(2025, 12, 28, 12, 0, 0, 0, time.UTC)

	old.Locks = []snapshot.Lock{
		{Name: "hold-mira", Targets: snapshot.LockTarget{User: "mira-solano"}, Message: "old"},
		{Name: "hold-gone", Targets: snapshot.LockTarget{Role: "ops-reader"}},
	}
	exp := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	neu.Locks = []snapshot.Lock{
		{Name: "hold-mira", Targets: snapshot.LockTarget{User: "mira-solano"}, Message: "rotated", Expires: &exp},
		{Name: "hold-jonas", Targets: snapshot.LockTarget{User: "jonas-okonkwo", Node: "harbor-node-7"}},
	}

	res, err := Compare(old, neu, Options{Risks: config.DefaultConfig().Risks, Full: true})
	if err != nil {
		t.Fatal(err)
	}
	var added, removed, changed bool
	for _, c := range res.Changes {
		switch c.Kind {
		case KindLockAdded:
			if strings.Contains(c.Title, "hold-jonas") {
				added = true
			}
		case KindLockRemoved:
			if strings.Contains(c.Title, "hold-gone") {
				removed = true
			}
		case KindLockChanged:
			if strings.Contains(c.Title, "hold-mira") {
				changed = true
			}
		}
	}
	if !added || !removed || !changed {
		t.Fatalf("added=%v removed=%v changed=%v changes=%+v", added, removed, changed, res.Changes)
	}
	if res.Summary.LocksAdded != 1 || res.Summary.LocksRemoved != 1 || res.Summary.LocksChanged != 1 {
		t.Fatalf("summary locks +%d/−%d/~%d", res.Summary.LocksAdded, res.Summary.LocksRemoved, res.Summary.LocksChanged)
	}
}

func TestCompareOldSnapshotWithoutLocks(t *testing.T) {
	old := baseSnap()
	neu := baseSnap()
	neu.Meta.CapturedAt = time.Date(2025, 12, 28, 12, 0, 0, 0, time.UTC)
	res, err := Compare(old, neu, Options{Risks: config.DefaultConfig().Risks})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Changes {
		if c.Kind == KindLockAdded || c.Kind == KindLockRemoved || c.Kind == KindLockChanged {
			t.Fatalf("unexpected lock change on snapshots without locks: %+v", c)
		}
	}
}
