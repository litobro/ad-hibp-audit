package plan

import (
	"errors"
	"os"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/state"
)

func TestHistoryHeldRegistry(t *testing.T) {
	h := NewFakeHost()
	root := realRoot(t, h)
	h.Paths[adminDir(root)] = FakePath{Dir: true, SDDL: adminSDDL}
	r, err := NewApplyRegistry(applyDBPath(root), h)
	if err != nil {
		t.Fatal(err)
	}
	r.Hold()
	if _, err := r.AddVersion(state.ConfigVersion{Kind: "apply"}); !errors.Is(err, ErrHistoryUnavailable) {
		t.Fatalf("held: %v", err)
	}
	if _, err := os.Stat(applyDBPath(root)); err == nil {
		t.Fatal("apply.db created while held")
	}
}

func TestHistoryBeforeAdminDir(t *testing.T) {
	h := NewFakeHost()
	root := realRoot(t, h)
	r, _ := NewApplyRegistry(applyDBPath(root), h)
	if _, err := r.Versions(0); !errors.Is(err, ErrHistoryUnavailable) {
		t.Fatalf("no admin dir: %v", err)
	}
	if err := r.AddAdminAction(state.AdminAction{}); !errors.Is(err, ErrHistoryUnavailable) {
		t.Fatalf("no admin dir action: %v", err)
	}
	if _, err := os.Stat(applyDBPath(root)); err == nil {
		t.Fatal("apply.db created before admin dir")
	}
}

func TestHistoryRoundTripThroughRegistry(t *testing.T) {
	h := NewFakeHost()
	root := realRoot(t, h)
	h.Paths[adminDir(root)] = FakePath{Dir: true, SDDL: adminSDDL}
	r, _ := NewApplyRegistry(applyDBPath(root), h)
	id, err := r.AddVersion(state.ConfigVersion{Kind: "apply", Config: []byte("x")})
	if err != nil || id != 1 {
		t.Fatalf("add: %d %v", id, err)
	}
	h.Paths[applyDBPath(root)] = FakePath{SDDL: "O:S-1-5-32-544D:"}
	if l, err := r.LatestVersion(); err != nil || l.ID != 1 {
		t.Fatalf("latest: %+v %v", l, err)
	}
	if v, err := r.VersionByID(1); err != nil || string(v.Config) != "x" {
		t.Fatalf("by id: %+v %v", v, err)
	}
	if l, err := r.Versions(5); err != nil || len(l) != 1 {
		t.Fatalf("list: %+v %v", l, err)
	}
	if err := r.AddAdminAction(state.AdminAction{Action: "a"}); err != nil {
		t.Fatal(err)
	}
	if l, err := r.AdminActions(); err != nil || len(l) != 1 {
		t.Fatalf("actions: %+v %v", l, err)
	}
}
