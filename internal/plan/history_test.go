package plan

import (
	"database/sql"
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

// An apply.db an older build left (schema 1: registry only) is read as an
// empty history and gets no admin_actions row: neither migrates it, so the
// older build can still open it after a rollback. Recording a version does
// migrate it.
func TestHistoryNeverMigratesOutsideRecord(t *testing.T) {
	h := NewFakeHost()
	root := realRoot(t, h)
	h.Paths[adminDir(root)] = FakePath{Dir: true, SDDL: adminSDDL}
	p := applyDBPath(root)
	if err := state.CreateApplyAtSchema(p, 1); err != nil {
		t.Fatal(err)
	}
	h.Paths[p] = FakePath{SDDL: "O:S-1-5-32-544D:"}
	r, _ := NewApplyRegistry(p, h)
	schema := func() int {
		t.Helper()
		v, err := state.SchemaVersion(p)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if err := r.AddAdminAction(state.AdminAction{Action: "upgrade"}); !errors.Is(err, ErrHistoryUnavailable) || !errors.Is(err, state.ErrNoHistoryTables) {
		t.Fatalf("admin action on schema 1: %v", err)
	}
	if vs, err := r.Versions(0); err != nil || len(vs) != 0 {
		t.Fatalf("versions on schema 1: %v %v", vs, err)
	}
	if _, err := r.LatestVersion(); !errors.Is(err, state.ErrNoVersion) {
		t.Fatalf("latest on schema 1: %v", err)
	}
	if as, err := r.AdminActions(); err != nil || len(as) != 0 {
		t.Fatalf("actions on schema 1: %v %v", as, err)
	}
	if v := schema(); v != 1 {
		t.Fatalf("history read or note migrated apply.db to schema %d", v)
	}
	if _, err := r.AddVersion(state.ConfigVersion{Kind: "apply", Config: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if v := schema(); v != 2 {
		t.Fatalf("recording a version left schema %d", v)
	}
}

// A schema newer than this build is not history this build can read.
func TestHistoryNewerSchemaUnavailable(t *testing.T) {
	h := NewFakeHost()
	root := realRoot(t, h)
	h.Paths[adminDir(root)] = FakePath{Dir: true, SDDL: adminSDDL}
	p := applyDBPath(root)
	r, _ := NewApplyRegistry(p, h)
	if _, err := r.AddVersion(state.ConfigVersion{Kind: "apply", Config: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO migrations (version, applied) VALUES (99, 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	h.Paths[p] = FakePath{SDDL: "O:S-1-5-32-544D:"}
	if _, err := r.Versions(0); !errors.Is(err, ErrHistoryUnavailable) || !errors.Is(err, state.ErrSchemaNewer) {
		t.Fatalf("versions: %v", err)
	}
	if err := r.AddAdminAction(state.AdminAction{Action: "a"}); !errors.Is(err, state.ErrSchemaNewer) {
		t.Fatalf("admin action: %v", err)
	}
	if _, err := r.Registry(); !errors.Is(err, state.ErrSchemaNewer) {
		t.Fatalf("registry: %v", err)
	}
}
