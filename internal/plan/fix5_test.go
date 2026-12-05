package plan

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// hotPair writes to dst a copy of an apply.db taken mid-transaction: the
// database file with uncommitted pages and its hot -journal. Committed
// content is one group row named "keep".
func hotPair(t *testing.T, dst string) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "src.db")
	a, err := state.OpenApply(src)
	if err != nil {
		t.Fatal(err)
	}
	a.Register("group", "keep", ad.GUID{1}, false)
	a.Close()
	db, err := sql.Open("sqlite", "file:"+src)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{"PRAGMA cache_size=2", "PRAGMA synchronous=FULL", "BEGIN"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3000; i++ { // spill uncommitted pages into the database file
		db.Exec(`INSERT INTO registry VALUES ('group', ?, x'00000000000000000000000000000002', 0, 1)`, fmt.Sprintf("n%d%s", i, strings.Repeat("x", 200)))
	}
	copyFile(t, src, dst)
	copyFile(t, src+"-journal", dst+"-journal")
	db.Exec("ROLLBACK")
	// The copy really is hot: a read-only open cannot use it.
	if ro, err := state.OpenApplyReadOnly(dst); err == nil {
		_, err = ro.Registry()
		ro.Close()
		if err == nil {
			t.Fatal("test setup: journal is not hot")
		}
	}
}

// registryEnv is an env whose root is real, with a trusted admin\ and an
// ApplyRegistry; fake entries mirror apply.db and its journal.
func registryEnv(t *testing.T) (*env, *ApplyRegistry, string) {
	e := newEnv(t)
	root := realRoot(t, e.host)
	e.host.Paths[adminDir(root)] = FakePath{Dir: true, SDDL: adminSDDL}
	for _, sfx := range []string{"", "-journal"} {
		e.host.Paths[applyDBPath(root)+sfx] = FakePath{SDDL: "O:S-1-5-32-544D:"}
	}
	r, err := NewApplyRegistry(applyDBPath(root), e.host)
	if err != nil {
		t.Fatal(err)
	}
	e.reg = r
	return e, r, applyDBPath(root)
}

func TestRegistryRecoversHotJournal(t *testing.T) {
	e, r, p := registryEnv(t)
	hotPair(t, p)
	objs, err := r.Registry()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(objs) != 1 || objs[0].Name != "keep" {
		t.Fatalf("recovered registry %+v", objs)
	}
	if _, err := os.Stat(p + "-journal"); err == nil {
		t.Fatal("journal not rolled back")
	}
	if _, err := Uninstall(r, e.host); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	// The plan reads the recovered registry instead of failing or moving it.
	p2, err := Build(context.Background(), e.cfg, e.hash, e.ad, r, e.host)
	if err != nil {
		t.Fatal(err)
	}
	if find(p2, "path", "move-aside", p) != nil {
		t.Fatal("recoverable registry moved aside")
	}
	// flush recovers too, before its side-file refusal.
	_, r2, p3 := registryEnv(t)
	hotPair(t, p3)
	if err := r2.Register(KindGMSA, "x$", ad.GUID{3}, false); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if objs, _ := r2.Registry(); len(objs) != 2 {
		t.Fatalf("after flush %+v", objs)
	}
}

func TestUnrecoverableRegistryMovedAside(t *testing.T) {
	cases := map[string]func(t *testing.T, p string){
		// A journal that cannot be opened as a file.
		"journal is a directory": func(t *testing.T, p string) {
			hotPair(t, p)
			os.Remove(p + "-journal")
			os.Mkdir(p+"-journal", 0o700)
		},
		// A corrupt database next to a journal: recovery cannot open it.
		"corrupt database": func(t *testing.T, p string) {
			os.WriteFile(p, []byte("this is not a SQLite database at all......"), 0o600)
			os.WriteFile(p+"-journal", []byte("garbage"), 0o600)
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			e, r, p := registryEnv(t)
			mk(t, p)
			if _, err := r.Registry(); !errors.Is(err, ErrRegistryUnusable) {
				t.Fatalf("read: %v", err)
			}
			plan, err := Build(context.Background(), e.cfg, e.hash, e.ad, r, e.host)
			if err != nil {
				t.Fatalf("plan errored instead of moving aside: %v", err)
			}
			if find(plan, "path", "move-aside", p) == nil {
				t.Fatalf("not moved aside: %+v", plan.Changes)
			}
			if _, err := Uninstall(r, e.host); err == nil {
				t.Fatal("uninstall listed an unusable registry")
			}
		})
	}
}
