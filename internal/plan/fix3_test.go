package plan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/litobro/ad-hibp-audit/internal/state"
)

// movingHost is a FakeHost whose apply.db is a real file, so the tests can
// prove the distrusted file is moved aside without being opened.
type movingHost struct {
	*FakeHost
	virt, real string
}

func (h *movingHost) MoveAside(path, suffix string) error {
	if err := h.FakeHost.MoveAside(path, suffix); err != nil {
		return err
	}
	if path != h.virt {
		return nil
	}
	for _, sfx := range append([]string{""}, sideFiles...) {
		if _, err := os.Stat(h.real + sfx); err == nil {
			if err := os.Rename(h.real+sfx, h.real+sfx+suffix); err != nil {
				return err
			}
		}
	}
	return nil
}

func sqliteFile(t *testing.T, path string, stmts ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func TestDistrustedApplyDBMovedAsideUnread(t *testing.T) {
	cases := map[string]func(t *testing.T, p string){
		"corrupt": func(t *testing.T, p string) {
			os.WriteFile(p, []byte("this is not a SQLite database"), 0o600)
		},
		"registry view": func(t *testing.T, p string) {
			sqliteFile(t, p,
				`CREATE TABLE migrations (version INTEGER PRIMARY KEY, applied INTEGER NOT NULL)`,
				`INSERT INTO migrations VALUES (1, 0)`,
				`CREATE VIEW registry AS SELECT 'group' AS kind, 'PSO-Rotate' AS name, x'0102030405060708090a0b0c0d0e0f10' AS guid, 0 AS adopted, 0 AS created`)
		},
		"trigger": func(t *testing.T, p string) {
			db, err := state.OpenApply(p)
			if err != nil {
				t.Fatal(err)
			}
			db.Close()
			sqliteFile(t, p,
				`CREATE TABLE pwned (n INTEGER)`,
				`CREATE TRIGGER t AFTER INSERT ON registry BEGIN INSERT INTO pwned VALUES (1); END`)
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			root := realRoot(t, e.host)
			real := applyDBPath(root)
			mk(t, real)
			before, _ := os.ReadFile(real)
			sum := sha256.Sum256(before)
			h := &movingHost{FakeHost: e.host, virt: applyDBPath(root), real: real}
			e.host.Paths[adminDir(root)] = FakePath{Dir: true, SDDL: adminSDDL + "(A;OICI;FA;;;AU)"} // not admin-only
			e.host.Paths[applyDBPath(root)] = FakePath{SDDL: "O:S-1-5-32-544D:"}
			reg, err := NewApplyRegistry(real, h)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()

			p, err := Build(ctx, e.cfg, e.hash, e.ad, reg, h)
			if err != nil {
				t.Fatalf("plan: %v", err)
			}
			if p.Changes[0].Target != adminDir(root) || p.Changes[1].Action != "move-aside" || p.Changes[1].Target != applyDBPath(root) {
				t.Fatalf("first changes %+v / %+v", p.Changes[0], p.Changes[1])
			}
			for _, w := range p.Warnings {
				if strings.Contains(w, "recorded in apply.db") {
					t.Fatalf("planted registry believed: %s", w)
				}
			}
			if err := ApplyWith(ctx, p, e.cfg, e.hash, e.ad, reg, h, Options{}); err != nil {
				t.Fatalf("apply: %v", err)
			}
			// Not filepath.Glob: the name holds backslashes, which Glob escapes.
			var matches []string
			ents, _ := os.ReadDir(filepath.Dir(real))
			for _, de := range ents {
				if strings.HasPrefix(de.Name(), filepath.Base(real)+".preexisting-") {
					matches = append(matches, filepath.Join(filepath.Dir(real), de.Name()))
				}
			}
			if len(matches) != 1 {
				t.Fatalf("moved-aside files %v", matches)
			}
			after, _ := os.ReadFile(matches[0])
			if sha256.Sum256(after) != sum || !bytes.Equal(before, after) {
				t.Fatal("the distrusted apply.db was modified (opened, migrated or written)")
			}
			objs, err := reg.Registry()
			if err != nil || len(objs) == 0 {
				t.Fatalf("new registry: %v %v", len(objs), err)
			}
			again, err := Build(ctx, e.cfg, e.hash, e.ad, reg, h)
			if err != nil {
				t.Fatal(err)
			}
			if len(again.Changes) != 0 {
				t.Fatalf("did not converge in one run: %+v", again.Changes)
			}
		})
	}
}

func TestUninstallRefusesUntrustedRegistry(t *testing.T) {
	e := newEnv(t)
	e.trustRegistry()
	if _, err := Uninstall(e.reg, e.host); err != nil {
		t.Fatal(err)
	}
	root := e.host.Root()
	e.host.Paths[applyDBPath(root)] = FakePath{SDDL: "O:S-1-5-32-544D:(A;;FA;;;AU)"} // explicit entry
	if _, err := Uninstall(e.reg, e.host); err == nil || !strings.Contains(err.Error(), "explicit ACL entries") {
		t.Fatalf("err = %v", err)
	}
	e.host.Paths[applyDBPath(root)] = FakePath{Owner: "S-1-5-21-1000-2000-3000-1500", SDDL: "O:S-1-5-21-1000-2000-3000-1500D:"}
	if _, err := Uninstall(e.reg, e.host); err == nil {
		t.Fatal("untrusted owner accepted")
	}
}

func TestInitDatabaseRefusesSideFiles(t *testing.T) {
	h := NewFakeHost()
	db := `C:\R\state\audit\audit.db`
	h.Paths[db+"-journal"] = FakePath{}
	if err := h.InitDatabase(db, DBAudit, ""); err == nil {
		t.Fatal("database created next to a planted journal")
	}
}

func TestDnsAdminsLookupFailureFailsClosed(t *testing.T) {
	e := newEnv(t)
	e.ad.AddGroupNamed("DnsAdmins", usersCN)
	e.ad.AddGroupNamed("dnsadmins", "OU=Elsewhere,DC=corp,DC=contoso,DC=com") // ambiguous lookup
	e.ad.AddGroupNamed("PSO-Rotate", usersCN)
	_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
	if err == nil || !strings.Contains(err.Error(), "cannot rule out DnsAdmins") {
		t.Fatalf("err = %v", err)
	}
}
