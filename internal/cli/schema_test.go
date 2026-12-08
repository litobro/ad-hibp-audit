package cli

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// bumpSchema records migration 99 in the database at path, as a much newer
// build would have.
func bumpSchema(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS migrations (version INTEGER PRIMARY KEY, applied INTEGER NOT NULL);
		INSERT INTO migrations (version, applied) VALUES (99, 1)`); err != nil {
		t.Fatal(err)
	}
}

// schemaOf reads a database's schema version without migrating it.
func schemaOf(t *testing.T, path string) int {
	t.Helper()
	v, err := state.SchemaVersion(path)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// plan surfaces a database a newer build migrated instead of reading past
// it: that is how a previous build's plan refuses the state on rollback.
func TestPlanRefusesNewerDatabaseSchema(t *testing.T) {
	for _, db := range []string{"audit.db", "state.db", "apply.db"} {
		t.Run(db, func(t *testing.T) {
			h := newHarness(t)
			h.writeConfig(nil)
			h.adm.AddOU("CN=Users," + testDomainDN)
			var p string
			switch db {
			case "audit.db":
				h.newLedger().Close()
				p = h.paths().AuditDB()
			case "state.db":
				p = h.paths().StateDB()
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				s, err := state.OpenState(p)
				if err != nil {
					t.Fatal(err)
				}
				s.Close()
			case "apply.db":
				h.host.Paths[h.root+`\admin`] = plan.FakePath{Dir: true, SDDL: "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"}
				p = plan.ApplyDBPath(h.root)
				if _, err := h.historyReg().AddVersion(state.ConfigVersion{Kind: "apply", Config: []byte("x")}); err != nil {
					t.Fatal(err)
				}
			}
			bumpSchema(t, p)
			if code := runPlan(h.args(), h.e); code == 0 {
				t.Fatalf("plan accepted a newer %s\n%s", db, h.out.String())
			}
			if !strings.Contains(h.err.String(), "newer than this build") {
				t.Fatalf("stderr: %s", h.err.String())
			}
			if v := schemaOf(t, p); v != 99 {
				t.Fatalf("schema now %d", v)
			}
		})
	}
}
