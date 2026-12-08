package state

import (
	"errors"
	"path/filepath"
	"testing"
)

// newerDB makes a database at path whose migrations table claims one more
// version than this build has.
func newerDB(t *testing.T, path string, migrations []string, journal string) {
	t.Helper()
	db, err := openMode(path, false, migrations, journal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO migrations (version, applied) VALUES (?, 1)`, len(migrations)+1); err != nil {
		t.Fatal(err)
	}
	db.Close()
}

func TestReadOnlyOpensRefuseNewerSchema(t *testing.T) {
	dir := t.TempDir()
	sp, ap, pp := filepath.Join(dir, "state.db"), filepath.Join(dir, "audit.db"), filepath.Join(dir, "apply.db")
	newerDB(t, sp, stateMigrations, "WAL")
	newerDB(t, ap, auditMigrations, "WAL")
	newerDB(t, pp, applyMigrations, "DELETE")
	if _, err := OpenStateReadOnly(sp); !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("state.db read-only: %v", err)
	}
	if _, err := OpenAudit(ap, true); !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("audit.db read-only: %v", err)
	}
	if _, err := OpenApplyReadOnly(pp); !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("apply.db read-only: %v", err)
	}
	// The writing opens refuse it too, with the same error.
	if _, err := OpenApply(pp); !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("apply.db: %v", err)
	}
	// A current database opens read-only as before.
	cur := filepath.Join(dir, "cur.db")
	a, err := OpenAudit(cur, false)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	if a, err = OpenAudit(cur, true); err != nil {
		t.Fatal(err)
	}
	a.Close()
}

func TestSchemaVersion(t *testing.T) {
	dir := t.TempDir()
	if v, err := SchemaVersion(filepath.Join(dir, "missing.db")); err != nil || v != 0 {
		t.Fatalf("missing: %d %v", v, err)
	}
	p := filepath.Join(dir, "apply.db")
	if err := CreateApplyAtSchema(p, 1); err != nil {
		t.Fatal(err)
	}
	if v, err := SchemaVersion(p); err != nil || v != 1 {
		t.Fatalf("schema-1 apply.db: %d %v", v, err)
	}
	n := filepath.Join(dir, "newer.db")
	newerDB(t, n, applyMigrations, "DELETE")
	if v, err := SchemaVersion(n); err != nil || v != len(applyMigrations)+1 {
		t.Fatalf("newer: %d %v", v, err)
	}
	// Reading the version changes nothing.
	if v, _ := SchemaVersion(p); v != 1 {
		t.Fatalf("schema-1 apply.db became %d", v)
	}
}

func TestOpenApplyExistingNeverMigrates(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "apply.db")
	if err := CreateApplyAtSchema(p, 1); err != nil {
		t.Fatal(err)
	}
	a, err := OpenApplyExisting(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.HasHistory(); !errors.Is(err, ErrNoHistoryTables) {
		t.Fatalf("schema 1: %v", err)
	}
	if objs, err := a.Registry(); err != nil || len(objs) != 0 {
		t.Fatalf("registry: %v %v", objs, err)
	}
	a.Close()
	if v, _ := SchemaVersion(p); v != 1 {
		t.Fatalf("OpenApplyExisting migrated apply.db to %d", v)
	}

	// A missing file is not created.
	if _, err := OpenApplyExisting(filepath.Join(dir, "none.db")); err == nil {
		t.Fatal("opened a missing apply.db")
	}

	n := filepath.Join(dir, "newer.db")
	newerDB(t, n, applyMigrations, "DELETE")
	if a, err = OpenApplyExisting(n); err != nil {
		t.Fatal(err)
	}
	if err := a.HasHistory(); !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("newer: %v", err)
	}
	a.Close()

	c := filepath.Join(dir, "cur.db")
	cur, err := OpenApply(c)
	if err != nil {
		t.Fatal(err)
	}
	cur.Close()
	if a, err = OpenApplyExisting(c); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.HasHistory(); err != nil {
		t.Fatalf("current: %v", err)
	}
	if err := a.AddAdminAction(AdminAction{Action: "x"}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckSchemas(t *testing.T) {
	dir := t.TempDir()
	sp, ap := filepath.Join(dir, "state.db"), filepath.Join(dir, "audit.db")
	if err := CheckStateSchema(sp); err != nil {
		t.Fatalf("missing state.db: %v", err)
	}
	if err := CheckAuditSchema(ap); err != nil {
		t.Fatalf("missing audit.db: %v", err)
	}
	newerDB(t, sp, stateMigrations, "WAL")
	newerDB(t, ap, auditMigrations, "WAL")
	if err := CheckStateSchema(sp); !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("state.db: %v", err)
	}
	if err := CheckAuditSchema(ap); !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("audit.db: %v", err)
	}
}
