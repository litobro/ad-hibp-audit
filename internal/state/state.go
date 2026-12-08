// Package state implements the two SQLite databases under state\: state.db
// (written by the sync service) and audit.db (everything that decides
// enforcement), plus apply.db (the administrators' registry of what apply
// created). All use the pure-Go modernc.org/sqlite driver in WAL mode. Each
// database has exactly one writing identity and is never opened by the
// other service: the sync service learns the audit's state from
// snapshot.json instead.
// Timestamps are stored as UTC Unix nanoseconds. File ACLs are applied by
// "apply", not here.
package state

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a row to update or close does not exist.
var ErrNotFound = errors.New("state: not found")

// ErrSchemaNewer means a database was migrated by a newer build than this
// one. No open of this build, read-only or not, uses such a file.
var ErrSchemaNewer = errors.New("database schema is newer than this build")

func ts(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromTS(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// dsn builds the connection string; mode is "", "ro" (read-only) or "rw"
// (read-write, never creating the file).
func dsn(path, mode string) string {
	esc := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
	q := "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	if mode != "" {
		q = "mode=" + mode + "&" + q
	}
	return "file:" + esc + "?" + q
}

// open opens path and, unless readOnly, enables WAL and applies migrations.
// A read-only open refuses a schema newer than migrations (ErrSchemaNewer).
func open(path string, readOnly bool, migrations []string) (*sql.DB, error) {
	return openMode(path, readOnly, migrations, "WAL")
}

// openMode is open with an explicit journal mode.
func openMode(path string, readOnly bool, migrations []string, journal string) (*sql.DB, error) {
	mode := ""
	if readOnly {
		mode = "ro"
	}
	db, err := sql.Open("sqlite", dsn(path, mode))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	fail := func(err error) (*sql.DB, error) {
		db.Close()
		return nil, fmt.Errorf("state: open %s: %w", path, err)
	}
	if readOnly {
		if err := db.Ping(); err != nil {
			return fail(err)
		}
		cur, err := schemaOf(db)
		if err != nil {
			return fail(err)
		}
		if err := notNewer(cur, migrations); err != nil {
			return fail(err)
		}
		return db, nil
	}
	if _, err := db.Exec(`PRAGMA journal_mode=` + journal); err != nil {
		return fail(err)
	}
	if err := migrate(db, migrations); err != nil {
		return fail(err)
	}
	return db, nil
}

func migrate(db *sql.DB, migrations []string) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS migrations (version INTEGER PRIMARY KEY, applied INTEGER NOT NULL)`); err != nil {
		return err
	}
	var cur int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM migrations`).Scan(&cur); err != nil {
		return err
	}
	if err := notNewer(cur, migrations); err != nil {
		return err
	}
	for v := cur + 1; v <= len(migrations); v++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[v-1]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", v, err)
		}
		if _, err := tx.Exec(`INSERT INTO migrations (version, applied) VALUES (?, ?)`, v, time.Now().UnixNano()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// notNewer refuses a schema version above what migrations reach.
func notNewer(cur int, migrations []string) error {
	if cur > len(migrations) {
		return fmt.Errorf("%w: database schema version %d is newer than this build (%d)", ErrSchemaNewer, cur, len(migrations))
	}
	return nil
}

// schemaOf is MAX(migrations.version), or 0 when the table does not exist.
// It only reads.
func schemaOf(db *sql.DB) (int, error) {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='migrations'`).Scan(&n); err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, nil
	}
	var cur int
	err := db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM migrations`).Scan(&cur)
	return cur, err
}

// SchemaVersion reads a database's schema version (MAX(migrations.version))
// read-only, never creating or migrating it: 0 when the file does not exist
// or has no migrations table. A newer schema is reported, not refused.
func SchemaVersion(path string) (int, error) {
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	db, err := sql.Open("sqlite", dsn(path, "ro"))
	if err != nil {
		return 0, err
	}
	defer db.Close()
	v, err := schemaOf(db)
	if err != nil {
		return 0, fmt.Errorf("state: schema of %s: %w", path, err)
	}
	return v, nil
}

func guidOf(b []byte) (g ad.GUID, err error) {
	if len(b) != len(g) {
		return g, fmt.Errorf("state: bad guid length %d", len(b))
	}
	copy(g[:], b)
	return g, nil
}

// StateDB is state.db: the sync service's own runtime data (OU GUID
// tracking and sync run history). Nothing apply decides is read from it.
type StateDB struct{ db *sql.DB }

// Object is a registry row: in apply.db, something apply created or
// adopted; in state.db, an OU the sync tracks by GUID.
type Object struct {
	Kind    string
	Name    string
	GUID    ad.GUID
	Adopted bool
}

// SyncRun is one sync service run.
type SyncRun struct {
	Started, Finished time.Time
	Version           string
	Added, Removed    int
	Gaps              int
	Aborted           bool
	Detail            string
}

// OpenState opens (creating and migrating if needed) state.db for writing.
func OpenState(path string) (*StateDB, error) {
	db, err := open(path, false, stateMigrations)
	if err != nil {
		return nil, err
	}
	return &StateDB{db}, nil
}

// OpenStateReadOnly opens an existing state.db without creating or migrating
// it; every write fails. The audit service uses it to read the registry.
func OpenStateReadOnly(path string) (*StateDB, error) {
	db, err := open(path, true, stateMigrations)
	if err != nil {
		return nil, err
	}
	return &StateDB{db}, nil
}

func (s *StateDB) Close() error { return s.db.Close() }

// Register records (or updates) an object by kind and name. The sync
// service uses it only to track the include and exclude OUs by GUID.
func (s *StateDB) Register(kind, name string, g ad.GUID, adopted bool) error {
	return register(s.db, kind, name, g, adopted)
}

// Registry lists registered objects in creation order.
func (s *StateDB) Registry() ([]Object, error) { return registry(s.db) }

// RecordSyncRun appends a sync run to the history.
func (s *StateDB) RecordSyncRun(r SyncRun) error {
	_, err := s.db.Exec(`INSERT INTO sync_runs (started, finished, version, added, removed, gaps, aborted, detail)
		VALUES (?,?,?,?,?,?,?,?)`, ts(r.Started), ts(r.Finished), r.Version, r.Added, r.Removed, r.Gaps, r.Aborted, r.Detail)
	return err
}

// CheckStateSchema refuses a state.db (if it exists) that a newer build
// migrated. It only reads.
func CheckStateSchema(path string) error { return checkSchema(path, stateMigrations) }

// CheckAuditSchema refuses an audit.db (if it exists) that a newer build
// migrated. It only reads.
func CheckAuditSchema(path string) error { return checkSchema(path, auditMigrations) }

func checkSchema(path string, migrations []string) error {
	v, err := SchemaVersion(path)
	if err != nil {
		return err
	}
	if err := notNewer(v, migrations); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
