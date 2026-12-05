package state

import (
	"database/sql"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// ApplyDB is admin\apply.db: the registry of every object apply created or
// adopted (directory objects, ACEs, paths, services, rights, the event
// source, the databases it created). Only SYSTEM and Administrators can
// open it, and it is the trust anchor for plan and uninstall. Neither
// service reads it.
type ApplyDB struct{ db *sql.DB }

var applyMigrations = []string{`
CREATE TABLE registry (
	kind    TEXT NOT NULL,
	name    TEXT NOT NULL,
	guid    BLOB NOT NULL CHECK (length(guid) = 16),
	adopted INTEGER NOT NULL DEFAULT 0,
	created INTEGER NOT NULL,
	PRIMARY KEY (kind, name)
);
`}

// OpenApply opens (creating and migrating if needed) apply.db. It uses a
// rollback journal, not WAL: no -wal or -shm file outlives a connection,
// so any side file next to apply.db is suspect (plan treats one as such).
func OpenApply(path string) (*ApplyDB, error) {
	db, err := openMode(path, false, applyMigrations, "DELETE")
	if err != nil {
		return nil, err
	}
	return &ApplyDB{db}, nil
}

// OpenApplyReadOnly opens an existing apply.db without creating or migrating it.
func OpenApplyReadOnly(path string) (*ApplyDB, error) {
	db, err := openMode(path, true, applyMigrations, "DELETE")
	if err != nil {
		return nil, err
	}
	return &ApplyDB{db}, nil
}

func (a *ApplyDB) Close() error { return a.db.Close() }

// Register records (or updates) an object by kind and name.
func (a *ApplyDB) Register(kind, name string, g ad.GUID, adopted bool) error {
	return register(a.db, kind, name, g, adopted)
}

// Registry lists registered objects in creation order.
func (a *ApplyDB) Registry() ([]Object, error) { return registry(a.db) }

func register(db *sql.DB, kind, name string, g ad.GUID, adopted bool) error {
	_, err := db.Exec(`INSERT INTO registry (kind, name, guid, adopted, created) VALUES (?,?,?,?,?)
		ON CONFLICT(kind, name) DO UPDATE SET guid=excluded.guid, adopted=excluded.adopted`,
		kind, name, g[:], adopted, time.Now().UnixNano())
	return err
}

func registry(db *sql.DB) ([]Object, error) {
	rows, err := db.Query(`SELECT kind, name, guid, adopted FROM registry ORDER BY created, kind, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Object
	for rows.Next() {
		var o Object
		var b []byte
		if err := rows.Scan(&o.Kind, &o.Name, &b, &o.Adopted); err != nil {
			return nil, err
		}
		if o.GUID, err = guidOf(b); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
