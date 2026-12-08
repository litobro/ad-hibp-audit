package state

import (
	"database/sql"
	"errors"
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
`, `
CREATE TABLE config_versions (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	applied_at    INTEGER NOT NULL,
	caller        TEXT NOT NULL,
	reason        TEXT NOT NULL,
	kind          TEXT NOT NULL CHECK (kind IN ('apply','rollback','drift_adopt','drift_revert','staged_pso')),
	exe_version   TEXT NOT NULL,
	config        BLOB NOT NULL,
	config_sha256 TEXT NOT NULL,
	plan_summary  TEXT NOT NULL,
	baseline      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE admin_actions (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	at          INTEGER NOT NULL,
	caller      TEXT NOT NULL,
	action      TEXT NOT NULL,
	reason      TEXT NOT NULL,
	detail      TEXT NOT NULL,
	via         TEXT NOT NULL,
	exe_version TEXT NOT NULL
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

// ErrNoVersion means the requested config version does not exist.
var ErrNoVersion = errors.New("state: no such config version")

// VersionKinds are the values config_versions.kind accepts.
var VersionKinds = []string{"apply", "rollback", "drift_adopt", "drift_revert", "staged_pso"}

// ConfigVersion is one recorded configuration: the exact YAML bytes that
// were applied, and who applied them and why.
type ConfigVersion struct {
	ID                               int64
	AppliedAt                        time.Time
	Caller, Reason, Kind, ExeVersion string
	Config                           []byte
	SHA256, PlanSummary              string
	Baseline                         bool
}

// AdminAction is one administrative action outside a config change.
type AdminAction struct {
	ID                                              int64
	At                                              time.Time
	Caller, Action, Reason, Detail, Via, ExeVersion string
}

func nanos(t time.Time) int64 {
	if t.IsZero() {
		t = time.Now()
	}
	return t.UnixNano()
}

// AddVersion records a version and returns its id (v.ID is ignored). A
// zero AppliedAt means now.
func (a *ApplyDB) AddVersion(v ConfigVersion) (int64, error) {
	res, err := a.db.Exec(`INSERT INTO config_versions
		(applied_at, caller, reason, kind, exe_version, config, config_sha256, plan_summary, baseline)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		nanos(v.AppliedAt), v.Caller, v.Reason, v.Kind, v.ExeVersion, v.Config, v.SHA256, v.PlanSummary, v.Baseline)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

const versionCols = `id, applied_at, caller, reason, kind, exe_version, config_sha256, plan_summary, baseline`

type scanner interface{ Scan(...any) error }

func scanVersion(s scanner, withConfig bool) (ConfigVersion, error) {
	var v ConfigVersion
	var ns int64
	dst := []any{&v.ID, &ns, &v.Caller, &v.Reason, &v.Kind, &v.ExeVersion, &v.SHA256, &v.PlanSummary, &v.Baseline}
	if withConfig {
		dst = append(dst, &v.Config)
	}
	if err := s.Scan(dst...); err != nil {
		return v, err
	}
	v.AppliedAt = time.Unix(0, ns).UTC()
	return v, nil
}

// Versions lists versions newest first (limit <= 0 lists all). Config is
// left nil.
func (a *ApplyDB) Versions(limit int) ([]ConfigVersion, error) {
	q := `SELECT ` + versionCols + ` FROM config_versions ORDER BY id DESC`
	var args []any
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := a.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConfigVersion
	for rows.Next() {
		v, err := scanVersion(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (a *ApplyDB) oneVersion(where string, args ...any) (ConfigVersion, error) {
	v, err := scanVersion(a.db.QueryRow(`SELECT `+versionCols+`, config FROM config_versions `+where, args...), true)
	if errors.Is(err, sql.ErrNoRows) {
		return ConfigVersion{}, ErrNoVersion
	}
	return v, err
}

// VersionByID returns one version with its Config, or ErrNoVersion.
func (a *ApplyDB) VersionByID(id int64) (ConfigVersion, error) {
	return a.oneVersion(`WHERE id = ?`, id)
}

// LatestVersion returns the newest version with its Config, or ErrNoVersion.
func (a *ApplyDB) LatestVersion() (ConfigVersion, error) {
	return a.oneVersion(`ORDER BY id DESC LIMIT 1`)
}

// AddAdminAction records an administrative action. A zero At means now.
func (a *ApplyDB) AddAdminAction(x AdminAction) error {
	_, err := a.db.Exec(`INSERT INTO admin_actions (at, caller, action, reason, detail, via, exe_version)
		VALUES (?,?,?,?,?,?,?)`, nanos(x.At), x.Caller, x.Action, x.Reason, x.Detail, x.Via, x.ExeVersion)
	return err
}

// AdminActions lists recorded actions, oldest first.
func (a *ApplyDB) AdminActions() ([]AdminAction, error) {
	rows, err := a.db.Query(`SELECT id, at, caller, action, reason, detail, via, exe_version FROM admin_actions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminAction
	for rows.Next() {
		var x AdminAction
		var ns int64
		if err := rows.Scan(&x.ID, &ns, &x.Caller, &x.Action, &x.Reason, &x.Detail, &x.Via, &x.ExeVersion); err != nil {
			return nil, err
		}
		x.At = time.Unix(0, ns).UTC()
		out = append(out, x)
	}
	return out, rows.Err()
}
