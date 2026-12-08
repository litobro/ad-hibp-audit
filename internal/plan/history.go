package plan

import (
	"errors"
	"fmt"

	"github.com/litobro/ad-hibp-audit/internal/state"
)

// ErrHistoryUnavailable means apply history cannot be read or written now:
// the registry is held or admin\ does not exist yet (no file is opened or
// created in either case), apply.db was migrated by a newer build, or (for
// an admin-action note only) apply.db does not exist or has no history
// tables yet.
var ErrHistoryUnavailable = errors.New("plan: apply history is not available yet")

// historyOpen says how withHistory opens apply.db.
type historyOpen int

const (
	// historyRead reads history: a missing apply.db, or one at a schema from
	// before history, is an empty history (fn gets nil).
	historyRead historyOpen = iota
	// historyNote writes an admin_actions row: it never creates or migrates
	// apply.db, so a file without the history tables gets no row.
	historyNote
	// historyRecord records a config version: it creates apply.db if missing
	// and migrates it. Only apply, rollback and plan's baseline record.
	historyRecord
)

// withHistory runs fn against apply.db after the same verify and recover
// steps Register uses, opening and closing the database for the call.
//
// Only historyRecord migrates. Reads and admin-action notes open the file
// as it is (state.OpenApplyExisting): a rollback restores an older build
// and its apply.db, and that build refuses a schema it does not know, so
// nothing but a recorded config version may move the schema on. A schema
// newer than this build is ErrHistoryUnavailable for reads and notes alike.
func (r *ApplyRegistry) withHistory(how historyOpen, fn func(*state.ApplyDB) error) error {
	if r.held {
		return ErrHistoryUnavailable
	}
	dir, err := r.Host.PathInfo(adminDir(r.Host.Root()))
	if err != nil {
		return err
	}
	if !dir.Exists {
		return ErrHistoryUnavailable
	}
	if err := r.verify(); err != nil {
		return err
	}
	ok, err := exists(r.Path)
	if err != nil {
		return err
	}
	if ok {
		if err := r.recover(); err != nil {
			return err
		}
	} else {
		if sides, err := r.sidesPresent(); err != nil {
			return err
		} else if sides {
			return fmt.Errorf("%w: side files of %s exist without it (plan again to move them aside)", ErrUntrustedRegistry, r.Path)
		}
		switch how {
		case historyRead:
			return fn(nil)
		case historyNote:
			return fmt.Errorf("%w: %s does not exist", ErrHistoryUnavailable, r.Path)
		}
		if err := createAdminOwned(r.Path); err != nil {
			return fmt.Errorf("create %s: %w", r.Path, err)
		}
	}
	if how == historyRecord {
		db, err := state.OpenApply(r.Path)
		if err != nil {
			return err
		}
		defer db.Close()
		return fn(db)
	}
	db, err := state.OpenApplyExisting(r.Path)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.HasHistory(); err != nil {
		if errors.Is(err, state.ErrNoHistoryTables) && how == historyRead {
			return fn(nil)
		}
		return fmt.Errorf("%w: %w", ErrHistoryUnavailable, err)
	}
	return fn(db)
}

// AddVersion records a config version and returns its id.
func (r *ApplyRegistry) AddVersion(v state.ConfigVersion) (id int64, err error) {
	err = r.withHistory(historyRecord, func(db *state.ApplyDB) (e error) { id, e = db.AddVersion(v); return })
	return
}

// Versions lists versions newest first (Config left nil).
func (r *ApplyRegistry) Versions(limit int) (out []state.ConfigVersion, err error) {
	err = r.withHistory(historyRead, func(db *state.ApplyDB) (e error) {
		if db != nil {
			out, e = db.Versions(limit)
		}
		return
	})
	return
}

// VersionByID returns one version, or state.ErrNoVersion.
func (r *ApplyRegistry) VersionByID(id int64) (v state.ConfigVersion, err error) {
	err = r.withHistory(historyRead, func(db *state.ApplyDB) (e error) {
		if db == nil {
			return state.ErrNoVersion
		}
		v, e = db.VersionByID(id)
		return
	})
	return
}

// LatestVersion returns the newest version, or state.ErrNoVersion.
func (r *ApplyRegistry) LatestVersion() (v state.ConfigVersion, err error) {
	err = r.withHistory(historyRead, func(db *state.ApplyDB) (e error) {
		if db == nil {
			return state.ErrNoVersion
		}
		v, e = db.LatestVersion()
		return
	})
	return
}

// AddAdminAction records an administrative action. It never creates or
// migrates apply.db: with no history tables yet (an older build's file)
// it writes nothing and returns ErrHistoryUnavailable; the 1900 event
// remains the record.
func (r *ApplyRegistry) AddAdminAction(x state.AdminAction) error {
	return r.withHistory(historyNote, func(db *state.ApplyDB) error { return db.AddAdminAction(x) })
}

// AdminActions lists recorded actions, oldest first.
func (r *ApplyRegistry) AdminActions() (out []state.AdminAction, err error) {
	err = r.withHistory(historyRead, func(db *state.ApplyDB) (e error) {
		if db != nil {
			out, e = db.AdminActions()
		}
		return
	})
	return
}
