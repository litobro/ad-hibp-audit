package state

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// MaxPause is the longest a single pause may last.
const MaxPause = 7 * 24 * time.Hour

// ErrNotPaused is returned by ClearPause when no pause row exists.
var ErrNotPaused = errors.New("state: not paused")

// PauseState is the operator's pause of the nightly pipeline.
type PauseState struct {
	Since, Until time.Time
	By, Reason   string
}

// PauseRow returns the stored pause whatever its Until, or nil if none. The
// audit uses it to detect a pause that has lapsed.
func (a *AuditDB) PauseRow() (*PauseState, error) {
	var since, until int64
	p := &PauseState{}
	err := a.db.QueryRow(`SELECT since, until, by, reason FROM pause WHERE id = 1`).Scan(&since, &until, &p.By, &p.Reason)
	if errors.Is(err, sql.ErrNoRows) || noTable(err, "pause") {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.Since, p.Until = fromTS(since), fromTS(until)
	return p, nil
}

// Pause returns the active pause (Until after now), or nil.
func (a *AuditDB) Pause(now time.Time) (*PauseState, error) {
	p, err := a.PauseRow()
	if err != nil || p == nil || !p.Until.After(now) {
		return nil, err
	}
	return p, nil
}

// SetPause replaces the pause row and records a "pause" in pause_history, in
// one transaction. It is an error if Until is not after Since, the span is
// over MaxPause, or By or Reason is empty or holds a control character
// (HasControl).
func (a *AuditDB) SetPause(p PauseState) error {
	switch {
	case !p.Until.After(p.Since):
		return errors.New("state: pause until must be after since")
	case p.Until.Sub(p.Since) > MaxPause:
		return fmt.Errorf("state: pause is longer than %s", MaxPause)
	case p.By == "" || p.Reason == "":
		return errors.New("state: pause needs a by and a reason")
	case HasControl(p.By) || HasControl(p.Reason):
		// The snapshot validator refuses them: the sync would find every
		// snapshot unusable for as long as the pause lasts.
		return errors.New("state: pause by and reason must not contain control characters")
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO pause (id, since, until, by, reason) VALUES (1,?,?,?,?)
		ON CONFLICT (id) DO UPDATE SET since = excluded.since, until = excluded.until, by = excluded.by, reason = excluded.reason`,
		ts(p.Since), ts(p.Until), p.By, p.Reason); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO pause_history (at, action, until, by, reason) VALUES (?,?,?,?,?)`,
		ts(p.Since), "pause", ts(p.Until), p.By, p.Reason); err != nil {
		return err
	}
	return tx.Commit()
}

// ClearPause deletes the pause row and records action ("resume" or "expired")
// in pause_history, in one transaction. It returns ErrNotPaused if there is
// no row.
func (a *AuditDB) ClearPause(action, by, reason string, at time.Time) error {
	if action != "resume" && action != "expired" {
		return fmt.Errorf("state: invalid pause action %q", action)
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Delete first, like ExpirePause: the transaction takes the write lock
	// before it reads, so a concurrent write cannot make it fail at once.
	var until int64
	err = tx.QueryRow(`DELETE FROM pause WHERE id = 1 RETURNING until`).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotPaused
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO pause_history (at, action, until, by, reason) VALUES (?,?,?,?,?)`,
		ts(at), action, until, by, reason); err != nil {
		return err
	}
	return tx.Commit()
}

// ExpirePause deletes the pause row if its Until is not after at and records
// an "expired" change by by, all in one transaction, so a pause or resume
// landing at the same moment is never lost or misrecorded. The transaction
// starts with the delete, so it takes the write lock (waiting out the busy
// timeout) before it reads: a deferred transaction that read first could not
// upgrade to a write after another connection committed, and failed the
// nightly with "database is locked". It returns the row if it is still
// active, expired=true if it was cleared, and (nil, false, nil) if there is
// no row.
func (a *AuditDB) ExpirePause(at time.Time, by string) (active *PauseState, expired bool, err error) {
	tx, err := a.db.Begin()
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	var until int64
	err = tx.QueryRow(`DELETE FROM pause WHERE id = 1 AND until <= ? RETURNING until`, ts(at)).Scan(&until)
	switch {
	case err == nil:
		if _, err := tx.Exec(`INSERT INTO pause_history (at, action, until, by, reason) VALUES (?,?,?,?,?)`,
			ts(at), "expired", until, by, ""); err != nil {
			return nil, false, err
		}
		if err := tx.Commit(); err != nil {
			return nil, false, err
		}
		return nil, true, nil
	case !errors.Is(err, sql.ErrNoRows):
		return nil, false, err
	}
	var since int64
	p := &PauseState{}
	err = tx.QueryRow(`SELECT since, until, by, reason FROM pause WHERE id = 1`).Scan(&since, &until, &p.By, &p.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	p.Since, p.Until = fromTS(since), fromTS(until)
	return p, false, nil
}

// PauseChange is one pause_history row.
type PauseChange struct {
	At, Until          time.Time
	Action, By, Reason string
}

// PauseHistory returns every recorded pause change, oldest first.
func (a *AuditDB) PauseHistory() ([]PauseChange, error) {
	rows, err := a.db.Query(`SELECT at, action, until, by, reason FROM pause_history ORDER BY at, id`)
	if noTable(err, "pause_history") {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PauseChange
	for rows.Next() {
		var c PauseChange
		var at, until int64
		if err := rows.Scan(&at, &c.Action, &until, &c.By, &c.Reason); err != nil {
			return nil, err
		}
		c.At, c.Until = fromTS(at), fromTS(until)
		out = append(out, c)
	}
	return out, rows.Err()
}

// noTable reports whether err says table does not exist: a read-only open of
// an audit.db still at schema 6 (before anything opened it read-write after
// an upgrade to schema 7) has no pause tables, and that means no pause.
func noTable(err error, table string) bool {
	return err != nil && strings.Contains(err.Error(), "no such table: "+table)
}
