package state

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/hashstore"
)

// Mode is the enforcement mode.
type Mode string

const (
	ModeReportOnly Mode = "report-only"
	ModeAuto       Mode = "auto"
	ModeEnforced   Mode = "enforced"
)

// Flag status values.
const (
	StatusFlagged       = "flagged"
	StatusEnforceFailed = "enforce_failed"
	StatusClosed        = "closed"
)

// MaxExceptionDuration is the longest an exception may last.
const MaxExceptionDuration = 365 * 24 * time.Hour

// ErrExists is returned when flagging an account that already has an open flag.
var ErrExists = errors.New("state: open flag already exists")

// Flag is a ledger row.
type Flag struct {
	GUID           ad.GUID
	SAM            string
	FlaggedAt      time.Time
	OrigPwdLastSet int64 // FILETIME
	ExpiresAt      time.Time
	Offences       int
	Status         string // flagged | enforce_failed | closed
	CloseReason    string // set by CloseFlag
	ClosedAt       time.Time
	// GroupOnly marks a privileged flag whose expiry could not be forced
	// (pwdLastSet = 0 denied): it is in the rotate group only and the
	// audit retries the write.
	GroupOnly bool
}

// Queued is a backlog queue entry.
type Queued struct {
	GUID       ad.GUID
	PwdLastSet int64 // FILETIME
}

// Exception exempts an account from enforcement until Expires.
type Exception struct {
	GUID    ad.GUID
	Owner   string
	Reason  string
	Created time.Time
	Expires time.Time
}

// AuditDB is audit.db.
type AuditDB struct{ db *sql.DB }

// OpenAudit opens audit.db. Read-only opens never create or migrate the file
// and every write fails. Only the audit service and administrators open it.
func OpenAudit(path string, readOnly bool) (*AuditDB, error) {
	db, err := open(path, readOnly, auditMigrations)
	if err != nil {
		return nil, err
	}
	return &AuditDB{db}, nil
}

func (a *AuditDB) Close() error { return a.db.Close() }

func validStatus(s string) bool {
	return s == StatusFlagged || s == StatusEnforceFailed || s == StatusClosed
}

// Flag inserts a new ledger row. A previously closed row for the same account
// is replaced (a fresh flag cycle); an open row yields ErrExists.
func (a *AuditDB) Flag(f Flag) error {
	if !validStatus(f.Status) {
		return fmt.Errorf("state: invalid flag status %q", f.Status)
	}
	res, err := a.db.Exec(`INSERT INTO flags (guid, sam, flagged_at, orig_pwd_last_set, expires_at, offences, status, close_reason, closed_at, group_only)
		VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(guid) DO UPDATE SET sam=excluded.sam, flagged_at=excluded.flagged_at,
			orig_pwd_last_set=excluded.orig_pwd_last_set, expires_at=excluded.expires_at,
			offences=excluded.offences, status=excluded.status,
			close_reason=excluded.close_reason, closed_at=excluded.closed_at, group_only=excluded.group_only
		WHERE flags.status = 'closed'`,
		f.GUID[:], f.SAM, ts(f.FlaggedAt), f.OrigPwdLastSet, ts(f.ExpiresAt), f.Offences, f.Status, f.CloseReason, ts(f.ClosedAt), f.GroupOnly)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrExists
	}
	return nil
}

const flagCols = `guid, sam, flagged_at, orig_pwd_last_set, expires_at, offences, status, close_reason, closed_at, group_only`

func scanFlag(sc interface{ Scan(...any) error }) (Flag, error) {
	var f Flag
	var g []byte
	var fa, ea, ca int64
	if err := sc.Scan(&g, &f.SAM, &fa, &f.OrigPwdLastSet, &ea, &f.Offences, &f.Status, &f.CloseReason, &ca, &f.GroupOnly); err != nil {
		return f, err
	}
	var err error
	if f.GUID, err = guidOf(g); err != nil {
		return f, err
	}
	f.FlaggedAt, f.ExpiresAt, f.ClosedAt = fromTS(fa), fromTS(ea), fromTS(ca)
	return f, nil
}

// Flags returns the open ledger rows (status flagged or enforce_failed),
// oldest first. Closed rows are reachable through FlagOf.
func (a *AuditDB) Flags() ([]Flag, error) {
	rows, err := a.db.Query(`SELECT ` + flagCols + ` FROM flags WHERE status <> 'closed' ORDER BY flagged_at, guid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Flag
	for rows.Next() {
		f, err := scanFlag(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// FlagOf returns the ledger row for g in any status, or nil if there is none.
func (a *AuditDB) FlagOf(g ad.GUID) (*Flag, error) {
	f, err := scanFlag(a.db.QueryRow(`SELECT `+flagCols+` FROM flags WHERE guid = ?`, g[:]))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// UpdateFlag rewrites the mutable fields of an existing row (sam, expiry,
// offences, status, group_only). flagged_at and the original pwdLastSet
// never change.
func (a *AuditDB) UpdateFlag(f Flag) error {
	if !validStatus(f.Status) {
		return fmt.Errorf("state: invalid flag status %q", f.Status)
	}
	res, err := a.db.Exec(`UPDATE flags SET sam=?, expires_at=?, offences=?, status=?, group_only=? WHERE guid=?`,
		f.SAM, ts(f.ExpiresAt), f.Offences, f.Status, f.GroupOnly, f.GUID[:])
	return affected(res, err)
}

// RebaseFlag starts a new grace period on an open row after a repeat
// offence: flagged_at and expires_at move and offences is set. The original
// pwdLastSet is kept.
func (a *AuditDB) RebaseFlag(g ad.GUID, flaggedAt, expiresAt time.Time, offences int) error {
	res, err := a.db.Exec(`UPDATE flags SET flagged_at=?, expires_at=?, offences=? WHERE guid=? AND status <> 'closed'`,
		ts(flaggedAt), ts(expiresAt), offences, g[:])
	return affected(res, err)
}

// CloseFlag marks the row closed and records the reason.
func (a *AuditDB) CloseFlag(g ad.GUID, reason string) error {
	res, err := a.db.Exec(`UPDATE flags SET status='closed', close_reason=?, closed_at=? WHERE guid=?`,
		reason, time.Now().UnixNano(), g[:])
	return affected(res, err)
}

// FlagsChangedSince counts ledger rows flagged or closed after t.
func (a *AuditDB) FlagsChangedSince(t time.Time) (int, error) {
	var n int
	err := a.db.QueryRow(`SELECT COUNT(*) FROM flags WHERE flagged_at > ? OR closed_at > ?`, ts(t), ts(t)).Scan(&n)
	return n, err
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Enqueue adds an account to the backlog queue (or refreshes its pwdLastSet).
func (a *AuditDB) Enqueue(g ad.GUID, pwdLastSet int64) error {
	_, err := a.db.Exec(`INSERT INTO queue (guid, pwd_last_set) VALUES (?,?)
		ON CONFLICT(guid) DO UPDATE SET pwd_last_set=excluded.pwd_last_set`, g[:], pwdLastSet)
	return err
}

// Dequeue removes and returns up to n queued accounts, oldest pwdLastSet first.
func (a *AuditDB) Dequeue(n int) ([]Queued, error) {
	tx, err := a.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT guid, pwd_last_set FROM queue ORDER BY pwd_last_set, guid LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	var out []Queued
	for rows.Next() {
		var q Queued
		var b []byte
		if err := rows.Scan(&b, &q.PwdLastSet); err != nil {
			rows.Close()
			return nil, err
		}
		if q.GUID, err = guidOf(b); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, q)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, q := range out {
		if _, err := tx.Exec(`DELETE FROM queue WHERE guid = ?`, q.GUID[:]); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

// Exceptions returns the exceptions still valid at now (Expires after now).
func (a *AuditDB) Exceptions(now time.Time) ([]Exception, error) {
	rows, err := a.db.Query(`SELECT guid, owner, reason, created, expires FROM exceptions WHERE expires > ? ORDER BY expires, guid`, now.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Exception
	for rows.Next() {
		var e Exception
		var b []byte
		var c, x int64
		if err := rows.Scan(&b, &e.Owner, &e.Reason, &c, &x); err != nil {
			return nil, err
		}
		if e.GUID, err = guidOf(b); err != nil {
			return nil, err
		}
		e.Created, e.Expires = fromTS(c), fromTS(x)
		out = append(out, e)
	}
	return out, rows.Err()
}

// AddException stores an exception, replacing any existing one for the
// account. It rejects an empty owner or reason, Expires <= Created, and a
// span over 365 days.
func (a *AuditDB) AddException(e Exception) error {
	switch {
	case e.Owner == "" || e.Reason == "":
		return errors.New("state: exception needs an owner and a reason")
	case !e.Expires.After(e.Created):
		return errors.New("state: exception expiry must be after its creation")
	case e.Expires.Sub(e.Created) > MaxExceptionDuration:
		return errors.New("state: exception may last at most 365 days")
	}
	_, err := a.db.Exec(`INSERT OR REPLACE INTO exceptions (guid, owner, reason, created, expires) VALUES (?,?,?,?,?)`,
		e.GUID[:], e.Owner, e.Reason, e.Created.UnixNano(), e.Expires.UnixNano())
	return err
}

// RemoveException deletes the exception for g.
func (a *AuditDB) RemoveException(g ad.GUID) error {
	res, err := a.db.Exec(`DELETE FROM exceptions WHERE guid = ?`, g[:])
	return affected(res, err)
}

// Mode returns the enforcement mode and the consecutive clean-run count.
func (a *AuditDB) Mode() (Mode, int, error) {
	var m string
	var n int
	if err := a.db.QueryRow(`SELECT mode, clean_runs FROM mode WHERE id = 1`).Scan(&m, &n); err != nil {
		return "", 0, err
	}
	return Mode(m), n, nil
}

// SetMode switches mode, resets the clean-run counter and records who and why
// in mode_history.
func (a *AuditDB) SetMode(m Mode, by, reason string) error {
	if m != ModeReportOnly && m != ModeAuto && m != ModeEnforced {
		return fmt.Errorf("state: invalid mode %q", m)
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE mode SET mode=?, clean_runs=0 WHERE id=1`, string(m)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO mode_history (at, mode, by, reason) VALUES (?,?,?,?)`,
		time.Now().UnixNano(), string(m), by, reason); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordRun updates the clean-run counter: +1 for a clean run, reset to 0
// otherwise. It returns the new count.
func (a *AuditDB) RecordRun(clean bool) (int, error) {
	q := `UPDATE mode SET clean_runs = 0 WHERE id = 1 RETURNING clean_runs`
	if clean {
		q = `UPDATE mode SET clean_runs = clean_runs + 1 WHERE id = 1 RETURNING clean_runs`
	}
	var n int
	err := a.db.QueryRow(q).Scan(&n)
	return n, err
}

// BacklogDone reports whether the first enforced (backlog) run has been
// completed. It survives mode changes.
func (a *AuditDB) BacklogDone() (bool, error) {
	var n int
	err := a.db.QueryRow(`SELECT backlog_done FROM mode WHERE id = 1`).Scan(&n)
	return n != 0, err
}

// SetBacklogDone records whether the backlog run has been completed. SetMode
// never changes it.
func (a *AuditDB) SetBacklogDone(done bool) error {
	v := 0
	if done {
		v = 1
	}
	_, err := a.db.Exec(`UPDATE mode SET backlog_done = ? WHERE id = 1`, v)
	return err
}

// LastBreachedCount returns the number of breached, unflagged accounts seen
// by the last complete run; ok is false when none has been recorded.
func (a *AuditDB) LastBreachedCount() (n int, ok bool, err error) {
	var v sql.NullInt64
	if err := a.db.QueryRow(`SELECT last_breached_count FROM mode WHERE id = 1`).Scan(&v); err != nil {
		return 0, false, err
	}
	return int(v.Int64), v.Valid, nil
}

// SetLastBreachedCount records the breached, unflagged count of a complete run.
func (a *AuditDB) SetLastBreachedCount(n int) error {
	_, err := a.db.Exec(`UPDATE mode SET last_breached_count = ? WHERE id = 1`, n)
	return err
}

// LastNightly returns the start time of the last completed nightly audit, or
// the zero time if none has been recorded.
func (a *AuditDB) LastNightly() (time.Time, error) {
	var n int64
	if err := a.db.QueryRow(`SELECT last_nightly FROM mode WHERE id = 1`).Scan(&n); err != nil {
		return time.Time{}, err
	}
	return fromTS(n), nil
}

// SetLastNightly records the start time of a completed nightly audit.
func (a *AuditDB) SetLastNightly(t time.Time) error {
	_, err := a.db.Exec(`UPDATE mode SET last_nightly = ? WHERE id = 1`, ts(t))
	return err
}

// StoreBaseline is the last hash store the audit accepted.
type StoreBaseline struct {
	Version    string
	Count      uint64
	PrefixBits int
	At         time.Time // when the audit accepted it
}

// StoreBaseline returns the recorded baseline; ok is false when none has
// been recorded (first run).
func (a *AuditDB) StoreBaseline() (b StoreBaseline, ok bool, err error) {
	var count, at int64
	err = a.db.QueryRow(`SELECT version, count, prefix_bits, accepted_at FROM store_baseline WHERE id = 1`).
		Scan(&b.Version, &count, &b.PrefixBits, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return StoreBaseline{}, false, nil
	}
	if err != nil {
		return StoreBaseline{}, false, err
	}
	if count < 0 {
		return StoreBaseline{}, false, fmt.Errorf("state: store baseline count %d is negative", count)
	}
	b.Count, b.At = uint64(count), fromTS(at)
	return b, true, nil
}

// SetStoreBaseline records b as the last accepted store.
func (a *AuditDB) SetStoreBaseline(b StoreBaseline) error {
	_, err := a.db.Exec(`INSERT INTO store_baseline (id, version, count, prefix_bits, accepted_at) VALUES (1, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET version = excluded.version, count = excluded.count,
		prefix_bits = excluded.prefix_bits, accepted_at = excluded.accepted_at`,
		b.Version, int64(b.Count), b.PrefixBits, ts(b.At))
	return err
}

// StoreVerified returns the audit's record of the last fully verified store
// version; ok is false when there is none.
func (a *AuditDB) StoreVerified() (v hashstore.Verified, ok bool, err error) {
	err = a.db.QueryRow(`SELECT version, ntlm_size, ntlm_mtime, ntlm_id, ntlm_sha256,
		index_size, index_mtime, index_id, index_sha256 FROM store_verified WHERE id = 1`).
		Scan(&v.Version, &v.NTLM.Size, &v.NTLM.ModTime, &v.NTLM.ID, &v.NTLMSHA,
			&v.Index.Size, &v.Index.ModTime, &v.Index.ID, &v.IndexSHA)
	if errors.Is(err, sql.ErrNoRows) {
		return hashstore.Verified{}, false, nil
	}
	if err != nil {
		return hashstore.Verified{}, false, err
	}
	return v, true, nil
}

// SetStoreVerified records v as the last fully verified store version.
func (a *AuditDB) SetStoreVerified(v hashstore.Verified) error {
	_, err := a.db.Exec(`INSERT INTO store_verified (id, version, ntlm_size, ntlm_mtime, ntlm_id, ntlm_sha256,
		index_size, index_mtime, index_id, index_sha256) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET version = excluded.version, ntlm_size = excluded.ntlm_size,
		ntlm_mtime = excluded.ntlm_mtime, ntlm_id = excluded.ntlm_id, ntlm_sha256 = excluded.ntlm_sha256,
		index_size = excluded.index_size, index_mtime = excluded.index_mtime, index_id = excluded.index_id,
		index_sha256 = excluded.index_sha256`,
		v.Version, v.NTLM.Size, v.NTLM.ModTime, v.NTLM.ID, v.NTLMSHA,
		v.Index.Size, v.Index.ModTime, v.Index.ID, v.IndexSHA)
	return err
}

// ModeChange is one mode_history row.
type ModeChange struct {
	At         time.Time
	Mode       Mode
	By, Reason string
}

// ModeHistory returns every recorded mode change, oldest first.
func (a *AuditDB) ModeHistory() ([]ModeChange, error) {
	rows, err := a.db.Query(`SELECT at, mode, by, reason FROM mode_history ORDER BY at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ModeChange
	for rows.Next() {
		var m ModeChange
		var at int64
		var mode string
		if err := rows.Scan(&at, &mode, &m.By, &m.Reason); err != nil {
			return nil, err
		}
		m.At, m.Mode = fromTS(at), Mode(mode)
		out = append(out, m)
	}
	return out, rows.Err()
}

// ExceptionRecord is an exception as history shows it: the account is named
// by sAMAccountName when the flags ledger still knows it, never by GUID.
type ExceptionRecord struct {
	Created       time.Time
	Owner, Reason string
	SAM           string // empty when unknown
}

// AllExceptions returns every exception, expired ones included, oldest
// created first.
func (a *AuditDB) AllExceptions() ([]ExceptionRecord, error) {
	rows, err := a.db.Query(`SELECT e.created, e.owner, e.reason, COALESCE(f.sam, '')
		FROM exceptions e LEFT JOIN flags f ON f.guid = e.guid ORDER BY e.created, e.guid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExceptionRecord
	for rows.Next() {
		var r ExceptionRecord
		var c int64
		if err := rows.Scan(&c, &r.Owner, &r.Reason, &r.SAM); err != nil {
			return nil, err
		}
		r.Created = fromTS(c)
		out = append(out, r)
	}
	return out, rows.Err()
}
