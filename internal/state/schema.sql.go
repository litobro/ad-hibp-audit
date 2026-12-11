package state

// Schema migrations. Index i holds the statements for version i+1. Time values
// are stored as int64 Unix nanoseconds (UTC); pwdLastSet as int64 FILETIME;
// GUIDs as 16-byte BLOBs. No NT hashes are stored in either database.

var stateMigrations = []string{`
CREATE TABLE registry (
	kind    TEXT NOT NULL,
	name    TEXT NOT NULL,
	guid    BLOB NOT NULL CHECK (length(guid) = 16),
	adopted INTEGER NOT NULL DEFAULT 0,
	created INTEGER NOT NULL,
	PRIMARY KEY (kind, name)
);
CREATE TABLE sync_runs (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	started    INTEGER NOT NULL,
	finished   INTEGER NOT NULL,
	version    TEXT NOT NULL,
	added      INTEGER NOT NULL,
	removed    INTEGER NOT NULL,
	gaps       INTEGER NOT NULL,
	aborted    INTEGER NOT NULL,
	detail     TEXT NOT NULL
);
`}

var auditMigrations = []string{`
CREATE TABLE flags (
	guid             BLOB PRIMARY KEY CHECK (length(guid) = 16),
	sam              TEXT NOT NULL,
	flagged_at       INTEGER NOT NULL,
	orig_pwd_last_set INTEGER NOT NULL,
	expires_at       INTEGER NOT NULL,
	offences         INTEGER NOT NULL DEFAULT 0,
	status           TEXT NOT NULL CHECK (status IN ('flagged','enforce_failed','closed')),
	close_reason     TEXT NOT NULL DEFAULT '',
	closed_at        INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE queue (
	guid         BLOB PRIMARY KEY CHECK (length(guid) = 16),
	pwd_last_set INTEGER NOT NULL
);
CREATE INDEX queue_order ON queue (pwd_last_set, guid);
CREATE TABLE exceptions (
	guid    BLOB PRIMARY KEY CHECK (length(guid) = 16),
	owner   TEXT NOT NULL,
	reason  TEXT NOT NULL,
	created INTEGER NOT NULL,
	expires INTEGER NOT NULL
);
CREATE TABLE mode (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	mode       TEXT NOT NULL,
	clean_runs INTEGER NOT NULL
);
INSERT INTO mode (id, mode, clean_runs) VALUES (1, 'report-only', 0);
CREATE TABLE mode_history (
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	at      INTEGER NOT NULL,
	mode    TEXT NOT NULL,
	by      TEXT NOT NULL,
	reason  TEXT NOT NULL
);
`, `
ALTER TABLE mode ADD COLUMN backlog_done INTEGER NOT NULL DEFAULT 0;
ALTER TABLE mode ADD COLUMN last_breached_count INTEGER;
-- An existing database that already enforces (or has ever flagged) has had
-- its backlog run: never make its next run a breaker-exempt backlog run.
UPDATE mode SET backlog_done = 1 WHERE mode = 'enforced' OR EXISTS (SELECT 1 FROM flags);
`, `
-- Start time of the last completed nightly audit (Unix ns, 0 = never). The
-- audit service uses it to pick Nightly or Recheck; the sync service reads it
-- to detect a missed nightly start.
ALTER TABLE mode ADD COLUMN last_nightly INTEGER NOT NULL DEFAULT 0;
`, `
-- The last hash store the audit accepted. The 90% shrink check and the
-- rollback check compare against this row, which only the audit writes,
-- rather than against hashes\previous, which the sync identity controls.
CREATE TABLE store_baseline (
	id          INTEGER PRIMARY KEY CHECK (id = 1),
	version     TEXT NOT NULL,
	count       INTEGER NOT NULL,
	prefix_bits INTEGER NOT NULL,
	accepted_at INTEGER NOT NULL
);
`, `
-- 1 when a privileged flag's pwdLastSet = 0 write was denied and the
-- account was only added to the rotate group: the audit retries the write.
ALTER TABLE flags ADD COLUMN group_only INTEGER NOT NULL DEFAULT 0;
`, `
-- The last store version whose files the audit hashed in full and found to
-- match their manifest SHA-256 sums, with the files' identities (size, last
-- write time, file system ID) at the time. A later run of the same version
-- with the same identities skips the 32 GB hash. Only the audit writes it.
CREATE TABLE store_verified (
	id            INTEGER PRIMARY KEY CHECK (id = 1),
	version       TEXT NOT NULL,
	ntlm_size     INTEGER NOT NULL,
	ntlm_mtime    INTEGER NOT NULL,
	ntlm_id       TEXT NOT NULL,
	ntlm_sha256   TEXT NOT NULL,
	index_size    INTEGER NOT NULL,
	index_mtime   INTEGER NOT NULL,
	index_id      TEXT NOT NULL,
	index_sha256  TEXT NOT NULL
);
`, `
-- The operator's pause of the nightly pipeline (sync and audit): at most one
-- row. Until is when it lapses on its own; pause_history is the record of
-- every pause, resume and lapse.
CREATE TABLE pause (
	id     INTEGER PRIMARY KEY CHECK (id = 1),
	since  INTEGER NOT NULL,
	until  INTEGER NOT NULL,
	by     TEXT NOT NULL,
	reason TEXT NOT NULL
);
CREATE TABLE pause_history (
	id     INTEGER PRIMARY KEY AUTOINCREMENT,
	at     INTEGER NOT NULL,
	action TEXT NOT NULL CHECK (action IN ('pause','resume','expired')),
	until  INTEGER NOT NULL,
	by     TEXT NOT NULL,
	reason TEXT NOT NULL
);
`}
