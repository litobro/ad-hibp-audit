package state

import (
	"bytes"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/hashstore"
)

func g(b byte) (x ad.GUID) { x[0] = b; return }

func newAudit(t *testing.T) (*AuditDB, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "audit.db")
	a, err := OpenAudit(p, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	return a, p
}

func TestAuditReadOnlyRejectsWrite(t *testing.T) {
	a, p := newAudit(t) // writer stays open: read-only must coexist (WAL)
	if err := a.Flag(Flag{GUID: g(1), SAM: "u", Status: StatusFlagged}); err != nil {
		t.Fatal(err)
	}
	if err := a.Enqueue(g(6), 1); err != nil {
		t.Fatal(err)
	}
	ro, err := OpenAudit(p, true)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	fl, err := ro.Flags()
	if err != nil || len(fl) != 1 {
		t.Fatalf("ro read: %v %v", fl, err)
	}
	now := time.Now()
	writes := map[string]error{
		"Flag":    ro.Flag(Flag{GUID: g(2), Status: StatusFlagged}),
		"Update":  ro.UpdateFlag(Flag{GUID: g(1), Status: StatusFlagged}),
		"Close":   ro.CloseFlag(g(1), "x"),
		"Enqueue": ro.Enqueue(g(3), 1),
		"AddExc":  ro.AddException(Exception{GUID: g(4), Owner: "o", Reason: "r", Created: now, Expires: now.Add(time.Hour)}),
		"SetMode": ro.SetMode(ModeAuto, "a", "b"),
		"Rebase":  ro.RebaseFlag(g(1), now, now, 1),
		"Backlog": ro.SetBacklogDone(true),
	}
	_, writes["RecordRun"] = ro.RecordRun(true)
	_, writes["Dequeue"] = ro.Dequeue(1)
	for name, err := range writes {
		if err == nil {
			t.Errorf("%s succeeded on read-only handle", name)
		}
	}
	// the writer is still able to write after the ro handle was used
	if err := a.Enqueue(g(5), 1); err != nil {
		t.Fatal(err)
	}
}

func TestDequeueOldestFirst(t *testing.T) {
	a, _ := newAudit(t)
	for i, v := range []int64{300, 100, 200} {
		if err := a.Enqueue(g(byte(i+1)), v); err != nil {
			t.Fatal(err)
		}
	}
	got, err := a.Dequeue(2)
	if err != nil || len(got) != 2 || got[0].PwdLastSet != 100 || got[1].PwdLastSet != 200 {
		t.Fatalf("got %v %v", got, err)
	}
	got, _ = a.Dequeue(5)
	if len(got) != 1 || got[0].PwdLastSet != 300 {
		t.Fatalf("remaining %v", got)
	}
}

func TestExceptionMax365(t *testing.T) {
	a, _ := newAudit(t)
	now := time.Now()
	e := Exception{GUID: g(1), Owner: "o", Reason: "r", Created: now, Expires: now.Add(365 * 24 * time.Hour)}
	if err := a.AddException(e); err != nil {
		t.Fatalf("365d must pass: %v", err)
	}
	e.Expires = now.Add(365*24*time.Hour + time.Nanosecond)
	if err := a.AddException(e); err == nil {
		t.Error("365d+1ns accepted")
	}
	e.Expires = now
	if err := a.AddException(e); err == nil {
		t.Error("expires == created accepted")
	}
	e.Expires = now.Add(-time.Hour)
	if err := a.AddException(e); err == nil {
		t.Error("expires before created accepted")
	}
	e.Expires, e.Owner = now.Add(time.Hour), ""
	if err := a.AddException(e); err == nil {
		t.Error("empty owner accepted")
	}
}

func TestExpiredExceptionNotReturned(t *testing.T) {
	a, _ := newAudit(t)
	now := time.Now()
	a.AddException(Exception{GUID: g(1), Owner: "o", Reason: "old", Created: now.Add(-48 * time.Hour), Expires: now.Add(-time.Hour)})
	a.AddException(Exception{GUID: g(2), Owner: "o", Reason: "live", Created: now, Expires: now.Add(time.Hour)})
	got, err := a.Exceptions(now)
	if err != nil || len(got) != 1 || got[0].GUID != g(2) || got[0].Owner != "o" {
		t.Fatalf("got %v %v", got, err)
	}
	if err := a.RemoveException(g(2)); err != nil {
		t.Fatal(err)
	}
	if got, _ = a.Exceptions(now); len(got) != 0 {
		t.Fatalf("after remove: %v", got)
	}
}

func TestRecordRunResetsOnUnclean(t *testing.T) {
	a, _ := newAudit(t)
	for want := 1; want <= 2; want++ {
		if n, err := a.RecordRun(true); err != nil || n != want {
			t.Fatalf("clean: %d %v", n, err)
		}
	}
	if n, err := a.RecordRun(false); err != nil || n != 0 {
		t.Fatalf("unclean: %d %v", n, err)
	}
	if m, n, _ := a.Mode(); m != ModeReportOnly || n != 0 {
		t.Fatalf("mode %s %d", m, n)
	}
}

func TestModeHistoryAndPersistence(t *testing.T) {
	a, p := newAudit(t)
	a.RecordRun(true)
	if err := a.SetMode(ModeEnforced, "CORP\\admin", "go live"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetMode("bogus", "a", "b"); err == nil {
		t.Error("bogus mode accepted")
	}
	var by, reason string
	if err := a.db.QueryRow(`SELECT by, reason FROM mode_history`).Scan(&by, &reason); err != nil || by != "CORP\\admin" || reason != "go live" {
		t.Fatalf("history %q %q %v", by, reason, err)
	}
	a.Close()
	b, err := OpenAudit(p, false) // reopen: migrations idempotent
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if m, _, _ := b.Mode(); m != ModeEnforced {
		t.Fatalf("mode %s", m)
	}
}

func TestFlagLifecycle(t *testing.T) {
	a, _ := newAudit(t)
	at := time.Date(2026, 12, 4, 1, 2, 3, 456, time.UTC)
	f := Flag{GUID: g(1), SAM: "jdoe", FlaggedAt: at, OrigPwdLastSet: 133000000000000000, ExpiresAt: at.Add(72 * time.Hour), Status: StatusFlagged}
	if err := a.Flag(f); err != nil {
		t.Fatal(err)
	}
	if err := a.Flag(f); err != ErrExists {
		t.Fatalf("duplicate flag: %v", err)
	}
	got, err := a.FlagOf(g(1))
	if err != nil || got == nil || !got.FlaggedAt.Equal(at) || got.OrigPwdLastSet != f.OrigPwdLastSet {
		t.Fatalf("FlagOf %+v %v", got, err)
	}
	f.Offences, f.Status = 1, StatusEnforceFailed
	if err := a.UpdateFlag(f); err != nil {
		t.Fatal(err)
	}
	if fl, _ := a.Flags(); len(fl) != 1 || fl[0].Offences != 1 || fl[0].Status != StatusEnforceFailed {
		t.Fatalf("flags %+v", fl)
	}
	if err := a.CloseFlag(g(1), "cleared"); err != nil {
		t.Fatal(err)
	}
	if fl, _ := a.Flags(); len(fl) != 0 {
		t.Fatalf("closed flag listed: %+v", fl)
	}
	if c, _ := a.FlagOf(g(1)); c.Status != StatusClosed || c.CloseReason != "cleared" {
		t.Fatalf("closed %+v", c)
	}
	if err := a.Flag(f); err != nil { // re-flag after close starts a new cycle
		t.Fatalf("reflag: %v", err)
	}
	if nf, err := a.FlagOf(g(9)); nf != nil || err != nil {
		t.Fatalf("missing: %v %v", nf, err)
	}
	if err := a.CloseFlag(g(9), "x"); err != ErrNotFound {
		t.Fatalf("close missing: %v", err)
	}
}

func TestRegistryRoundTrip(t *testing.T) {
	s, err := OpenState(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Register("group", "HIBP-Rotate", g(1), true); err != nil {
		t.Fatal(err)
	}
	if err := s.Register("gpo", "adhibp", g(2), false); err != nil {
		t.Fatal(err)
	}
	if err := s.Register("group", "HIBP-Rotate", g(1), false); err != nil { // upsert
		t.Fatal(err)
	}
	got, err := s.Registry()
	if err != nil || len(got) != 2 || got[0].Name != "HIBP-Rotate" || got[0].GUID != g(1) || got[0].Adopted || got[1].Kind != "gpo" {
		t.Fatalf("got %+v %v", got, err)
	}
	now := time.Now()
	if err := s.RecordSyncRun(SyncRun{Started: now, Finished: now, Version: "v1", Added: 3}); err != nil {
		t.Fatal(err)
	}
}

func TestBacklogDoneSurvivesModeChanges(t *testing.T) {
	a, p := newAudit(t)
	if done, err := a.BacklogDone(); err != nil || done {
		t.Fatalf("initial: %v %v", done, err)
	}
	if err := a.SetBacklogDone(true); err != nil {
		t.Fatal(err)
	}
	for _, m := range []Mode{ModeReportOnly, ModeEnforced, ModeAuto, ModeEnforced} {
		if err := a.SetMode(m, "a", "b"); err != nil {
			t.Fatal(err)
		}
		if done, _ := a.BacklogDone(); !done {
			t.Fatalf("SetMode(%s) reset backlog_done", m)
		}
	}
	a.Close()
	b, err := OpenAudit(p, false)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if done, _ := b.BacklogDone(); !done {
		t.Fatal("backlog_done not persisted")
	}
	if err := b.SetBacklogDone(false); err != nil {
		t.Fatal(err)
	}
	if done, _ := b.BacklogDone(); done {
		t.Fatal("SetBacklogDone(false) ignored")
	}
}

func TestRebaseFlag(t *testing.T) {
	a, _ := newAudit(t)
	at := time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)
	if err := a.Flag(Flag{GUID: g(1), SAM: "u", FlaggedAt: at, OrigPwdLastSet: 77, ExpiresAt: at, Status: StatusFlagged}); err != nil {
		t.Fatal(err)
	}
	nt := at.Add(48 * time.Hour)
	if err := a.RebaseFlag(g(1), nt, nt.Add(14*24*time.Hour), 1); err != nil {
		t.Fatal(err)
	}
	f, _ := a.FlagOf(g(1))
	if !f.FlaggedAt.Equal(nt) || !f.ExpiresAt.Equal(nt.Add(14*24*time.Hour)) || f.Offences != 1 || f.OrigPwdLastSet != 77 || f.Status != StatusFlagged {
		t.Fatalf("rebased %+v", f)
	}
	a.CloseFlag(g(1), "x")
	if err := a.RebaseFlag(g(1), nt, nt, 2); err != ErrNotFound {
		t.Fatalf("rebase closed row: %v", err)
	}
}

func TestLastBreachedCount(t *testing.T) {
	a, _ := newAudit(t)
	if _, ok, err := a.LastBreachedCount(); err != nil || ok {
		t.Fatalf("initial: %v %v", ok, err)
	}
	if err := a.SetLastBreachedCount(42); err != nil {
		t.Fatal(err)
	}
	if n, ok, _ := a.LastBreachedCount(); !ok || n != 42 {
		t.Fatalf("got %d %v", n, ok)
	}
}

func TestMigrationV2BackfillsBacklogDone(t *testing.T) {
	cases := []struct {
		name  string
		setup string
		want  bool
	}{
		{"enforced", `UPDATE mode SET mode='enforced'`, true},
		{"enforced with flags", `UPDATE mode SET mode='enforced'; INSERT INTO flags (guid, sam, flagged_at, orig_pwd_last_set, expires_at, status) VALUES (x'01000000000000000000000000000000','u',1,1,1,'closed')`, true},
		{"report-only with a flag", `INSERT INTO flags (guid, sam, flagged_at, orig_pwd_last_set, expires_at, status) VALUES (x'01000000000000000000000000000000','u',1,1,1,'flagged')`, true},
		{"fresh report-only", ``, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "audit.db")
			db, err := open(p, false, auditMigrations[:1]) // a v1 database
			if err != nil {
				t.Fatal(err)
			}
			if c.setup != "" {
				if _, err := db.Exec(c.setup); err != nil {
					t.Fatal(err)
				}
			}
			db.Close()
			a, err := OpenAudit(p, false) // migrates to the current version
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			if done, err := a.BacklogDone(); err != nil || done != c.want {
				t.Fatalf("backlog_done = %v (%v), want %v", done, err, c.want)
			}
			if _, ok, _ := a.LastBreachedCount(); ok {
				t.Fatal("last_breached_count set by migration")
			}
		})
	}
}

func TestJournalModes(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenState(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a, err := OpenApply(filepath.Join(dir, "apply.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	for db, want := range map[interface{ QueryRow(string, ...any) *sql.Row }]string{s.db: "wal", a.db: "delete"} {
		var m string
		if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&m); err != nil || m != want {
			t.Fatalf("journal_mode = %q, want %q, %v", m, want, err)
		}
	}
}

func TestStoreBaseline(t *testing.T) {
	a, p := newAudit(t)
	if _, ok, err := a.StoreBaseline(); err != nil || ok {
		t.Fatalf("initial: %v %v", ok, err)
	}
	at := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	b := StoreBaseline{Version: "20261203T001500Z", Count: 1_000_000_000, PrefixBits: 20, At: at}
	if err := a.SetStoreBaseline(b); err != nil {
		t.Fatal(err)
	}
	b.Version, b.Count = "20261204T001500Z", 1_000_000_001
	if err := a.SetStoreBaseline(b); err != nil { // replaces the one row
		t.Fatal(err)
	}
	a.Close()
	a, err := OpenAudit(p, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	got, ok, err := a.StoreBaseline()
	if err != nil || !ok || got.Version != b.Version || got.Count != b.Count || got.PrefixBits != 20 || !got.At.Equal(at) {
		t.Fatalf("got %+v %v %v", got, ok, err)
	}
}

func TestFlagGroupOnlyRoundTrip(t *testing.T) {
	a, _ := newAudit(t)
	at := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	if err := a.Flag(Flag{GUID: g(1), SAM: "u", FlaggedAt: at, ExpiresAt: at, Status: StatusFlagged, GroupOnly: true}); err != nil {
		t.Fatal(err)
	}
	f, _ := a.FlagOf(g(1))
	if f == nil || !f.GroupOnly {
		t.Fatalf("flag = %+v, want GroupOnly", f)
	}
	f.GroupOnly = false
	if err := a.UpdateFlag(*f); err != nil {
		t.Fatal(err)
	}
	if fs, _ := a.Flags(); len(fs) != 1 || fs[0].GroupOnly {
		t.Fatalf("flags = %+v, want GroupOnly cleared", fs)
	}
}

// The audit's record of a fully verified store version (test-run fix item 6).
func TestStoreVerified(t *testing.T) {
	a, _ := newAudit(t)
	if _, ok, err := a.StoreVerified(); err != nil || ok {
		t.Fatalf("fresh db: ok=%v err=%v", ok, err)
	}
	v := hashstore.Verified{Version: "20261203T001500Z",
		NTLM:    hashstore.FileIdentity{Size: 32 << 30, ModTime: 1764720000000000000, ID: "1a2b3c4d:0000000100000002"},
		Index:   hashstore.FileIdentity{Size: 4 << 20, ModTime: 1764720000000000001, ID: "1a2b3c4d:0000000100000003"},
		NTLMSHA: strings.Repeat("ab", 32), IndexSHA: strings.Repeat("cd", 32)}
	if err := a.SetStoreVerified(v); err != nil {
		t.Fatal(err)
	}
	got, ok, err := a.StoreVerified()
	if err != nil || !ok || got != v {
		t.Fatalf("got %+v ok=%v err=%v", got, ok, err)
	}
	v.Version = "20261204T001500Z"
	if err := a.SetStoreVerified(v); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := a.StoreVerified(); got != v {
		t.Fatalf("not replaced: %+v", got)
	}
}

func TestApplyMigration2(t *testing.T) {
	p := filepath.Join(t.TempDir(), "apply.db")
	old, err := openMode(p, false, applyMigrations[:1], "DELETE")
	if err != nil {
		t.Fatal(err)
	}
	if err := register(old, "path", "x", g(7), false); err != nil {
		t.Fatal(err)
	}
	old.Close()

	a, err := OpenApply(p)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if objs, err := a.Registry(); err != nil || len(objs) != 1 || objs[0].Name != "x" {
		t.Fatalf("registry after migration: %v %v", objs, err)
	}
	id, err := a.AddVersion(ConfigVersion{Kind: "apply", Config: []byte("a: 1\n")})
	if err != nil {
		t.Fatal(err)
	}
	v, err := a.VersionByID(id)
	if err != nil || string(v.Config) != "a: 1\n" {
		t.Fatalf("read back: %+v %v", v, err)
	}
}

func TestVersionRoundTrip(t *testing.T) {
	a, err := OpenApply(filepath.Join(t.TempDir(), "apply.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := a.LatestVersion(); !errors.Is(err, ErrNoVersion) {
		t.Fatalf("empty latest: %v", err)
	}
	if _, err := a.VersionByID(1); !errors.Is(err, ErrNoVersion) {
		t.Fatalf("missing id: %v", err)
	}
	cfg := []byte("domains: []\n")
	at := time.Unix(1700000000, 5).UTC()
	id1, err := a.AddVersion(ConfigVersion{ID: 99, AppliedAt: at, Caller: `CORP\admin`, Reason: "r", Kind: "apply",
		ExeVersion: "1.0.0", Config: cfg, SHA256: "ab", PlanSummary: "s", Baseline: true})
	if err != nil || id1 != 1 {
		t.Fatalf("first: %d %v", id1, err)
	}
	id2, err := a.AddVersion(ConfigVersion{Kind: "rollback", Config: []byte("b")})
	if err != nil || id2 != 2 {
		t.Fatalf("second: %d %v", id2, err)
	}
	if l, err := a.LatestVersion(); err != nil || l.ID != 2 || string(l.Config) != "b" {
		t.Fatalf("latest: %+v %v", l, err)
	}
	v, err := a.VersionByID(1)
	if err != nil || !bytes.Equal(v.Config, cfg) || !v.AppliedAt.Equal(at) || v.AppliedAt.Location() != time.UTC ||
		v.Caller != `CORP\admin` || !v.Baseline || v.SHA256 != "ab" || v.PlanSummary != "s" || v.ExeVersion != "1.0.0" {
		t.Fatalf("by id: %+v %v", v, err)
	}
	if l, err := a.Versions(1); err != nil || len(l) != 1 || l[0].ID != 2 || l[0].Config != nil {
		t.Fatalf("limit 1: %+v %v", l, err)
	}
	if l, err := a.Versions(0); err != nil || len(l) != 2 || l[0].ID != 2 || l[1].ID != 1 {
		t.Fatalf("all: %+v %v", l, err)
	}
	if _, err := a.AddVersion(ConfigVersion{Kind: "bogus", Config: cfg}); err == nil {
		t.Fatal("kind outside VersionKinds accepted")
	}
	for _, k := range VersionKinds {
		if _, err := a.AddVersion(ConfigVersion{Kind: k, Config: cfg}); err != nil {
			t.Fatalf("kind %s: %v", k, err)
		}
	}
}

func TestAdminActionsOrder(t *testing.T) {
	a, err := OpenApply(filepath.Join(t.TempDir(), "apply.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	for i, act := range []string{"first", "second", "third"} {
		if err := a.AddAdminAction(AdminAction{At: time.Unix(int64(100-i), 0), Caller: "c", Action: act, Reason: "r", Detail: "d", Via: "cli", ExeVersion: "v"}); err != nil {
			t.Fatal(err)
		}
	}
	l, err := a.AdminActions()
	if err != nil || len(l) != 3 || l[0].Action != "first" || l[2].Action != "third" || l[0].Via != "cli" || l[0].ID != 1 {
		t.Fatalf("order: %+v %v", l, err)
	}
}

func TestModeHistoryReader(t *testing.T) {
	a, _ := newAudit(t)
	if got, err := a.ModeHistory(); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
	a.SetMode(ModeEnforced, "CORP\\a", "go live")
	a.SetMode(ModeReportOnly, "CORP\\b", "back off")
	got, err := a.ModeHistory()
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if got[0].Mode != ModeEnforced || got[0].By != "CORP\\a" || got[0].Reason != "go live" || got[1].Mode != ModeReportOnly {
		t.Fatalf("order/fields: %+v", got)
	}
	if got[0].At.IsZero() || got[1].At.Before(got[0].At) {
		t.Fatalf("times: %+v", got)
	}
}

func TestAllExceptionsIncludesExpiredAndSAM(t *testing.T) {
	a, _ := newAudit(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	a.AddException(Exception{GUID: g(1), Owner: "o1", Reason: "old", Created: now.Add(-48 * time.Hour), Expires: now.Add(-time.Hour)})
	a.AddException(Exception{GUID: g(2), Owner: "o2", Reason: "live", Created: now, Expires: now.Add(time.Hour)})
	a.Flag(Flag{GUID: g(2), SAM: "jdoe", FlaggedAt: now, ExpiresAt: now.Add(time.Hour), Status: StatusFlagged})
	got, err := a.AllExceptions()
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if got[0].Reason != "old" || got[0].SAM != "" || got[1].Owner != "o2" || got[1].SAM != "jdoe" {
		t.Fatalf("%+v", got)
	}
	if !got[0].Created.Equal(now.Add(-48 * time.Hour)) {
		t.Fatalf("created %v", got[0].Created)
	}
}

func TestFlagsChangedSince(t *testing.T) {
	a, p := newAudit(t)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for i, at := range []time.Time{t0.Add(-time.Hour), t0.Add(-time.Minute), t0.Add(time.Hour)} {
		if err := a.Flag(Flag{GUID: g(byte(i + 1)), SAM: "u", FlaggedAt: at, Status: StatusFlagged}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.CloseFlag(g(2), "changed"); err != nil { // closed now: after t0
		t.Fatal(err)
	}
	ro, err := OpenAudit(p, true)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if n, err := ro.FlagsChangedSince(t0); err != nil || n != 2 {
		t.Fatalf("since t0: %d %v, want 2", n, err)
	}
	if n, err := ro.FlagsChangedSince(time.Now().Add(time.Hour)); err != nil || n != 0 {
		t.Fatalf("since the future: %d %v", n, err)
	}
}
