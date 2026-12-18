package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func samplePause() PauseState {
	return PauseState{Since: t0, Until: t0.Add(2 * time.Hour), By: `CORP\admin`, Reason: "maint"}
}

func TestSetPauseAndActive(t *testing.T) {
	a, _ := newAudit(t)
	want := samplePause()
	if err := a.SetPause(want); err != nil {
		t.Fatal(err)
	}
	got, err := a.Pause(t0.Add(time.Hour))
	if err != nil || got == nil || *got != want {
		t.Fatalf("Pause = %+v, %v; want %+v", got, err, want)
	}
	h, err := a.PauseHistory()
	if err != nil || len(h) != 1 || h[0].Action != "pause" || h[0].By != want.By || !h[0].Until.Equal(want.Until) {
		t.Fatalf("history %+v, %v", h, err)
	}
}

func TestPauseExpiredIsInactive(t *testing.T) {
	a, _ := newAudit(t)
	if err := a.SetPause(samplePause()); err != nil {
		t.Fatal(err)
	}
	if p, err := a.Pause(t0.Add(2 * time.Hour)); err != nil || p != nil {
		t.Fatalf("Pause at until = %+v, %v", p, err)
	}
	if p, err := a.PauseRow(); err != nil || p == nil {
		t.Fatalf("PauseRow = %+v, %v", p, err)
	}
}

func TestSetPauseRejects(t *testing.T) {
	a, _ := newAudit(t)
	base := samplePause()
	bad := map[string]PauseState{}
	p := base
	p.Until = p.Since
	bad["until == since"] = p
	p = base
	p.Until = p.Since.Add(-time.Minute)
	bad["until < since"] = p
	p = base
	p.Until = p.Since.Add(MaxPause + time.Second)
	bad["too long"] = p
	p = base
	p.By = ""
	bad["empty by"] = p
	p = base
	p.Reason = ""
	bad["empty reason"] = p
	for name, p := range bad {
		if err := a.SetPause(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if r, err := a.PauseRow(); err != nil || r != nil {
		t.Fatalf("row stored: %+v, %v", r, err)
	}
	if h, _ := a.PauseHistory(); len(h) != 0 {
		t.Fatalf("history %+v", h)
	}
	ok := base
	ok.Until = ok.Since.Add(MaxPause)
	if err := a.SetPause(ok); err != nil {
		t.Fatalf("exactly MaxPause: %v", err)
	}
}

func TestClearPause(t *testing.T) {
	a, _ := newAudit(t)
	if err := a.SetPause(samplePause()); err != nil {
		t.Fatal(err)
	}
	if err := a.ClearPause("other", "bob", "x", t0.Add(time.Hour)); err == nil {
		t.Fatal("action other accepted")
	}
	if r, _ := a.PauseRow(); r == nil {
		t.Fatal("row removed by rejected action")
	}
	if err := a.ClearPause("resume", `CORP\bob`, "done", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r, err := a.PauseRow(); err != nil || r != nil {
		t.Fatalf("row %+v, %v", r, err)
	}
	h, err := a.PauseHistory()
	if err != nil || len(h) != 2 || h[0].Action != "pause" || h[1].Action != "resume" || h[1].By != `CORP\bob` || h[1].Reason != "done" || !h[1].At.Equal(t0.Add(time.Hour)) {
		t.Fatalf("history %+v, %v", h, err)
	}
	if err := a.ClearPause("resume", "bob", "again", t0); !errors.Is(err, ErrNotPaused) {
		t.Fatalf("second clear: %v", err)
	}
	if h, _ := a.PauseHistory(); len(h) != 2 {
		t.Fatalf("history grew: %+v", h)
	}
	if err := a.SetPause(samplePause()); err != nil {
		t.Fatal(err)
	}
	if err := a.ClearPause("expired", "audit", "lapsed", t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestPauseMigrationOnExistingDB(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.db")
	db, err := openMode(p, false, auditMigrations[:6], "WAL")
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	a, err := OpenAudit(p, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if pz, err := a.Pause(t0); err != nil || pz != nil {
		t.Fatalf("Pause = %+v, %v", pz, err)
	}
	if v, err := SchemaVersion(p); err != nil || v != len(auditMigrations) || v < 7 {
		t.Fatalf("schema %d, %v", v, err)
	}
}

func TestSnapshotCarriesPause(t *testing.T) {
	a, _ := newAudit(t)
	want := samplePause()
	if err := a.SetPause(want); err != nil {
		t.Fatal(err)
	}
	now := t0.Add(time.Hour)
	s, err := a.Snapshot(now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Pause == nil || s.Pause.By != want.By || s.Pause.Reason != want.Reason || !s.Pause.Since.Equal(want.Since) || !s.Pause.Until.Equal(want.Until) {
		t.Fatalf("pause %+v", s.Pause)
	}
	if !s.Paused(now) || s.Paused(want.Until) {
		t.Fatal("Paused wrong")
	}
	var none Snapshot
	if none.Paused(now) {
		t.Fatal("nil pause reports paused")
	}
}

func TestSnapshotNoPauseKeyWhenInactive(t *testing.T) {
	a, _ := newAudit(t)
	s, err := a.Snapshot(t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(s); bytes.Contains(b, []byte(`"pause"`)) {
		t.Fatalf("no row: %s", b)
	}
	if err := a.SetPause(samplePause()); err != nil {
		t.Fatal(err)
	}
	s, err = a.Snapshot(t0.Add(3*time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(s); bytes.Contains(b, []byte(`"pause"`)) {
		t.Fatalf("expired row: %s", b)
	}
}

func TestReadSnapshotRejectsBadPause(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	mk := func(since, until time.Time, by, reason string) string {
		pj, _ := json.Marshal(SnapshotPause{Since: since, Until: until, By: by, Reason: reason})
		return `{"version":1,"written_at":"` + now.Format(time.RFC3339) + `","mode":"report-only","clean_runs":0,"backlog_done":false,"last_nightly":"0001-01-01T00:00:00Z","pause":` + string(pj) + `,"flags":[]}`
	}
	cases := map[string]struct {
		doc string
		ok  bool
	}{
		"good":          {mk(now, now.Add(time.Hour), "alice", "maint"), true},
		"max":           {mk(now, now.Add(MaxPause), "alice", "maint"), true},
		"too far":       {mk(now, now.Add(MaxPause+snapshotSkew+time.Minute), "alice", "maint"), false},
		"until=since":   {mk(now, now, "alice", "maint"), false},
		"until<since":   {mk(now, now.Add(-time.Hour), "alice", "maint"), false},
		"control in by": {mk(now, now.Add(time.Hour), "al\x1bice", "maint"), false},
		"control in re": {mk(now, now.Add(time.Hour), "alice", "a\nb"), false},
	}
	dir := t.TempDir()
	for name, c := range cases {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		if err := os.WriteFile(p, []byte(c.doc), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := ReadSnapshot(p, now)
		if c.ok && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !c.ok && !errors.Is(err, ErrBadSnapshot) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

func TestExpirePause(t *testing.T) {
	a, _ := newAudit(t)
	// No row: nothing to do, no error.
	if p, exp, err := a.ExpirePause(t0, "adhibp-audit"); err != nil || p != nil || exp {
		t.Fatalf("no row: %+v, %v, %v", p, exp, err)
	}
	want := samplePause()
	if err := a.SetPause(want); err != nil {
		t.Fatal(err)
	}
	// Active row: returned and kept.
	p, exp, err := a.ExpirePause(t0.Add(time.Hour), "adhibp-audit")
	if err != nil || exp || p == nil || *p != want {
		t.Fatalf("active: %+v, %v, %v", p, exp, err)
	}
	if r, _ := a.PauseRow(); r == nil {
		t.Fatal("active row deleted")
	}
	// Lapsed row: deleted, with an expired history row.
	p, exp, err = a.ExpirePause(t0.Add(2*time.Hour), "adhibp-audit")
	if err != nil || !exp || p != nil {
		t.Fatalf("expired: %+v, %v, %v", p, exp, err)
	}
	if r, _ := a.PauseRow(); r != nil {
		t.Fatalf("expired row kept: %+v", r)
	}
	h, _ := a.PauseHistory()
	if len(h) != 2 || h[1].Action != "expired" || !h[1].Until.Equal(want.Until) || !h[1].At.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("history %+v", h)
	}
	// A second call finds nothing.
	if p, exp, err := a.ExpirePause(t0.Add(3*time.Hour), "adhibp-audit"); err != nil || p != nil || exp {
		t.Fatalf("after expiry: %+v, %v, %v", p, exp, err)
	}
}

// SetPause refuses what the snapshot validator refuses: a pause published
// with a line separator would make every snapshot unusable to the sync.
func TestSetPauseRefusesControlCharacters(t *testing.T) {
	a, _ := newAudit(t)
	for _, r := range []string{"a\nb", "a\tb", "a\u2028b", "a\u2029b", "a\u0085b", "a\x7fb"} {
		p := samplePause()
		p.Reason = r
		if err := a.SetPause(p); err == nil {
			t.Errorf("reason %q accepted", r)
		}
		p = samplePause()
		p.By = r
		if err := a.SetPause(p); err == nil {
			t.Errorf("by %q accepted", r)
		}
	}
	if r, err := a.PauseRow(); err != nil || r != nil {
		t.Fatalf("row stored: %+v, %v", r, err)
	}
	for _, r := range []string{"a\u2028b", "a\nb", "ok", "caf\u00e9"} {
		if got, want := HasControl(r), r != "ok" && r != "caf\u00e9"; got != want {
			t.Errorf("HasControl(%q) = %v", r, got)
		}
	}
}

// Right after an upgrade audit.db is still at schema 6 until something opens
// it read-write; a read-only open (history --all, the dashboard) must see no
// pause rather than fail and drop every other ledger row (Fable R3 review M4).
func TestPauseReadsOnSchema6(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := open(path, false, auditMigrations[:6])
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	a, err := OpenAudit(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if h, err := a.PauseHistory(); err != nil || len(h) != 0 {
		t.Fatalf("PauseHistory on schema 6: %+v %v", h, err)
	}
	if p, err := a.PauseRow(); err != nil || p != nil {
		t.Fatalf("PauseRow on schema 6: %+v %v", p, err)
	}
}

// The audit's ExpirePause and the CLI's pause run in different processes on
// the same audit.db. A pause committed between ExpirePause's read and its
// delete must not fail the nightly with "database is locked" (Fable R3
// review M5): the expiry takes the write lock before it reads.
func TestExpirePauseRacesPause(t *testing.T) {
	a, p := newAudit(t)
	b, err := OpenAudit(p, false)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 400; i++ {
			at := t0.Add(time.Duration(i) * time.Minute)
			_ = b.SetPause(PauseState{Since: at.Add(-time.Hour), Until: at.Add(-time.Second), By: "alice", Reason: "x"})
		}
	}()
	for i := 0; i < 400; i++ {
		if _, _, err := a.ExpirePause(t0.Add(time.Duration(i)*time.Minute), "adhibp-audit"); err != nil {
			t.Fatalf("ExpirePause %d: %v", i, err)
		}
	}
	<-done
}

// resume (ClearPause) races the audit's own writes to audit.db the same way
// ExpirePause did: it takes the write lock first (Fable v2.3.1 review M6).
func TestClearPauseRacesWriter(t *testing.T) {
	a, p := newAudit(t)
	b, err := OpenAudit(p, false)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 400; i++ {
			at := t0.Add(time.Duration(i) * time.Minute)
			_ = b.SetPause(PauseState{Since: at, Until: at.Add(time.Hour), By: "alice", Reason: "x"})
		}
	}()
	for i := 0; i < 400; i++ {
		if err := a.ClearPause("resume", "bob", "done", t0.Add(time.Duration(i)*time.Minute)); err != nil && !errors.Is(err, ErrNotPaused) {
			t.Fatalf("ClearPause %d: %v", i, err)
		}
	}
	<-done
}
