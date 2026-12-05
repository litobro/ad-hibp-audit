package state

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSnapshotRoundTrip(t *testing.T) {
	a, _ := newAudit(t)
	now := time.Now().UTC().Truncate(time.Second)
	if err := a.Flag(Flag{GUID: g(7), SAM: "alice", FlaggedAt: now.Add(-time.Hour), OrigPwdLastSet: 123, ExpiresAt: now.Add(14 * 24 * time.Hour), Status: StatusFlagged}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetLastNightly(now.Add(-2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	snap, err := a.Snapshot(now, map[string]int{"flagged": 1})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "snapshot.json")
	prepared := ""
	if err := WriteSnapshot(p, snap, func(tmp string) error { prepared = tmp; return nil }); err != nil {
		t.Fatal(err)
	}
	if prepared == "" || filepath.Dir(prepared) != filepath.Dir(p) {
		t.Fatalf("prepare got %q", prepared)
	}
	back, err := ReadSnapshot(p, now)
	if err != nil {
		t.Fatal(err)
	}
	f := back.FlagOf(g(7))
	if f == nil || f.SAM != "alice" || f.OrigPwdLastSet != 123 || !f.FlaggedAt.Equal(now.Add(-time.Hour)) || !back.LastNightly.Equal(now.Add(-2*time.Hour)) || back.Mode != ModeReportOnly {
		t.Fatalf("back %+v flag %+v", back, f)
	}
	if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
		t.Fatalf("temporary file left: %v", ents)
	}
}

func TestReadSnapshotRejectsBadInput(t *testing.T) {
	now := time.Now().UTC()
	good := `{"version":1,"written_at":"` + now.Format(time.RFC3339) + `","mode":"report-only","clean_runs":0,"backlog_done":false,"last_nightly":"0001-01-01T00:00:00Z","flags":[]}`
	future := now.Add(time.Hour).Format(time.RFC3339)
	cases := map[string]string{
		"good":          good,
		"unknown field": strings.Replace(good, `"flags"`, `"hashes":[],"flags"`, 1),
		"version":       strings.Replace(good, `"version":1`, `"version":2`, 1),
		"mode":          strings.Replace(good, `report-only`, `off`, 1),
		"future":        strings.Replace(good, `"last_nightly":"0001-01-01T00:00:00Z"`, `"last_nightly":"`+future+`"`, 1),
		"bad guid":      strings.Replace(good, `"flags":[]`, `"flags":[{"guid":"zz","sam":"a","flagged_at":"2026-01-01T00:00:00Z","orig_pwd_last_set":0,"expires_at":"2026-01-01T00:00:00Z","offences":0,"status":"flagged"}]`, 1),
		"closed status": strings.Replace(good, `"flags":[]`, `"flags":[{"guid":"00000000000000000000000000000001","sam":"a","flagged_at":"2026-01-01T00:00:00Z","orig_pwd_last_set":0,"expires_at":"2026-01-01T00:00:00Z","offences":0,"status":"closed"}]`, 1),
		"trailing":      good + `{}`,
		"trailing junk": good + ` x`,
		"trailing ws":   good + " \n",
		"control sam":   strings.Replace(good, `"flags":[]`, `"flags":[{"guid":"00000000000000000000000000000001","sam":"a\u000ab","flagged_at":"2026-01-01T00:00:00Z","orig_pwd_last_set":0,"expires_at":"2026-01-01T00:00:00Z","offences":0,"status":"flagged"}]`, 1),
	}
	dir := t.TempDir()
	for name, body := range cases {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_"))
		os.WriteFile(p, []byte(body), 0o600)
		_, err := ReadSnapshot(p, now)
		ok := name == "good" || name == "trailing ws"
		if ok != (err == nil) {
			t.Errorf("%s: err = %v", name, err)
		}
		if !ok && !errors.Is(err, ErrBadSnapshot) {
			t.Errorf("%s: not ErrBadSnapshot: %v", name, err)
		}
	}
	big := filepath.Join(dir, "big")
	os.WriteFile(big, make([]byte, MaxSnapshotBytes+1), 0o600)
	if _, err := ReadSnapshot(big, now); !errors.Is(err, ErrBadSnapshot) {
		t.Errorf("oversized: %v", err)
	}
	if _, err := ReadSnapshot(filepath.Join(dir, "missing"), now); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
}
