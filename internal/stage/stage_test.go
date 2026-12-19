package stage

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

const (
	day    = 24 * time.Hour
	minute = time.Minute
)

func TestWeakensTable(t *testing.T) {
	cases := []struct {
		name     string
		attr     string
		old, new ad.PSOSettings
		want     bool
	}{
		{"minlen lower", "msDS-MinimumPasswordLength", ad.PSOSettings{MinLength: 14}, ad.PSOSettings{MinLength: 12}, true},
		{"minlen higher", "msDS-MinimumPasswordLength", ad.PSOSettings{MinLength: 12}, ad.PSOSettings{MinLength: 14}, false},
		{"minlen same", "msDS-MinimumPasswordLength", ad.PSOSettings{MinLength: 12}, ad.PSOSettings{MinLength: 12}, false},
		{"history lower", "msDS-PasswordHistoryLength", ad.PSOSettings{History: 24}, ad.PSOSettings{History: 0}, true},
		{"history higher", "msDS-PasswordHistoryLength", ad.PSOSettings{History: 0}, ad.PSOSettings{History: 24}, false},
		{"complexity off", "msDS-PasswordComplexityEnabled", ad.PSOSettings{Complexity: true}, ad.PSOSettings{}, true},
		{"complexity on", "msDS-PasswordComplexityEnabled", ad.PSOSettings{}, ad.PSOSettings{Complexity: true}, false},
		{"maxage longer", "msDS-MaximumPasswordAge", ad.PSOSettings{MaxAge: 90 * day}, ad.PSOSettings{MaxAge: 180 * day}, true},
		{"maxage shorter", "msDS-MaximumPasswordAge", ad.PSOSettings{MaxAge: 180 * day}, ad.PSOSettings{MaxAge: 90 * day}, false},
		{"maxage to zero", "msDS-MaximumPasswordAge", ad.PSOSettings{MaxAge: 90 * day}, ad.PSOSettings{}, true},
		{"maxage from zero", "msDS-MaximumPasswordAge", ad.PSOSettings{}, ad.PSOSettings{MaxAge: 90 * day}, false},
		{"minage lower", "msDS-MinimumPasswordAge", ad.PSOSettings{MinAge: 2 * day}, ad.PSOSettings{MinAge: day}, true},
		{"minage higher", "msDS-MinimumPasswordAge", ad.PSOSettings{MinAge: day}, ad.PSOSettings{MinAge: 2 * day}, false},
		{"threshold to zero", "msDS-LockoutThreshold", ad.PSOSettings{LockoutThreshold: 6}, ad.PSOSettings{}, true},
		{"threshold from zero", "msDS-LockoutThreshold", ad.PSOSettings{}, ad.PSOSettings{LockoutThreshold: 6}, false},
		{"threshold higher", "msDS-LockoutThreshold", ad.PSOSettings{LockoutThreshold: 5}, ad.PSOSettings{LockoutThreshold: 10}, true},
		{"threshold lower", "msDS-LockoutThreshold", ad.PSOSettings{LockoutThreshold: 10}, ad.PSOSettings{LockoutThreshold: 5}, false},
		{"duration shorter", "msDS-LockoutDuration", ad.PSOSettings{LockoutDuration: 30 * minute}, ad.PSOSettings{LockoutDuration: 15 * minute}, true},
		{"duration longer", "msDS-LockoutDuration", ad.PSOSettings{LockoutDuration: 15 * minute}, ad.PSOSettings{LockoutDuration: 30 * minute}, false},
		{"duration from zero", "msDS-LockoutDuration", ad.PSOSettings{}, ad.PSOSettings{LockoutDuration: 15 * minute}, true},
		{"duration to zero", "msDS-LockoutDuration", ad.PSOSettings{LockoutDuration: 15 * minute}, ad.PSOSettings{}, false},
		{"window shorter", "msDS-LockoutObservationWindow", ad.PSOSettings{LockoutWindow: 30 * minute}, ad.PSOSettings{LockoutWindow: 15 * minute}, true},
		{"window longer", "msDS-LockoutObservationWindow", ad.PSOSettings{LockoutWindow: 15 * minute}, ad.PSOSettings{LockoutWindow: 30 * minute}, false},
		{"unknown attr", "msDS-PasswordSettingsPrecedence", ad.PSOSettings{Precedence: 2}, ad.PSOSettings{Precedence: 1}, false},
	}
	for _, c := range cases {
		if got := Weakens(c.attr, c.old, c.new); got != c.want {
			t.Errorf("%s: Weakens = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestChangedAttrs(t *testing.T) {
	old := ad.PSOSettings{MinLength: 12, LockoutThreshold: 5, Precedence: 1}
	nw := ad.PSOSettings{MinLength: 14, LockoutThreshold: 0, Precedence: 9, Reversible: true}
	got := ChangedAttrs(old, nw)
	want := []string{"msDS-MinimumPasswordLength", "msDS-LockoutThreshold"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ChangedAttrs = %v, want %v", got, want)
	}
}

func sampleEntry(due time.Time) Entry {
	return Entry{
		ID: "s20261218T100000-ab12", Due: due, Created: due.Add(-48 * time.Hour),
		Caller: "alice", Reason: "test", ConfigSHA256: "00ff", Weaken: true,
		PSOs: []PSOChange{{
			Role: "baseline", GUID: "0123456789abcdef0123456789abcdef", Name: "pso-a", DN: "CN=pso-a,CN=PSC,DC=corp,DC=contoso,DC=com",
			Attrs:    []string{"msDS-MinimumPasswordLength"},
			Expected: ad.PSOSettings{MinLength: 14}, New: ad.PSOSettings{MinLength: 12},
		}},
	}
}

func memWrite(dst *[]byte) func(string, []byte) error {
	return func(_ string, b []byte) error { *dst = append([]byte(nil), b...); return nil }
}

func TestStagedRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "staged.json")
	due := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)
	s := Staged{Version: 1, Entries: []Entry{sampleEntry(due)}}
	var b []byte
	if err := WriteStaged(memWrite(&b), p, s); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadStaged(p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, s) {
		t.Errorf("round trip differs:\n got %+v\nwant %+v", got, s)
	}

	// unknown keys are refused
	bad := strings.Replace(string(b), `"version"`, `"extra": 1, "version"`, 1)
	os.WriteFile(p, []byte(bad), 0o600)
	if _, err := ReadStaged(p); err == nil {
		t.Error("unknown key accepted")
	}

	// missing file is empty
	e, err := ReadStaged(filepath.Join(dir, "nope.json"))
	if err != nil || len(e.Entries) != 0 {
		t.Errorf("missing: %+v, %v", e, err)
	}

	// invalid writes
	badAttr := Staged{Version: 1, Entries: []Entry{sampleEntry(due)}}
	badAttr.Entries[0].PSOs[0].Attrs = []string{"msDS-PasswordSettingsPrecedence"}
	nonUTC := Staged{Version: 1, Entries: []Entry{sampleEntry(due.In(time.FixedZone("x", 3600)))}}
	badVer := Staged{Version: 2, Entries: []Entry{sampleEntry(due)}}
	noID := Staged{Version: 1, Entries: []Entry{sampleEntry(due)}}
	noID.Entries[0].ID = ""
	for name, st := range map[string]Staged{"attr": badAttr, "non-utc": nonUTC, "version": badVer, "id": noID} {
		var out []byte
		if err := WriteStaged(memWrite(&out), p, st); err == nil {
			t.Errorf("%s: WriteStaged accepted", name)
		}
		if out != nil {
			t.Errorf("%s: wrote bytes despite invalid", name)
		}
	}
	werr := errors.New("boom")
	if err := WriteStaged(func(string, []byte) error { return werr }, p, s); !errors.Is(err, werr) {
		t.Errorf("write error not propagated: %v", err)
	}
}

func TestDueOf(t *testing.T) {
	a := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)
	b := a.Add(time.Hour)
	s := Staged{Version: 1, Entries: []Entry{sampleEntry(b), sampleEntry(a), sampleEntry(b)}}
	d := DueOf(s)
	if d.Version != 1 || !reflect.DeepEqual(d.Due, []time.Time{a, b}) {
		t.Errorf("DueOf = %+v", d)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "due.json")
	if got, err := ReadDue(p); err != nil || len(got.Due) != 0 {
		t.Errorf("missing due: %+v %v", got, err)
	}
	data := `{"version":1,"due":["2027-01-05T12:00:00Z"]}`
	os.WriteFile(p, []byte(data), 0o600)
	got, err := ReadDue(p)
	if err != nil || len(got.Due) != 1 || !got.Due[0].Equal(a) {
		t.Errorf("ReadDue = %+v %v", got, err)
	}
}

func TestReadPause(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "pause.json")
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

	if _, paused, err := ReadPauseAt(p, now); paused || err != nil {
		t.Errorf("missing: paused=%v err=%v", paused, err)
	}
	os.WriteFile(p, []byte(`{"until":"2027-01-02T00:00:00Z"}`), 0o600)
	until, paused, err := ReadPauseAt(p, now)
	if !paused || err != nil || !until.Equal(now.Add(day)) {
		t.Errorf("future: %v %v %v", until, paused, err)
	}
	os.WriteFile(p, []byte(`{"until":"2026-12-31T00:00:00Z"}`), 0o600)
	if _, paused, err := ReadPauseAt(p, now); paused || err != nil {
		t.Errorf("past: paused=%v err=%v", paused, err)
	}
	os.WriteFile(p, []byte(`{"until":"2027-01-01T00:00:00Z"}`), 0o600)
	if _, paused, err := ReadPauseAt(p, now); paused || err != nil {
		t.Errorf("until==now: paused=%v err=%v", paused, err)
	}
	os.WriteFile(p, []byte(`{}`), 0o600)
	if _, paused, err := ReadPauseAt(p, now); paused || err != nil {
		t.Errorf("zero: paused=%v err=%v", paused, err)
	}
	os.WriteFile(p, []byte(`garbage`), 0o600)
	if _, paused, err := ReadPauseAt(p, now); !paused || err == nil {
		t.Errorf("garbage: paused=%v err=%v", paused, err)
	}
	// exported form uses the real clock
	os.WriteFile(p, []byte(`{"until":"2999-01-01T00:00:00Z"}`), 0o600)
	if _, paused, _ := ReadPause(p); !paused {
		t.Error("ReadPause far future not paused")
	}
}

func TestEffective(t *testing.T) {
	cur := ad.PSOSettings{MinLength: 12, History: 10, Complexity: true}
	e := sampleEntry(time.Now().UTC())
	e.PSOs = append(e.PSOs, PSOChange{
		Role: "rotate", Attrs: []string{"msDS-PasswordHistoryLength"},
		Expected: ad.PSOSettings{History: 99}, New: ad.PSOSettings{History: 1},
	})
	got := Effective("baseline", cur, []Entry{e})
	want := ad.PSOSettings{MinLength: 14, History: 10, Complexity: true}
	if got != want {
		t.Errorf("baseline = %+v, want %+v", got, want)
	}
	got = Effective("rotate", cur, []Entry{e})
	want = ad.PSOSettings{MinLength: 12, History: 99, Complexity: true}
	if got != want {
		t.Errorf("rotate = %+v, want %+v", got, want)
	}
	if got := Effective("other", cur, []Entry{e}); got != cur {
		t.Errorf("other role changed: %+v", got)
	}
	if got := Effective("baseline", cur, nil); got != cur {
		t.Errorf("no pending changed: %+v", got)
	}
}

func TestReadResultsTornLine(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "results.jsonl")
	if rs, err := ReadResults(p); err != nil || len(rs) != 0 {
		t.Errorf("missing: %v %v", rs, err)
	}
	at := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)
	r1 := Result{ID: "a", At: at, Outcome: "applied", Before: map[string]string{"x": "1"}, After: map[string]string{"x": "2"}}
	r2 := Result{ID: "b", At: at, Outcome: "late", Detail: "26h"}
	if err := AppendResult(p, r1); err != nil {
		t.Fatal(err)
	}
	if err := AppendResult(p, r2); err != nil {
		t.Fatal(err)
	}
	rs, err := ReadResults(p)
	if err != nil || !reflect.DeepEqual(rs, []Result{r1, r2}) {
		t.Fatalf("got %+v, %v", rs, err)
	}
	// torn last line
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"id":"c","at":"2027-`)
	f.Close()
	rs, err = ReadResults(p)
	if err != nil || len(rs) != 2 {
		t.Errorf("torn: %+v, %v", rs, err)
	}
	// append after a torn line: the new result is kept
	r3 := Result{ID: "d", At: at, Outcome: "applied"}
	if err := AppendResult(p, r3); err != nil {
		t.Fatal(err)
	}
	rs, err = ReadResults(p)
	if err != nil || !reflect.DeepEqual(rs, []Result{r1, r2, r3}) {
		t.Errorf("after torn append: %+v, %v", rs, err)
	}
	// a corrupt middle line is skipped
	raw, _ := os.ReadFile(p)
	raw = bytes.Replace(raw, []byte(`"id":"b"`), []byte(`"id":`), 1)
	os.WriteFile(p, raw, 0o600)
	rs, err = ReadResults(p)
	if err != nil || !reflect.DeepEqual(rs, []Result{r1, r3}) {
		t.Errorf("corrupt middle: %+v, %v", rs, err)
	}
}

func TestFinalAndNewID(t *testing.T) {
	for o, want := range map[string]bool{"applied": true, "drifted": true, "write_failed": true, "late": true, "paused": false} {
		if Final(o) != want {
			t.Errorf("Final(%s) != %v", o, want)
		}
	}
	now := time.Date(2027, 1, 5, 12, 30, 45, 0, time.FixedZone("x", 3600))
	id := NewID(now, bytes.NewReader([]byte{0xab, 0x12}))
	if id != "s20270105T113045-ab12" {
		t.Errorf("NewID = %s", id)
	}
}

func TestReadValidates(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "staged.json")
	due := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)
	mut := map[string]func(*Staged){
		"version0":  func(s *Staged) { s.Version = 0 },
		"version2":  func(s *Staged) { s.Version = 2 },
		"emptyid":   func(s *Staged) { s.Entries[0].ID = "" },
		"badattr":   func(s *Staged) { s.Entries[0].PSOs[0].Attrs = []string{"msDS-PSOAppliesTo"} },
		"noattrs":   func(s *Staged) { s.Entries[0].PSOs[0].Attrs = nil },
		"nopsos":    func(s *Staged) { s.Entries[0].PSOs = []PSOChange{} },
		"badrole":   func(s *Staged) { s.Entries[0].PSOs[0].Role = "admin" },
		"duplicate": func(s *Staged) { s.Entries = append(s.Entries, s.Entries[0]) },
	}
	for name, f := range mut {
		s := Staged{Version: 1, Entries: []Entry{sampleEntry(due)}}
		f(&s)
		b, _ := json.Marshal(s)
		os.WriteFile(p, b, 0o600)
		if _, err := ReadStaged(p); err == nil {
			t.Errorf("%s: ReadStaged accepted", name)
		}
		if err := WriteStaged(func(string, []byte) error { return nil }, p, s); err == nil {
			t.Errorf("%s: WriteStaged accepted", name)
		}
	}
	dp := filepath.Join(dir, "due.json")
	os.WriteFile(dp, []byte(`{"version":2,"due":[]}`), 0o600)
	if _, err := ReadDue(dp); err == nil {
		t.Error("ReadDue accepted version 2")
	}
}

func TestFieldAndSameValue(t *testing.T) {
	want := map[string]string{
		"msDS-MinimumPasswordLength": "min_length", "msDS-PasswordHistoryLength": "history",
		"msDS-PasswordComplexityEnabled": "complexity", "msDS-MaximumPasswordAge": "max_age",
		"msDS-MinimumPasswordAge": "min_age", "msDS-LockoutThreshold": "lockout.threshold",
		"msDS-LockoutDuration": "lockout.duration", "msDS-LockoutObservationWindow": "lockout.window",
	}
	for _, attr := range ad.StageableAttributes {
		if got := Field(attr); got != want[attr] {
			t.Errorf("Field(%s) = %q, want %q", attr, got, want[attr])
		}
	}
	if got := Field("msDS-PasswordSettingsPrecedence"); got != "" {
		t.Errorf("Field(precedence) = %q, want empty", got)
	}
	a := ad.PSOSettings{MinLength: 12, LockoutDuration: 30 * minute, Precedence: 1}
	b := ad.PSOSettings{MinLength: 12, LockoutDuration: 15 * minute, Precedence: 2}
	if !SameValue("msDS-MinimumPasswordLength", a, b) {
		t.Error("min length 12 vs 12: not the same")
	}
	if SameValue("msDS-LockoutDuration", a, b) {
		t.Error("lockout duration 30m vs 15m: the same")
	}
	if SameValue("msDS-PasswordSettingsPrecedence", a, a) {
		t.Error("an attribute outside StageableAttributes compares equal")
	}
}

// results.jsonl is untrusted: unknown outcomes are skipped and counted, and
// text is cleaned and bounded.
func TestReadResultsUntrusted(t *testing.T) {
	p := filepath.Join(t.TempDir(), "results.jsonl")
	long := strings.Repeat("x", 600)
	lines := []string{
		`{"id":"s1","at":"2027-01-05T12:00:00Z","outcome":"pwned","detail":"x"}`,
		`{"id":"s1","at":"2027-01-05T12:00:00Z","outcome":"",""detail":"x"}`,
		`{"id":"s1","at":"2027-01-05T12:00:00Z","outcome":"","detail":"x"}`,
		`{"id":"s2","at":"2027-01-05T12:00:00Z","outcome":"drifted","detail":"a\u001b[31mred\nnext\tline\u202e","before":{"k\u001b":"v\u0007al"}}`,
		`{"id":"s3","at":"2027-01-05T12:00:00Z","outcome":"write_failed","detail":"` + long + `"}`,
	}
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, unknown, err := ReadResultsCounted(p)
	if err != nil || unknown != 2 || len(rs) != 2 {
		t.Fatalf("results %+v unknown %d err %v", rs, unknown, err)
	}
	if rs[0].Detail != "a[31mred next line" || rs[0].Before["k"] != "val" {
		t.Fatalf("not cleaned: %q %v", rs[0].Detail, rs[0].Before)
	}
	if len(rs[1].Detail) > 512 || !strings.HasSuffix(rs[1].Detail, "…") {
		t.Fatalf("detail %d bytes", len(rs[1].Detail))
	}
	if got, _ := ReadResults(p); len(got) != 2 {
		t.Fatalf("ReadResults %+v", got)
	}
}

// A line longer than the read buffer is skipped; the lines after it are
// still read.
func TestReadResultsSkipsOverlongLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	at := time.Date(2027, 1, 12, 13, 0, 0, 0, time.UTC)
	if err := AppendResult(path, Result{ID: "s1", At: at, Outcome: "paused"}); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(bytes.Repeat([]byte("x"), 3<<20), '\n')); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := AppendResult(path, Result{ID: "s1", At: at, Outcome: "applied"}); err != nil {
		t.Fatal(err)
	}
	rs, err := ReadResults(path)
	if err != nil || len(rs) != 2 || rs[1].Outcome != "applied" {
		t.Fatalf("results %+v, %v", rs, err)
	}
}
