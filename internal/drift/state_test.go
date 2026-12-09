package drift

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var (
	fMin  = Finding{Object: "PSO-Baseline", Attribute: "min_length", Expected: "15", Found: "12", Kind: "pso", Key: "pso|PSO-Baseline|min_length"}
	fOwn  = Finding{Object: "adhibp-flagged", Attribute: "owner", Expected: expectTier0Owner, Found: userSID, Kind: "group", Key: "group|adhibp-flagged|owner"}
	fGMSA = Finding{Object: "adhibp-sync$", Attribute: "enabled", Expected: "true", Found: "false", Kind: "gmsa", Key: "gmsa|adhibp-sync$|enabled"}
	t0    = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
)

func TestReconcileRaisesOnceClearsOnce(t *testing.T) {
	s := NewState()
	s, raised, cleared := Reconcile(s, []Finding{fMin}, t0)
	if len(raised) != 1 || raised[0].Key != fMin.Key || len(cleared) != 0 {
		t.Fatalf("first: raised %v cleared %v", raised, cleared)
	}
	// Same finding the next hour: still open, not raised again.
	s, raised, cleared = Reconcile(s, []Finding{fMin}, t0.Add(time.Hour))
	if len(raised) != 0 || len(cleared) != 0 || len(s.Open) != 1 || !s.Open[fMin.Key].FirstSeen.Equal(t0) {
		t.Fatalf("second: raised %v cleared %v open %+v", raised, cleared, s.Open)
	}
	// Gone: cleared once.
	s, raised, cleared = Reconcile(s, nil, t0.Add(2*time.Hour))
	if len(raised) != 0 || len(cleared) != 1 || cleared[0].Key != fMin.Key || len(s.Open) != 0 {
		t.Fatalf("gone: raised %v cleared %v", raised, cleared)
	}
	s, raised, cleared = Reconcile(s, nil, t0.Add(3*time.Hour))
	if len(raised) != 0 || len(cleared) != 0 {
		t.Fatalf("still gone: raised %v cleared %v", raised, cleared)
	}
	// Reappears: raised again, with a new first-seen time.
	s, raised, _ = Reconcile(s, []Finding{fMin}, t0.Add(4*time.Hour))
	if len(raised) != 1 || !s.Open[fMin.Key].FirstSeen.Equal(t0.Add(4*time.Hour)) {
		t.Fatalf("reappears: raised %v open %+v", raised, s.Open)
	}
}

// A finding whose values change but whose key does not stays open with
// its first-seen time, and is raised again with the new values: a
// different expected or found value is a new difference to report.
func TestReconcileChangedValueSameKey(t *testing.T) {
	s, _, _ := Reconcile(NewState(), []Finding{fMin}, t0)
	if s.Open[fMin.Key].Hash == "" || len(s.Open[fMin.Key].Hash) != 16 {
		t.Fatalf("no value hash: %+v", s.Open[fMin.Key])
	}
	h0 := s.Open[fMin.Key].Hash
	g := fMin
	g.Found = "8"
	s, raised, cleared := Reconcile(s, []Finding{g}, t0.Add(time.Hour))
	if len(raised) != 1 || raised[0].Found != "8" || len(cleared) != 0 {
		t.Fatalf("raised %v cleared %v", raised, cleared)
	}
	if o := s.Open[fMin.Key]; o.Finding.Found != "8" || !o.FirstSeen.Equal(t0) || o.Hash == h0 {
		t.Fatalf("%+v", o)
	}
	// Unchanged again: not raised.
	if _, raised, _ := Reconcile(s, []Finding{g}, t0.Add(2*time.Hour)); len(raised) != 0 {
		t.Fatalf("raised again %v", raised)
	}
}

// An open retrievers finding whose found set grows (another SID added) is
// raised again.
func TestReconcileRetrieverAddedRaises(t *testing.T) {
	f := Finding{Kind: "gmsa", Object: "gmsa-x$", Attribute: "retrievers", Expected: "S-1-5-21-1-100",
		Found: "S-1-5-21-1-100, S-1-5-21-1-200", Key: "gmsa|gmsa-x$|retrievers"}
	s, raised, _ := Reconcile(NewState(), []Finding{f}, t0)
	if len(raised) != 1 {
		t.Fatal("not raised")
	}
	f.Found += ", S-1-5-21-1-300"
	if _, raised, _ = Reconcile(s, []Finding{f}, t0.Add(time.Hour)); len(raised) != 1 || raised[0].Found != f.Found {
		t.Fatalf("new SID not raised: %v", raised)
	}
}

// drift.json written before value hashes: the stored values decide.
func TestReconcileOpenWithoutHash(t *testing.T) {
	s := NewState()
	s.Open[fMin.Key] = Open{Finding: fMin, FirstSeen: t0}
	if _, raised, _ := Reconcile(s, []Finding{fMin}, t0.Add(time.Hour)); len(raised) != 0 {
		t.Fatalf("raised %v", raised)
	}
}

// A row that could not be checked this hour keeps its open findings; rows
// that were checked clear normally.
func TestReconcileCheckedKeepsUnreadRows(t *testing.T) {
	s, _, _ := Reconcile(NewState(), []Finding{fMin, fOwn, fGMSA}, t0)
	errs := []CheckError{
		{Row: "pso PSO-Baseline settings", Detail: DetailNotReadable},
		{Row: "group adhibp-flagged attributes", Detail: DetailNotReadable}, // does not cover owner
	}
	s, raised, cleared := ReconcileChecked(s, nil, errs, t0.Add(time.Hour))
	if len(raised) != 0 || len(cleared) != 2 || cleared[0].Key != fGMSA.Key || cleared[1].Key != fOwn.Key {
		t.Fatalf("raised %v cleared %v", raised, cleared)
	}
	if _, ok := s.Open[fMin.Key]; !ok || len(s.Open) != 1 {
		t.Fatalf("open %+v", s.Open)
	}
	// The group's descriptor unreadable covers its owner finding.
	s, _, _ = Reconcile(NewState(), []Finding{fOwn}, t0)
	_, _, cleared = ReconcileChecked(s, nil, []CheckError{{Row: "group adhibp-flagged security_descriptor", Detail: DetailNotReadable}}, t0.Add(time.Hour))
	if len(cleared) != 0 {
		t.Fatalf("cleared %v", cleared)
	}
	// A stopped check covers every row.
	s, _, _ = Reconcile(NewState(), []Finding{fOwn, fMin}, t0)
	_, _, cleared = ReconcileChecked(s, nil, []CheckError{{Row: "drift check", Detail: "context canceled"}}, t0.Add(time.Hour))
	if len(cleared) != 0 {
		t.Fatalf("cleared %v", cleared)
	}
}

func TestStateSaveLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "drift.json")
	s, err := LoadState(p)
	if err != nil || len(s.Open) != 0 || s.Format != StateFormat {
		t.Fatalf("missing file: %+v %v", s, err)
	}
	s, _, _ = Reconcile(s, []Finding{fMin}, t0)
	s.Alerted["desired_missing"] = t0
	s.Version = 7
	s.DesiredProblem = "desired_missing"
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 7 || got.DesiredProblem != "desired_missing" || !got.Alerted["desired_missing"].Equal(t0) ||
		got.Open[fMin.Key].Finding != fMin || !got.Open[fMin.Key].FirstSeen.Equal(t0) {
		t.Fatalf("%+v", got)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
	// Unknown format or corrupt file: an error and an empty, usable state.
	for _, body := range []string{`{"format":99,"open":{}}`, "{not json"} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadState(p)
		if err == nil || got.Open == nil || got.Alerted == nil || len(got.Open) != 0 {
			t.Fatalf("%q: %+v %v", body, got, err)
		}
	}
}

func TestStateAlertDue(t *testing.T) {
	s := NewState()
	if !s.AlertDue("not_readable", t0) {
		t.Fatal("first alert not due")
	}
	s.Alerted["not_readable"] = t0
	if s.AlertDue("not_readable", t0.Add(23*time.Hour)) || !s.AlertDue("desired_missing", t0.Add(time.Hour)) {
		t.Fatal("per-code 24 h limit")
	}
	if !s.AlertDue("not_readable", t0.Add(24*time.Hour)) {
		t.Fatal("not due after 24 h")
	}
}

// A rename refused while a reader holds drift.json is retried (10 times,
// 200 ms apart) instead of failing the save.
func TestStateSaveRetriesRename(t *testing.T) {
	p := filepath.Join(t.TempDir(), "drift.json")
	oldRename, oldSleep := stateRename, stateSleep
	t.Cleanup(func() { stateRename, stateSleep = oldRename, oldSleep })
	var slept []time.Duration
	stateSleep = func(d time.Duration) { slept = append(slept, d) }
	fails := 3
	stateRename = func(a, b string) error {
		if fails > 0 {
			fails--
			return errors.New("sharing violation")
		}
		return os.Rename(a, b)
	}
	if err := NewState().Save(p); err != nil {
		t.Fatal(err)
	}
	if len(slept) != 3 || slept[0] != 200*time.Millisecond {
		t.Fatalf("slept %v", slept)
	}
	fails = 100
	if err := NewState().Save(p); err == nil {
		t.Fatal("no error after the retries")
	}
	if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
		t.Fatalf("leftover temp files: %v", ents)
	}
}
