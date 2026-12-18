package service

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/stage"
)

const (
	psoBaselineDN = "CN=adhibp-baseline,CN=Password Settings Container,CN=System," + testDomainDN
	psoRotateDN   = "CN=adhibp-rotate,CN=Password Settings Container,CN=System," + testDomainDN
	minLenAttr    = "msDS-MinimumPasswordLength"
)

var (
	psoBaselineGUID = ad.GUID{0x11, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	psoRotateGUID   = ad.GUID{0x22, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
)

// psoDir is the fake directory as the PSO service sees it. It counts
// writes; ignore makes the DC accept a write without changing anything, and
// failOn makes the nth write (1-based) fail.
type psoDir struct {
	*ad.Fake
	writes int
	ignore bool
	failOn int
	// stopOn cancels the run (a service stop) at the nth write, which then
	// fails as the LDAP directory fails it: with the context's error,
	// before anything is sent.
	stopOn int
	stop   context.CancelFunc
	// stopErr, when set, is what the stopped write returns instead of the
	// context's error (a write that failed for another reason meanwhile).
	stopErr error
}

func (d *psoDir) UpdatePSOSettings(ctx context.Context, dn string, s ad.PSOSettings, attrs []string) error {
	d.writes++
	if d.stopOn == d.writes {
		d.stop()
		if d.stopErr != nil {
			return d.stopErr
		}
		return ctx.Err()
	}
	if d.failOn == d.writes {
		return errors.New("ldap: unwilling to perform")
	}
	if d.ignore {
		return nil
	}
	return d.Fake.UpdatePSOSettings(ctx, dn, s, attrs)
}

type psoEnv struct {
	t     *testing.T
	p     Paths
	cfg   *config.Config
	fake  *ad.Fake
	dir   *psoDir
	bus   *recEmitter
	now   time.Time
	opens int
	logs  []string
	svc   *PSOService
}

func newPSOEnv(t *testing.T) *psoEnv {
	t.Helper()
	cfg := testConfig()
	cfg.Domains[0].Policies.Staging = true
	cfg.Domains[0].Identities.PSO = config.Identity{GMSA: config.DefaultPSOGMSA}
	e := &psoEnv{t: t, p: Paths{Root: t.TempDir()}, cfg: cfg, fake: ad.NewFake(), bus: &recEmitter{},
		now: time.Date(2026, 12, 18, 14, 5, 0, 0, time.UTC)}
	e.dir = &psoDir{Fake: e.fake}
	if err := os.MkdirAll(e.p.PSODir(), 0o700); err != nil {
		t.Fatal(err)
	}
	set := ad.PSOSettings{Precedence: 10, MinLength: 12, History: 24, Complexity: true, MaxAge: 365 * 24 * time.Hour}
	e.fake.SetPSO(psoBaselineGUID, ad.PSOInfo{GUID: psoBaselineGUID, DN: psoBaselineDN, Name: "adhibp-baseline", Settings: set})
	set.Precedence = 5
	e.fake.SetPSO(psoRotateGUID, ad.PSOInfo{GUID: psoRotateGUID, DN: psoRotateDN, Name: "adhibp-rotate", Settings: set})
	e.svc = &PSOService{
		Cfg: cfg, Paths: e.p, Bus: e.bus,
		Now:  func() time.Time { return e.now },
		Logf: func(f string, a ...any) { e.logs = append(e.logs, f) },
		PickDC: func(_ context.Context, realm, prefer string, fallbacks []string) (string, error) {
			if realm != testRealm || prefer != "pdc" {
				t.Errorf("PickDC(%q, %q)", realm, prefer)
			}
			return "dc01.corp.contoso.com", nil
		},
		OpenDir: func(_ context.Context, server, realm string) (ad.Directory, error) {
			e.opens++
			if server != "dc01.corp.contoso.com" || realm != testRealm {
				t.Errorf("OpenDir(%q, %q)", server, realm)
			}
			return e.dir, nil
		},
	}
	return e
}

// change is a min length change from 12 to n for one PSO.
func minLenChange(role string, n int) stage.PSOChange {
	g, dn, name := psoBaselineGUID, psoBaselineDN, "adhibp-baseline"
	if role == "rotate" {
		g, dn, name = psoRotateGUID, psoRotateDN, "adhibp-rotate"
	}
	return stage.PSOChange{Role: role, GUID: hex.EncodeToString(g[:]), Name: name, DN: dn,
		Attrs: []string{minLenAttr}, Expected: ad.PSOSettings{MinLength: 12}, New: ad.PSOSettings{MinLength: n}}
}

func (e *psoEnv) entry(id string, due time.Time, weaken bool, ch ...stage.PSOChange) stage.Entry {
	return stage.Entry{ID: id, Due: due.UTC(), Created: due.UTC().Add(-48 * time.Hour), Caller: "CORP\\alice",
		Reason: "test", ConfigSHA256: "00ff", Weaken: weaken, PSOs: ch}
}

func (e *psoEnv) stage(entries ...stage.Entry) {
	e.t.Helper()
	write := func(path string, b []byte) error { return os.WriteFile(path, b, 0o600) }
	if err := stage.WriteStaged(write, e.p.PSOStaged(), stage.Staged{Version: 1, Entries: entries}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *psoEnv) run() {
	e.t.Helper()
	if err := e.svc.RunOnce(context.Background()); err != nil {
		e.t.Fatalf("RunOnce: %v", err)
	}
}

func (e *psoEnv) minLen(g ad.GUID) int {
	e.t.Helper()
	p, err := e.fake.ReadPSOByGUID(context.Background(), g)
	if err != nil {
		e.t.Fatal(err)
	}
	return p.Settings.MinLength
}

func (e *psoEnv) results() []stage.Result {
	e.t.Helper()
	r, err := stage.ReadResults(e.p.PSOResults())
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// only checks that exactly the events with the given IDs were emitted, in
// order, and returns them.
func (e *psoEnv) only(ids ...int) []events.Event {
	e.t.Helper()
	var got []int
	for _, ev := range e.bus.evs {
		got = append(got, ev.ID)
	}
	if !reflect.DeepEqual(got, ids) && !(len(got) == 0 && len(ids) == 0) {
		e.t.Fatalf("events %v, want %v", got, ids)
	}
	return e.bus.evs
}

func wantFields(t *testing.T, ev events.Event, want map[string]string) {
	t.Helper()
	if !reflect.DeepEqual(ev.Fields, want) {
		t.Errorf("event %d fields %v, want %v", ev.ID, ev.Fields, want)
	}
}

func TestPSOServiceApplies(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-5*time.Minute), false, minLenChange("baseline", 15), minLenChange("rotate", 15)))
	e.run()
	if b, r := e.minLen(psoBaselineGUID), e.minLen(psoRotateGUID); b != 15 || r != 15 {
		t.Fatalf("min length baseline %d rotate %d, want 15 15", b, r)
	}
	evs := e.only(events.EvStagedApplied, events.EvStagedApplied)
	for i, name := range []string{"adhibp-baseline", "adhibp-rotate"} {
		if evs[i].Severity != 5 {
			t.Errorf("1800 severity %d, want 5", evs[i].Severity)
		}
		wantFields(t, evs[i], map[string]string{"id": "s1", "pso": name, "before": "min_length=12", "after": "min_length=15", "weaken": "false"})
	}
	res := e.results()
	if len(res) != 1 || res[0].ID != "s1" || res[0].Outcome != "applied" || !res[0].At.Equal(e.now) {
		t.Fatalf("results %+v", res)
	}
	if want := map[string]string{"baseline.min_length": "12", "rotate.min_length": "12"}; !reflect.DeepEqual(res[0].Before, want) {
		t.Errorf("Before %v, want %v", res[0].Before, want)
	}
	if want := map[string]string{"baseline.min_length": "15", "rotate.min_length": "15"}; !reflect.DeepEqual(res[0].After, want) {
		t.Errorf("After %v, want %v", res[0].After, want)
	}
}

func TestPSOServiceWeakeningIsSev7(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-time.Minute), true, minLenChange("baseline", 10)))
	e.run()
	if got := e.minLen(psoBaselineGUID); got != 10 {
		t.Fatalf("min length %d, want 10", got)
	}
	evs := e.only(events.EvStagedApplied)
	if evs[0].Severity != 7 {
		t.Errorf("severity %d, want 7", evs[0].Severity)
	}
	wantFields(t, evs[0], map[string]string{"id": "s1", "pso": "adhibp-baseline", "before": "min_length=12", "after": "min_length=10", "weaken": "true"})
}

func TestPSOServiceNotDue(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(time.Hour), false, minLenChange("baseline", 15)))
	e.run()
	if got := e.minLen(psoBaselineGUID); got != 12 {
		t.Fatalf("min length %d, want 12", got)
	}
	e.only()
	if e.opens != 0 || e.dir.writes != 0 || len(e.results()) != 0 {
		t.Fatalf("opens %d writes %d results %v", e.opens, e.dir.writes, e.results())
	}
}

func TestPSOServiceDrifted(t *testing.T) {
	e := newPSOEnv(t)
	p, _ := e.fake.ReadPSOByGUID(context.Background(), psoRotateGUID)
	p.Settings.MinLength = 13
	e.fake.SetPSO(psoRotateGUID, p)
	e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15), minLenChange("rotate", 15)))
	e.run()
	if e.dir.writes != 0 || e.minLen(psoBaselineGUID) != 12 || e.minLen(psoRotateGUID) != 13 {
		t.Fatalf("writes %d; baseline %d rotate %d", e.dir.writes, e.minLen(psoBaselineGUID), e.minLen(psoRotateGUID))
	}
	evs := e.only(events.EvStagedNotApplied)
	if evs[0].Severity != 7 {
		t.Errorf("severity %d", evs[0].Severity)
	}
	wantFields(t, evs[0], map[string]string{"id": "s1", "detail": "drifted", "pso": "adhibp-rotate", "settings": "min_length"})
	res := e.results()
	if len(res) != 1 || res[0].Outcome != "drifted" || !strings.Contains(res[0].Detail, "rotate min_length expected 12, found 13") {
		t.Fatalf("results %+v", res)
	}
	if want := map[string]string{"baseline.min_length": "12", "rotate.min_length": "13"}; !reflect.DeepEqual(res[0].Before, want) {
		t.Errorf("Before %v, want %v", res[0].Before, want)
	}
	// Final: the next run neither reads nor raises anything.
	e.bus.evs = nil
	e.run()
	e.only()
	if e.opens != 1 || len(e.results()) != 1 {
		t.Errorf("second run: opens %d results %d", e.opens, len(e.results()))
	}
}

func TestPSOServiceMissingPSO(t *testing.T) {
	e := newPSOEnv(t)
	// The rotate PSO was deleted and recreated: its staged objectGUID no
	// longer reads.
	gone := ad.GUID{0x33, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	ch := minLenChange("rotate", 15)
	ch.GUID = hex.EncodeToString(gone[:])
	e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15), ch))
	e.run()
	if e.dir.writes != 0 || e.minLen(psoBaselineGUID) != 12 || e.minLen(psoRotateGUID) != 12 {
		t.Fatalf("writes %d", e.dir.writes)
	}
	evs := e.only(events.EvStagedNotApplied)
	wantFields(t, evs[0], map[string]string{"id": "s1", "detail": "drifted", "pso": "adhibp-rotate", "settings": "min_length"})
	res := e.results()
	if len(res) != 1 || res[0].Outcome != "drifted" || !strings.Contains(res[0].Detail, "cannot read") {
		t.Fatalf("results %+v", res)
	}
}

func TestPSOServicePaused(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(
		e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15)),
		e.entry("s2", e.now.Add(-time.Minute), false, minLenChange("rotate", 15)),
	)
	pause := `{"until":"` + e.now.Add(3*time.Hour).Format(time.RFC3339) + `"}`
	if err := os.WriteFile(e.p.PSOPause(), []byte(pause), 0o600); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.now = e.now.Add(time.Hour)
	e.run()
	if e.dir.writes != 0 || e.opens != 0 {
		t.Fatalf("paused: writes %d opens %d", e.dir.writes, e.opens)
	}
	// One 1801 over two runs, for the first entry only: a pause stops the run.
	evs := e.only(events.EvStagedNotApplied)
	wantFields(t, evs[0], map[string]string{"id": "s1", "detail": "paused"})
	res := e.results()
	if len(res) != 1 || res[0].ID != "s1" || res[0].Outcome != "paused" || stage.Final(res[0].Outcome) {
		t.Fatalf("results %+v", res)
	}

	// Resumed, still under 24 h after due: both apply.
	if err := os.Remove(e.p.PSOPause()); err != nil {
		t.Fatal(err)
	}
	e.bus.evs = nil
	e.run()
	if e.minLen(psoBaselineGUID) != 15 || e.minLen(psoRotateGUID) != 15 {
		t.Fatalf("after resume: baseline %d rotate %d", e.minLen(psoBaselineGUID), e.minLen(psoRotateGUID))
	}
	e.only(events.EvStagedApplied, events.EvStagedApplied)
	res = e.results()
	if len(res) != 3 || res[1].Outcome != "applied" || res[2].Outcome != "applied" {
		t.Fatalf("results %+v", res)
	}
}

func TestPSOServiceUnreadablePauseIsPaused(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15)))
	if err := os.WriteFile(e.p.PSOPause(), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.run()
	if e.dir.writes != 0 {
		t.Fatal("wrote while pause.json is unreadable")
	}
	wantFields(t, e.only(events.EvStagedNotApplied)[0], map[string]string{"id": "s1", "detail": "paused"})
}

func TestPSOServiceLate(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-25*time.Hour), true, minLenChange("baseline", 10)))
	e.run()
	if e.dir.writes != 0 || e.opens != 0 || e.minLen(psoBaselineGUID) != 12 {
		t.Fatalf("late: writes %d opens %d", e.dir.writes, e.opens)
	}
	wantFields(t, e.only(events.EvStagedNotApplied)[0], map[string]string{"id": "s1", "detail": "late"})
	if res := e.results(); len(res) != 1 || res[0].Outcome != "late" {
		t.Fatalf("results %+v", res)
	}
	// Exactly 24 h is not late.
	e2 := newPSOEnv(t)
	e2.stage(e2.entry("s2", e2.now.Add(-24*time.Hour), false, minLenChange("baseline", 15)))
	e2.run()
	e2.only(events.EvStagedApplied)
}

func TestPSOServiceReadbackMismatch(t *testing.T) {
	t.Run("write ignored", func(t *testing.T) {
		e := newPSOEnv(t)
		e.dir.ignore = true
		e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15), minLenChange("rotate", 15)))
		e.run()
		evs := e.only(events.EvStagedNotApplied)
		wantFields(t, evs[0], map[string]string{"id": "s1", "detail": "write_failed", "pso": "adhibp-baseline", "settings": "min_length"})
		res := e.results()
		if len(res) != 1 || res[0].Outcome != "write_failed" {
			t.Fatalf("results %+v", res)
		}
		// It stops at the first failed PSO: the rotate PSO is not written.
		if e.dir.writes != 1 {
			t.Errorf("writes %d, want 1", e.dir.writes)
		}
		if want := map[string]string{"baseline.min_length": "12", "rotate.min_length": "12"}; !reflect.DeepEqual(res[0].After, want) {
			t.Errorf("After %v, want %v", res[0].After, want)
		}
		// No retry: the result is final.
		e.bus.evs = nil
		e.now = e.now.Add(time.Hour)
		e.run()
		e.only()
		if e.dir.writes != 1 || len(e.results()) != 1 {
			t.Errorf("retried: writes %d results %d", e.dir.writes, len(e.results()))
		}
	})
	t.Run("write fails after the first PSO", func(t *testing.T) {
		e := newPSOEnv(t)
		e.dir.failOn = 2
		e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15), minLenChange("rotate", 15)))
		e.run()
		evs := e.only(events.EvStagedNotApplied)
		wantFields(t, evs[0], map[string]string{"id": "s1", "detail": "write_failed", "pso": "adhibp-rotate", "settings": "min_length"})
		res := e.results()
		if len(res) != 1 || res[0].Outcome != "write_failed" {
			t.Fatalf("results %+v", res)
		}
		if want := map[string]string{"baseline.min_length": "15", "rotate.min_length": "12"}; !reflect.DeepEqual(res[0].After, want) {
			t.Errorf("After %v, want %v (as read back)", res[0].After, want)
		}
		if !strings.Contains(res[0].Detail, "unwilling to perform") {
			t.Errorf("detail %q", res[0].Detail)
		}
		e.run()
		if e.dir.writes != 2 {
			t.Errorf("retried: writes %d", e.dir.writes)
		}
	})
}

func TestPSOServiceSkipsFinal(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15)))
	e.run()
	e.bus.evs = nil
	e.now = e.now.Add(time.Hour)
	e.run()
	e.only()
	if e.opens != 1 || e.dir.writes != 1 || len(e.results()) != 1 {
		t.Fatalf("second run: opens %d writes %d results %d", e.opens, e.dir.writes, len(e.results()))
	}
}

func TestPSOServiceNeverReadsSnapshot(t *testing.T) {
	e := newPSOEnv(t)
	if err := os.MkdirAll(filepath.Dir(e.p.Snapshot()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.p.Snapshot(), []byte("not json at all {"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15)))
	e.run()
	if e.minLen(psoBaselineGUID) != 15 {
		t.Fatal("not applied")
	}
	e.only(events.EvStagedApplied)
}

func TestPSOServiceStagingOff(t *testing.T) {
	e := newPSOEnv(t)
	e.cfg.Domains[0].Policies.Staging = false
	e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15)))
	e.run()
	e.only()
	if e.opens != 0 || e.dir.writes != 0 || len(e.results()) != 0 {
		t.Fatalf("staging off: opens %d writes %d", e.opens, e.dir.writes)
	}
}

func TestPSOServiceStopMidRunRecordsNothing(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.svc.RunOnce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunOnce = %v, want context.Canceled", err)
	}
	if e.dir.writes != 0 || len(e.results()) != 0 {
		t.Fatalf("writes %d results %d", e.dir.writes, len(e.results()))
	}
	e.only()
}

// TestPSOServiceStopBeforeFirstWrite: a stop that fails the entry's first
// write wrote nothing, so the entry gets no result and no 1801: the next
// start handles it again.
func TestPSOServiceStopBeforeFirstWrite(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15), minLenChange("rotate", 15)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.dir.stopOn, e.dir.stop = 1, cancel
	if err := e.svc.RunOnce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunOnce = %v, want context.Canceled", err)
	}
	if len(e.results()) != 0 {
		t.Fatalf("results %+v, want none", e.results())
	}
	e.only()
	// The next start applies it.
	e.dir.stopOn = 0
	e.run()
	if e.minLen(psoBaselineGUID) != 15 || e.minLen(psoRotateGUID) != 15 {
		t.Fatal("not applied at the next start")
	}
	if res := e.results(); len(res) != 1 || res[0].Outcome != "applied" {
		t.Fatalf("results %+v", res)
	}
}

// TestPSOServiceStopWithOtherWriteError: a first write that failed for
// another reason while the run was being stopped is a final write_failed:
// the DC may have refused (or applied) it.
func TestPSOServiceStopWithOtherWriteError(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.dir.stopOn, e.dir.stop, e.dir.stopErr = 1, cancel, errors.New("ldap: unwilling to perform")
	if err := e.svc.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce = %v", err)
	}
	if res := e.results(); len(res) != 1 || res[0].Outcome != "write_failed" {
		t.Fatalf("results %+v", res)
	}
}

// TestPSOServiceStopAfterFirstWrite: once a PSO was written, a stop that
// fails the next write is a final write_failed (nothing is retried).
func TestPSOServiceStopAfterFirstWrite(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-time.Minute), false, minLenChange("baseline", 15), minLenChange("rotate", 15)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.dir.stopOn, e.dir.stop = 2, cancel
	if err := e.svc.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce = %v", err)
	}
	if res := e.results(); len(res) != 1 || res[0].Outcome != "write_failed" {
		t.Fatalf("results %+v", res)
	}
	e.only(events.EvStagedNotApplied)
}

func TestPSOServiceDueOrder(t *testing.T) {
	e := newPSOEnv(t)
	// The later entry expects the value the earlier one writes.
	later := minLenChange("baseline", 16)
	later.Expected.MinLength = 15
	e.stage(
		e.entry("s2", e.now.Add(-time.Minute), false, later),
		e.entry("s1", e.now.Add(-2*time.Minute), false, minLenChange("baseline", 15)),
	)
	e.run()
	if got := e.minLen(psoBaselineGUID); got != 16 {
		t.Fatalf("min length %d, want 16", got)
	}
	if res := e.results(); len(res) != 2 || res[0].ID != "s1" || res[1].ID != "s2" {
		t.Fatalf("results %+v", res)
	}
}

// TestRunPSOMakesNoSpool: the PSO gMSA cannot create spool\pso, so the
// service's setup must not need it.
func TestRunPSOMakesNoSpool(t *testing.T) {
	root := t.TempDir()
	// The example has syslog and email outputs, and staging off: RunOnce
	// returns before any AD access.
	b, err := os.ReadFile("../config/testdata/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(Paths{Root: root}.Config(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runPSO(context.Background(), options{root: root, logf: t.Logf}); err != nil {
		t.Fatalf("runPSO: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "spool")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("spool folder: %v, want not created", err)
	}
}
