package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/events"
)

var (
	dPSO  = ad.GUID{1}
	dGMSA = ad.GUID{20}
	dSet  = ad.PSOSettings{Precedence: 10, MinLength: 15, History: 24, Complexity: true}
)

const dHost = "S-1-5-21-1-2-3-1500"

// driftEnv is a sync env whose directory matches a small desired state.
type driftEnv struct {
	*syncEnv
	dir     *ad.Fake
	want    drift.Desired
	openErr error
}

func newDriftEnv(t *testing.T) *driftEnv {
	t.Helper()
	e := &driftEnv{syncEnv: newSyncEnv(t), dir: ad.NewFake()}
	e.dir.SetPSO(dPSO, ad.PSOInfo{GUID: dPSO, Name: "PSO-Baseline", Settings: dSet})
	e.dir.SetGMSAState(dGMSA, ad.GMSAState{SAM: "adhibp-sync$", Retrievers: []string{dHost}, Enabled: true})
	e.want = drift.Desired{Format: drift.FormatVersion, Version: 7, SyncSID: "S-1-5-21-1-2-3-1105",
		PSOs:  []drift.PSOWant{{GUID: dPSO, Name: "PSO-Baseline", Settings: dSet, Fields: []string{"min_length", "history", "complexity"}}},
		GMSAs: []drift.GMSAWant{{GUID: dGMSA, SAM: "adhibp-sync$", Retrievers: []string{dHost}}},
	}
	e.writeDesired(t)
	e.svc.OpenDir = func(_ context.Context, server, _ string) (ad.Directory, error) {
		if server != "dc1.corp.contoso.com" {
			t.Errorf("OpenDir(%q): not the picked DC", server)
		}
		if e.openErr != nil {
			return nil, e.openErr
		}
		return e.dir, nil
	}
	e.svc.NewHostReader = func() drift.HostReader { return &drift.FakeHostReader{} }
	return e
}

func (e *driftEnv) writeDesired(t *testing.T) {
	t.Helper()
	b, err := e.want.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.svc.Paths.Desired(), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *driftEnv) setMinLength(n int) {
	s := dSet
	s.MinLength = n
	e.dir.SetPSO(dPSO, ad.PSOInfo{GUID: dPSO, Name: "PSO-Baseline", Settings: s})
}

// run runs the drift job once at the env's time, then advances an hour.
func (e *driftEnv) run(t *testing.T) error {
	t.Helper()
	err := e.svc.driftJob(context.Background())
	e.now = e.now.Add(time.Hour)
	return err
}

func (e *driftEnv) state(t *testing.T) drift.State {
	t.Helper()
	s, err := drift.LoadState(e.svc.Paths.DriftState())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDriftJobIsAfterSync(t *testing.T) {
	e := newSyncEnv(t)
	jobs := e.svc.Jobs()
	if len(jobs) < 2 || jobs[0].Name != "sync" || jobs[1].Name != "drift" || jobs[1].Run == nil || jobs[1].Window != nil ||
		!jobs[1].Spec.Next(at(2, 10)).Equal(at(3, 0)) {
		t.Fatalf("jobs: %+v", jobs)
	}
}

func TestDriftJobRaises1400(t *testing.T) {
	e := newDriftEnv(t)
	e.setMinLength(12)
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	evs := e.bus.byID(events.EvDriftDetected)
	if len(evs) != 1 {
		t.Fatalf("1400s: %+v", e.bus.evs)
	}
	f := evs[0].Fields
	if f["object"] != "PSO-Baseline" || f["attribute"] != "min_length" || f["expected"] != "15" || f["found"] != "12" ||
		f["version"] != "7" || f["kind"] != "pso" || evs[0].Severity != 7 {
		t.Fatalf("1400: %+v", evs[0])
	}
	if n := len(e.bus.byID(events.EvDriftFailed)) + len(e.bus.byID(events.EvDriftCleared)); n != 0 {
		t.Fatalf("other drift events: %+v", e.bus.evs)
	}
	s := e.state(t)
	if o, ok := s.Open["pso|PSO-Baseline|min_length"]; !ok || !o.FirstSeen.Equal(at(2, 0)) || s.Version != 7 {
		t.Fatalf("state: %+v", s)
	}
}

func TestDriftJobNoRepeatHourly(t *testing.T) {
	e := newDriftEnv(t)
	e.setMinLength(12)
	for i := 0; i < 3; i++ {
		if err := e.run(t); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(e.bus.byID(events.EvDriftDetected)); n != 1 {
		t.Fatalf("%d 1400s for an unchanged finding", n)
	}
	// The value changes again on the same row: a new 1400 with the new
	// values, first seen kept.
	e.setMinLength(8)
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if n := len(e.bus.byID(events.EvDriftDetected)); n != 2 {
		t.Fatalf("%d 1400s", n)
	}
	if o := e.state(t).Open["pso|PSO-Baseline|min_length"]; o.Finding.Found != "8" || !o.FirstSeen.Equal(at(2, 0)) {
		t.Fatalf("open: %+v", o)
	}
	// After a restart (state from the file) still no repeat.
	e.svc = newDriftEnvFrom(t, e).svc
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if n := len(e.bus.byID(events.EvDriftDetected)); n != 2 {
		t.Fatalf("after restart: %d 1400s", n)
	}
}

// newDriftEnvFrom builds a new service (a restart) on e's root, bus and DC.
func newDriftEnvFrom(t *testing.T, e *driftEnv) *driftEnv {
	t.Helper()
	svc := NewSyncService(e.svc.Cfg, e.svc.Paths, e.bus, e.starter, time.UTC, t.Logf)
	svc.Now = func() time.Time { return e.now }
	svc.PickDC, svc.OpenDir, svc.NewHostReader = e.svc.PickDC, e.svc.OpenDir, e.svc.NewHostReader
	return &driftEnv{syncEnv: &syncEnv{svc: svc, bus: e.bus, starter: e.starter, now: e.now}, dir: e.dir, want: e.want}
}

func TestDriftJobClears1401(t *testing.T) {
	e := newDriftEnv(t)
	e.setMinLength(12)
	_ = e.run(t)
	e.setMinLength(15)
	_ = e.run(t)
	_ = e.run(t)
	c := e.bus.byID(events.EvDriftCleared)
	if len(c) != 1 || c[0].Fields["object"] != "PSO-Baseline" || c[0].Fields["attribute"] != "min_length" ||
		c[0].Fields["kind"] != "pso" || c[0].Severity != 1 {
		t.Fatalf("1401s: %+v", c)
	}
	if len(e.state(t).Open) != 0 {
		t.Fatal("finding still open")
	}
}

// Review focus 1: desired.json missing or corrupt. One 1402 per day naming
// the cause, no 1400s, open findings kept.
func TestDriftJobStaleDesired(t *testing.T) {
	e := newDriftEnv(t)
	e.setMinLength(12)
	_ = e.run(t)
	if err := os.Remove(e.svc.Paths.Desired()); err != nil {
		t.Fatal(err)
	}
	e.setMinLength(15) // would clear, if the check ran
	for i := 0; i < 24; i++ {
		if err := e.run(t); err == nil {
			t.Fatal("no error for a missing desired.json")
		}
	}
	f := e.bus.byID(events.EvDriftFailed)
	if len(f) != 1 || f[0].Fields["detail"] != "desired_missing" || f[0].Severity != 6 {
		t.Fatalf("1402s: %+v", f)
	}
	if len(e.bus.byID(events.EvDriftCleared)) != 0 || len(e.bus.byID(events.EvDriftDetected)) != 1 {
		t.Fatalf("drift events while desired.json missing: %+v", e.bus.evs)
	}
	s := e.state(t)
	if _, ok := s.Open["pso|PSO-Baseline|min_length"]; !ok || s.DesiredProblem != "desired_missing" {
		t.Fatalf("state: %+v", s)
	}
	// 24 h after the first: again.
	_ = e.run(t)
	if n := len(e.bus.byID(events.EvDriftFailed)); n != 2 {
		t.Fatalf("after 24 h: %d 1402s", n)
	}
	// Corrupt is its own code, alerted at once.
	if err := os.WriteFile(e.svc.Paths.Desired(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = e.run(t)
	if f := e.bus.byID(events.EvDriftFailed); len(f) != 3 || f[2].Fields["detail"] != "desired_unreadable" {
		t.Fatalf("1402s: %+v", f)
	}
	// Another format is unreadable too.
	e.want.Format = 99
	b, _ := e.want.Marshal()
	_ = os.WriteFile(e.svc.Paths.Desired(), b, 0o600)
	if err := e.svc.driftJob(context.Background()); err == nil {
		t.Fatal("format 99 accepted")
	}
	// Restored: the check runs again and clears.
	e.want.Format = drift.FormatVersion
	e.writeDesired(t)
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if len(e.bus.byID(events.EvDriftCleared)) != 1 || e.state(t).DesiredProblem != "" {
		t.Fatalf("after restore: %+v", e.bus.evs)
	}
}

// Review focus 3: the DC is unreachable. One 1402, open findings kept, no
// 1401.
func TestDriftJobDirectoryDown(t *testing.T) {
	e := newDriftEnv(t)
	e.setMinLength(12)
	_ = e.run(t)
	e.setMinLength(15)
	e.openErr = errors.New("connection refused")
	for i := 0; i < 3; i++ {
		if err := e.run(t); err == nil {
			t.Fatal("no error")
		}
	}
	f := e.bus.byID(events.EvDriftFailed)
	if len(f) != 1 || f[0].Fields["detail"] != "directory_unavailable" {
		t.Fatalf("1402s: %+v", f)
	}
	if len(e.bus.byID(events.EvDriftCleared)) != 0 {
		t.Fatal("1401 while the DC is down")
	}
	s := e.state(t)
	if _, ok := s.Open["pso|PSO-Baseline|min_length"]; !ok || len(s.Open) != 1 {
		t.Fatalf("open findings lost: %+v", s)
	}
	if !s.Alerted["directory_unavailable"].Equal(at(3, 0)) {
		t.Fatalf("alert time: %+v", s.Alerted)
	}

	// PickDC failing is the same.
	e2 := newDriftEnv(t)
	e2.svc.PickDC = func(context.Context, string, string, []string) (string, error) { return "", errors.New("no DC") }
	if err := e2.run(t); err == nil || len(e2.bus.byID(events.EvDriftFailed)) != 1 {
		t.Fatalf("pick DC: %v %+v", err, e2.bus.evs)
	}
	// A directory without the object reader is the same.
	e3 := newDriftEnv(t)
	e3.svc.OpenDir = func(context.Context, string, string) (ad.Directory, error) { return plainDir{e3.dir}, nil }
	if err := e3.run(t); err == nil {
		t.Fatal("no error")
	}
	if f := e3.bus.byID(events.EvDriftFailed); len(f) != 1 || f[0].Fields["detail"] != "directory_unavailable" {
		t.Fatalf("no reader: %+v", f)
	}
}

// plainDir hides the fake's ObjectReader methods.
type plainDir struct{ ad.Directory }

// Review focus 2: an attribute the sync identity cannot read is reported as
// not readable once a day, never as drift; its open findings stay open.
func TestDriftJobNotReadable(t *testing.T) {
	e := newDriftEnv(t)
	e.dir.SetGMSAState(dGMSA, ad.GMSAState{SAM: "adhibp-sync$", Retrievers: []string{dHost}, Enabled: false})
	_ = e.run(t) // gmsa enabled finding open
	e.dir.SetGMSAState(dGMSA, ad.GMSAState{SAM: "adhibp-sync$", Retrievers: []string{dHost}, Enabled: true})
	e.dir.Hide(dGMSA, "msDS-GroupMSAMembership")
	for i := 0; i < 5; i++ {
		if err := e.run(t); err != nil {
			t.Fatal(err)
		}
	}
	f := e.bus.byID(events.EvDriftFailed)
	if len(f) != 1 || f[0].Fields["detail"] != "not_readable" || f[0].Fields["rows"] != "gmsa adhibp-sync$ state" {
		t.Fatalf("1402s: %+v", f)
	}
	if len(e.bus.byID(events.EvDriftDetected)) != 1 || len(e.bus.byID(events.EvDriftCleared)) != 0 {
		t.Fatalf("drift events: %+v", e.bus.evs)
	}
	if _, ok := e.state(t).Open["gmsa|adhibp-sync$|enabled"]; !ok {
		t.Fatal("unreadable row's finding cleared")
	}
}

func TestDriftJobStateUnreadable(t *testing.T) {
	e := newDriftEnv(t)
	if err := os.WriteFile(e.svc.Paths.DriftState(), []byte(`{"format": 99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e.setMinLength(12)
	for i := 0; i < 3; i++ {
		if err := e.run(t); err != nil {
			t.Fatal(err)
		}
	}
	f := e.bus.byID(events.EvDriftFailed)
	if len(f) != 1 || f[0].Fields["detail"] != "state_unreadable" || len(e.bus.byID(events.EvDriftDetected)) != 1 {
		t.Fatalf("events: %+v", e.bus.evs)
	}
	if s := e.state(t); len(s.Open) != 1 {
		t.Fatalf("state not rewritten: %+v", s)
	}
}

// Unparsed ACE findings carry hex: the event gets <hex> and at most 200
// characters, the state keeps the full value.
func TestDriftEventHexAndLength(t *testing.T) {
	hex := strings.Repeat("0123456789abcdef", 3)
	long := strings.Repeat("x", 300)
	if got := driftEventText("raw "+hex+" end", 200); got != "raw <hex> end" {
		t.Fatalf("%q", got)
	}
	if got := driftEventText(long, 200); len(got) > 200 || !strings.HasPrefix(got, "xxx") {
		t.Fatalf("len %d", len(got))
	}
	if _, err := events.New(events.EvDriftDetected, map[string]string{"found": driftEventText(hex+long, 200)}); err != nil {
		t.Fatal(err)
	}
}

func TestDigestListsOpenDrift(t *testing.T) {
	e := newDriftEnv(t)
	// Nothing open, desired.json fine: no drift lines.
	_ = e.run(t)
	if err := e.svc.digestJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := e.bus.digests[0]; len(d.Drift) != 0 {
		t.Fatalf("drift lines with nothing open: %q", d.Drift)
	}
	e.setMinLength(12)
	_ = e.run(t)
	_ = e.svc.digestJob(context.Background())
	got := strings.Join(e.bus.digests[1].Drift, "\n")
	want := "drift: 1 open\n  pso PSO-Baseline min_length: 15 → 12 (since 2026-12-04)"
	if got != want {
		t.Fatalf("drift lines:\n%s\nwant:\n%s", got, want)
	}
	// desired.json missing at the last check: a line says so.
	_ = os.Remove(e.svc.Paths.Desired())
	_ = e.run(t)
	_ = e.svc.digestJob(context.Background())
	if got := strings.Join(e.bus.digests[2].Drift, "\n"); !strings.Contains(got, "drift: 1 open") ||
		!strings.Contains(got, "desired.json missing at the last check") {
		t.Fatalf("drift lines:\n%s", got)
	}
}

// Values that are not codes or numbers (a DN, a SID, an account) are in
// expected/found only; change carries code and number values.
func TestDriftEventChangeField(t *testing.T) {
	e := newDriftEnv(t)
	e.setMinLength(12)
	e.dir.SetGMSAState(dGMSA, ad.GMSAState{SAM: "adhibp-sync$", Retrievers: []string{"S-1-5-21-1-2-3-9999"}, Enabled: true})
	_ = e.run(t)
	evs := e.bus.byID(events.EvDriftDetected)
	if len(evs) != 2 {
		t.Fatalf("1400s: %+v", evs)
	}
	for _, ev := range evs {
		switch ev.Fields["attribute"] {
		case "min_length":
			if ev.Fields["change"] != "15 → 12" || ev.Fields["expected"] != "15" {
				t.Fatalf("%+v", ev.Fields)
			}
		case "retrievers":
			if _, ok := ev.Fields["change"]; ok || ev.Fields["found"] != "S-1-5-21-1-2-3-9999" {
				t.Fatalf("%+v", ev.Fields)
			}
		default:
			t.Fatalf("%+v", ev.Fields)
		}
	}
}

// Rows are throttled one by one: a newly unreadable row alerts at once even
// though another row alerted an hour ago; an alerted row repeats only after
// 24 h.
func TestDriftJobNewRowAlertsAtOnce(t *testing.T) {
	e := newDriftEnv(t)
	e.dir.Hide(dGMSA, "msDS-GroupMSAMembership") // row A
	_ = e.run(t)
	e.dir.Hide(dPSO, "msDS-MinimumPasswordLength") // row B, an hour later
	_ = e.run(t)
	_ = e.run(t)
	f := e.bus.byID(events.EvDriftFailed)
	if len(f) != 2 || f[0].Fields["rows"] != "gmsa adhibp-sync$ state" || f[1].Fields["rows"] != "pso PSO-Baseline settings" {
		t.Fatalf("1402s: %+v", f)
	}
	for i := 0; i < 21; i++ { // up to 24 h after A
		_ = e.run(t)
	}
	if n := len(e.bus.byID(events.EvDriftFailed)); n != 2 {
		t.Fatalf("repeat within 24 h: %d", n)
	}
	_ = e.run(t) // A due again, B not yet
	if f := e.bus.byID(events.EvDriftFailed); len(f) != 3 || f[2].Fields["rows"] != "gmsa adhibp-sync$ state" {
		t.Fatalf("after 24 h: %+v", f)
	}
}

// With account_names hashed or none, the digest hides values that are not
// codes or numbers.
func TestDigestHidesValuesWhenNamesHidden(t *testing.T) {
	for _, mode := range []string{"plain", "hashed", "none"} {
		e := newDriftEnv(t)
		e.svc.Cfg.Outputs.AccountNames = mode
		e.setMinLength(12)
		e.dir.SetGMSAState(dGMSA, ad.GMSAState{SAM: "adhibp-sync$", Retrievers: []string{"S-1-5-21-1-2-3-9999"}, Enabled: true})
		_ = e.run(t)
		_ = e.svc.digestJob(context.Background())
		got := strings.Join(e.bus.digests[0].Drift, "\n")
		if !strings.Contains(got, "  pso PSO-Baseline min_length: 15 → 12 (since 2026-12-04)") {
			t.Fatalf("%s: %s", mode, got)
		}
		hidden := strings.Contains(got, "  gmsa adhibp-sync$ retrievers (values hidden) (since 2026-12-04)")
		if leaked := strings.Contains(got, "9999"); (mode == "plain") != leaked || (mode != "plain") != hidden {
			t.Fatalf("%s: %s", mode, got)
		}
	}
}

// adhibp.yaml on disk differs from the version desired.json was written
// for: one 1402 desired_stale per day, and the comparison still runs.
func TestDriftJobDesiredStale(t *testing.T) {
	e := newDriftEnv(t)
	cfg := []byte("domains: []\n")
	if err := os.WriteFile(e.svc.Paths.Config(), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cfg)
	e.want.ConfigSHA256 = hex.EncodeToString(sum[:])
	e.writeDesired(t)
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if n := len(e.bus.byID(events.EvDriftFailed)); n != 0 {
		t.Fatalf("1402 with a matching config: %+v", e.bus.evs)
	}
	if err := os.WriteFile(e.svc.Paths.Config(), []byte("domains: [] # edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.setMinLength(12)
	for i := 0; i < 24; i++ {
		if err := e.run(t); err != nil {
			t.Fatal(err)
		}
	}
	f := e.bus.byID(events.EvDriftFailed)
	if len(f) != 1 || f[0].Fields["detail"] != "desired_stale" || len(f[0].Fields) != 1 {
		t.Fatalf("1402s: %+v", f)
	}
	if len(e.bus.byID(events.EvDriftDetected)) != 1 {
		t.Fatalf("comparison did not run: %+v", e.bus.evs)
	}
	_ = e.run(t)
	if n := len(e.bus.byID(events.EvDriftFailed)); n != 2 {
		t.Fatalf("after 24 h: %d 1402s", n)
	}
}

// Minor: a finding whose 1400 cannot be built is not recorded as open, so
// the next check raises it again.
func TestDriftJobUnemittedFindingRetried(t *testing.T) {
	e := newDriftEnv(t)
	e.setMinLength(12)
	driftNewEvent = func(int, map[string]string) (events.Event, error) { return events.Event{}, errors.New("refused") }
	defer func() { driftNewEvent = events.New }()
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if n := len(e.bus.byID(events.EvDriftDetected)); n != 0 {
		t.Fatalf("%d 1400s", n)
	}
	if _, ok := e.state(t).Open["pso|PSO-Baseline|min_length"]; ok {
		t.Fatal("finding recorded open although its 1400 was not emitted")
	}
	driftNewEvent = events.New
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if n := len(e.bus.byID(events.EvDriftDetected)); n != 1 {
		t.Fatalf("not retried: %d 1400s", n)
	}
	if _, ok := e.state(t).Open["pso|PSO-Baseline|min_length"]; !ok {
		t.Fatal("finding not open after its 1400")
	}
}
