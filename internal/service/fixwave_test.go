package service

import (
	"context"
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
)

// I1 (b): a due time older than psoDueWindow still starts adhibp-pso (it
// records late), at most once a day; a recent one starts it every hour.
func TestStartPSOJobOldDueOncePerDay(t *testing.T) {
	e := newSyncEnv(t)
	e.svc.Cfg.Domains[0].Policies.Staging = true
	writeDue(t, e, e.now.Add(-26*time.Hour))
	run := func() {
		t.Helper()
		if err := e.svc.startPSOJob(context.Background()); err != nil && !errors.Is(err, ErrSkipped) {
			t.Fatal(err)
		}
		e.starter.running = false // adhibp-pso stops after its run
	}
	run()
	if e.starter.starts != 1 {
		t.Fatalf("old due: %d starts, want 1", e.starter.starts)
	}
	for i := 0; i < 23; i++ {
		e.now = e.now.Add(time.Hour)
		run()
	}
	if e.starter.starts != 1 {
		t.Fatalf("within a day: %d starts, want 1", e.starter.starts)
	}
	e.now = e.now.Add(time.Hour)
	run()
	if e.starter.starts != 2 {
		t.Fatalf("after a day: %d starts, want 2", e.starter.starts)
	}
	// A recent due time starts it every hour, whatever the old ones.
	writeDue(t, e, e.now.Add(-26*time.Hour), e.now)
	run()
	e.now = e.now.Add(time.Hour)
	run()
	if e.starter.starts != 4 {
		t.Fatalf("recent due: %d starts, want 4", e.starter.starts)
	}
}

// I1 (a): a staged change that cannot be started raises 1803 (severity 7),
// at most once a day per cause.
func TestStartPSOJobFailureAlerts(t *testing.T) {
	e := newSyncEnv(t)
	e.svc.Cfg.Domains[0].Policies.Staging = true
	writeDue(t, e, e.now)
	e.starter.startErr = errors.New("access denied")
	for i := 0; i < 3; i++ {
		if err := e.svc.startPSOJob(context.Background()); err == nil {
			t.Fatal("start failure not returned")
		}
		e.now = e.now.Add(time.Hour)
		writeDue(t, e, e.now)
	}
	evs := e.bus.byID(events.EvPSONotStarted)
	if len(evs) != 1 || evs[0].Severity != 7 || evs[0].Fields["detail"] != "start_failed" {
		t.Fatalf("1803 %+v", evs)
	}
	e.now = e.now.Add(24 * time.Hour)
	writeDue(t, e, e.now)
	_ = e.svc.startPSOJob(context.Background())
	if n := len(e.bus.byID(events.EvPSONotStarted)); n != 2 {
		t.Fatalf("%d 1803 after a day, want 2", n)
	}
	// Another cause alerts on its own: due.json unreadable.
	if err := os.WriteFile(e.svc.Paths.PSODue(), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = e.svc.startPSOJob(context.Background())
	evs = e.bus.byID(events.EvPSONotStarted)
	if len(evs) != 3 || evs[2].Fields["detail"] != "due_unreadable" {
		t.Fatalf("1803 %+v", evs)
	}
}

// I2: a run that wrote AD but could not record the result leaves the PSOs
// at the new values: the next start records applied (already applied),
// not drifted. A PSO still at the expected value is drifted as before.
func TestPSOServiceAlreadyApplied(t *testing.T) {
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-5*time.Minute), true, minLenChange("baseline", 15), minLenChange("rotate", 15)))
	for _, g := range []ad.GUID{psoBaselineGUID, psoRotateGUID} {
		p, _ := e.fake.ReadPSOByGUID(context.Background(), g)
		p.Settings.MinLength = 15
		e.fake.SetPSO(g, p)
	}
	e.run()
	if e.dir.writes != 0 {
		t.Fatalf("%d writes", e.dir.writes)
	}
	evs := e.only(events.EvStagedApplied, events.EvStagedApplied)
	for i, name := range []string{"adhibp-baseline", "adhibp-rotate"} {
		if evs[i].Severity != 7 {
			t.Errorf("1800 severity %d, want 7 (weakens)", evs[i].Severity)
		}
		wantFields(t, evs[i], map[string]string{"id": "s1", "pso": name, "before": "min_length=15", "after": "min_length=15", "weaken": "true", "detail": "already_applied"})
	}
	res := e.results()
	if len(res) != 1 || res[0].Outcome != "applied" || res[0].Detail != "already applied" {
		t.Fatalf("results %+v", res)
	}

	// Only one PSO at the new value: drifted.
	e = newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-5*time.Minute), false, minLenChange("baseline", 15), minLenChange("rotate", 15)))
	p, _ := e.fake.ReadPSOByGUID(context.Background(), psoBaselineGUID)
	p.Settings.MinLength = 15
	e.fake.SetPSO(psoBaselineGUID, p)
	e.run()
	if res := e.results(); len(res) != 1 || res[0].Outcome != "drifted" || e.dir.writes != 0 {
		t.Fatalf("results %+v, %d writes", res, e.dir.writes)
	}
}

// I2: adhibp-pso writes nothing when it could not record the result.
func TestPSOServiceRefusesWriteWhenResultsUnwritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write a read-only file")
	}
	e := newPSOEnv(t)
	e.stage(e.entry("s1", e.now.Add(-5*time.Minute), false, minLenChange("baseline", 15)))
	if err := os.WriteFile(e.p.PSOResults(), nil, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RunOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "results") {
		t.Fatalf("RunOnce: %v", err)
	}
	if e.dir.writes != 0 || e.minLen(psoBaselineGUID) != 12 {
		t.Fatalf("%d writes, min length %d", e.dir.writes, e.minLen(psoBaselineGUID))
	}
}

// Minor: the PSO relay passes only the events adhibp-pso emits (1800,
// 1801, 1310), whatever their severity: the PSO gMSA writes events\pso,
// so it must not be able to forge an audit or drift alert.
func TestPSORelayOnlyPSOEvents(t *testing.T) {
	r := newRelayEnv(t)
	if err := os.MkdirAll(r.p.PSOEvents(), 0o755); err != nil {
		t.Fatal(err)
	}
	at := r.now.Add(-time.Hour)
	var data []byte
	data = append(data, eventLine(t, events.EvPrivilegedFlag, at, map[string]string{"user": "admin1", "run_id": "p1"})...)
	data = append(data, eventLine(t, events.EvDriftDetected, at, map[string]string{"object": "x"})...)
	data = append(data, eventLine(t, events.EvStagedApplied, at, map[string]string{"id": "s1", "pso": "adhibp-baseline"})...)
	data = append(data, eventLine(t, events.EvStagedNotApplied, at, map[string]string{"id": "s2", "detail": "late"})...)
	data = append(data, eventLine(t, events.EvStopTimeout, at, map[string]string{"job": "adhibp-pso"})...)
	if err := os.WriteFile(filepath.Join(r.p.PSOEvents(), "events-2026-12-04.jsonl"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	out := &fakeSink{limit: -1}
	s := &SyncService{Cfg: testConfig(), Paths: r.p, Now: func() time.Time { return r.now }, PSORelay: out}
	s.Cfg.Domains[0].Policies.Staging = true
	if !hasJob(s, "relay-alerts") {
		t.Fatal("no relay job with only the PSO relay")
	}
	if err := s.relayJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got []int
	for _, e := range out.evs {
		got = append(got, e.ID)
	}
	if !reflect.DeepEqual(got, []int{events.EvStagedApplied, events.EvStagedNotApplied, events.EvStopTimeout}) {
		t.Fatalf("relayed %v", got)
	}
}

// I5: the PSO relay forwards to email and syslog, never the Event Log or
// JSON lines (adhibp-pso writes those itself).
func TestPSORelayOutputs(t *testing.T) {
	cfg := testConfig()
	if _, ok := psoRelayOutputs(cfg); ok {
		t.Fatal("PSO relay with staging off")
	}
	cfg.Domains[0].Policies.Staging = true
	if _, ok := psoRelayOutputs(cfg); ok {
		t.Fatal("PSO relay with neither email nor syslog")
	}
	cfg.Outputs.Syslog = []config.Syslog{{Target: "udp://siem.corp.contoso.com:514", Format: "rfc5424"}}
	cfg.Outputs.EventLog.Enabled = true
	cfg.Outputs.JSONL = &config.JSONL{Dir: `C:\logs`}
	oc, ok := psoRelayOutputs(cfg)
	if !ok || len(oc.Syslog) != 1 || oc.EventLog.Enabled || oc.JSONL != nil || oc.Email != nil || oc.AccountNames != "plain" {
		t.Fatalf("outputs %+v %t", oc, ok)
	}
}

// stopsAfter is a Starter whose service reports running for n queries
// after a start, then stopped.
type stopsAfter struct {
	fakeStarter
	n, left int
}

func (s *stopsAfter) Running(name string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return false, nil
	}
	if s.left == 0 {
		s.running = false
		return false, nil
	}
	s.left--
	return true, nil
}

func (s *stopsAfter) Start(name string) error {
	err := s.fakeStarter.Start(name)
	s.mu.Lock()
	s.left = s.n
	s.mu.Unlock()
	return err
}

// I5: once it has started adhibp-pso, start-pso waits for it to stop and
// relays its events then, not at the next hourly relay.
func TestStartPSOJobRelaysAfterStop(t *testing.T) {
	e := newSyncEnv(t)
	e.svc.Cfg.Domains[0].Policies.Staging = true
	st := &stopsAfter{n: 2}
	e.svc.Starter = st
	e.svc.psoPoll = time.Millisecond
	out := &fakeSink{limit: -1}
	e.svc.PSORelay = out
	writeDue(t, e, e.now)
	if err := os.MkdirAll(e.svc.Paths.PSOEvents(), 0o755); err != nil {
		t.Fatal(err)
	}
	// adhibp-pso's events, as it writes them while running.
	line := eventLine(t, events.EvStagedNotApplied, e.now, map[string]string{"id": "s1", "detail": "drifted"})
	if err := os.WriteFile(filepath.Join(e.svc.Paths.PSOEvents(), "events-x.jsonl"), line, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.startPSOJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st.starts != 1 || st.running || len(out.byID(events.EvStagedNotApplied)) != 1 {
		t.Fatalf("starts %d running %t relayed %+v", st.starts, st.running, out.evs)
	}
}
