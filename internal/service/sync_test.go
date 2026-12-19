package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/hashstore"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/syncer"
)

type fakeStarter struct {
	mu       sync.Mutex
	running  bool
	startErr error
	starts   int
	names    []string
}

func (f *fakeStarter) Running(string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running, nil
}

func (f *fakeStarter) Start(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name != AuditServiceName && name != PSOServiceName {
		return fmt.Errorf("unexpected service %q", name)
	}
	if f.startErr != nil {
		return f.startErr
	}
	f.starts++
	f.names = append(f.names, name)
	f.running = true
	return nil
}

type fakeBus struct {
	recEmitter
	digests []outputs.DigestData
}

func (b *fakeBus) Digest(_ time.Time, d outputs.DigestData) error {
	b.digests = append(b.digests, d)
	return nil
}

type syncEnv struct {
	svc     *SyncService
	bus     *fakeBus
	starter *fakeStarter
	now     time.Time
	picks   int
	result  syncer.Result
	err     error
	stop    context.CancelFunc
	dry     []bool // the dryRun argument of every SyncRun call
	paused  []bool // the paused argument of every SyncRun call
}

func newSyncEnv(t *testing.T) *syncEnv {
	t.Helper()
	root := t.TempDir()
	mkdirs(t, root)
	e := &syncEnv{bus: &fakeBus{}, starter: &fakeStarter{}, now: at(2, 0)}
	s := NewSyncService(testConfig(), Paths{Root: root}, e.bus, e.starter, time.UTC, t.Logf)
	s.Now = func() time.Time { return e.now }
	s.psoPoll, s.psoWait = time.Millisecond, 20*time.Millisecond
	runCtx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	s.SetRunContext(runCtx)
	e.stop = stop
	s.PickDC = func(_ context.Context, realm, prefer string, fb []string) (string, error) {
		e.picks++
		if realm != testRealm || prefer != "pdc" || len(fb) != 1 {
			t.Errorf("PickDC(%q, %q, %v)", realm, prefer, fb)
		}
		return "dc1.corp.contoso.com", nil
	}
	s.OpenDir = func(_ context.Context, server, _ string) (ad.Directory, error) {
		if server != "dc1.corp.contoso.com" {
			t.Errorf("OpenDir(%q): not the picked DC", server)
		}
		return ad.NewFake(), nil
	}
	s.SyncRun = func(_ context.Context, _ ad.Directory, _ *config.Domain, _ syncer.Registry, _ syncer.FlagReader, bus syncer.Emitter, dry, paused bool) (syncer.Result, error) {
		e.dry = append(e.dry, dry)
		e.paused = append(e.paused, paused)
		ev, _ := events.New(events.EvSyncSummary, map[string]string{"added": "1"})
		bus.Emit(ev)
		return e.result, e.err
	}
	e.svc = s
	return e
}

// writeSnap publishes an audit snapshot with mode m.
func (e *syncEnv) writeSnap(t *testing.T, m state.Mode) {
	t.Helper()
	snap := state.Snapshot{Version: state.SnapshotVersion, WrittenAt: e.svc.Now(), Mode: m, OpenFlags: []state.SnapshotFlag{}}
	if err := state.WriteSnapshot(e.svc.Paths.Snapshot(), snap, nil); err != nil {
		t.Fatal(err)
	}
}

// TestSyncDryFollowsTheLedgerMode: the audit ledger's mode (published in
// snapshot.json) is the only authority. The config's enforcement.mode is a
// seed for a new audit.db and plays no part here.
func TestSyncDryFollowsTheLedgerMode(t *testing.T) {
	cases := []struct {
		name    string
		cfgMode string
		snap    state.Mode // "" = no snapshot
		bad     bool       // an unreadable snapshot
		wantDry bool
	}{
		{"no snapshot", "enforced", "", false, true},
		{"unreadable snapshot", "enforced", "", true, true},
		{"ledger report-only, config enforced", "enforced", state.ModeReportOnly, false, true},
		{"ledger enforced, config report-only", "report-only", state.ModeEnforced, false, false},
		{"ledger auto", "report-only", state.ModeAuto, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newSyncEnv(t)
			e.svc.Cfg.Domains[0].Enforcement.Mode = c.cfgMode
			switch {
			case c.bad:
				if err := os.WriteFile(e.svc.Paths.Snapshot(), []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			case c.snap != "":
				e.writeSnap(t, c.snap)
			}
			if err := e.svc.syncJob(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(e.dry) != 1 || e.dry[0] != c.wantDry {
				t.Fatalf("dryRun = %v, want [%v]", e.dry, c.wantDry)
			}
		})
	}
}

func TestSyncJobsWiring(t *testing.T) {
	e := newSyncEnv(t)
	names := map[string]Job{}
	for _, j := range e.svc.Jobs() {
		names[j.Name] = j
	}
	if len(names) != 5 || names["drift"].Run == nil || names["nightly-watch"].Run == nil || names["sync"].Window != nil || names["start-audit"].Window == nil || names["hashes"].LastRun == nil || names["start-audit"].LastRun == nil {
		t.Fatalf("jobs: %+v", names)
	}
	if got := names["start-audit"].Spec.Next(at(0, 0)); !got.Equal(at(1, 30)) {
		t.Fatalf("start-audit next %v", got)
	}
	e.svc.Cfg.Outputs.Email = &config.Email{Digest: "daily"}
	var digest *Job
	for _, j := range e.svc.Jobs() {
		if j.Name == "digest" {
			digest = &j
		}
	}
	if digest == nil || !digest.Spec.Next(at(0, 0)).Equal(at(5, 0)) {
		t.Fatalf("digest job: %+v", digest)
	}
}

func TestSyncJobRecheckOnlyInWindow(t *testing.T) {
	e := newSyncEnv(t)
	e.result = syncer.Result{RecheckNeeded: true, Gaps: []ad.User{{SAM: "a"}}}
	e.now = at(12, 0) // outside 01:00-05:00
	if err := e.svc.syncJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.starter.starts != 0 {
		t.Fatal("re-check started outside the window")
	}
	e.now = at(2, 0)
	if err := e.svc.syncJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.starter.starts != 1 {
		t.Fatalf("%d starts, want 1", e.starter.starts)
	}
	// Audit still running: the next trigger does not start a second one.
	if err := e.svc.syncJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.starter.starts != 1 {
		t.Fatalf("%d starts while running, want 1", e.starter.starts)
	}
	if e.picks != 3 {
		t.Fatalf("PickDC called %d times for 3 runs", e.picks)
	}
	st := e.svc.StatusInfo(context.Background())
	if st.CoverageGaps == nil || *st.CoverageGaps != 1 {
		t.Fatalf("gaps: %+v", st.CoverageGaps)
	}
}

func TestSyncJobAbortedIsNotACrash(t *testing.T) {
	e := newSyncEnv(t)
	e.err = fmt.Errorf("%w: ou_vanished", syncer.ErrAborted)
	err := e.svc.syncJob(context.Background())
	if !errors.Is(err, ErrSkipped) {
		t.Fatalf("err %v, want ErrSkipped", err)
	}
	tr := NewTracker()
	tr.finish("sync", at(2, 0), err)
	if r := tr.Snapshot()[0].LastResult; r != "skipped: sync aborted" {
		t.Fatalf("result %q", r)
	}
	e.err = errors.New("registry broken")
	if err := e.svc.syncJob(context.Background()); err == nil || errors.Is(err, ErrSkipped) {
		t.Fatalf("real failure reported as %v", err)
	}
}

func TestStartAuditSequencing(t *testing.T) {
	e := newSyncEnv(t)
	if err := e.svc.startAudit("nightly"); err != nil || e.starter.starts != 1 {
		t.Fatalf("start: %v, %d starts", err, e.starter.starts)
	}
	if err := e.svc.startAudit("nightly"); !errors.Is(err, ErrSkipped) || e.starter.starts != 1 {
		t.Fatalf("second start while running: %v, %d starts", err, e.starter.starts)
	}
	e.starter.running, e.starter.startErr = false, ErrAlreadyRunning // raced with another start
	if err := e.svc.startAudit("recheck"); !errors.Is(err, ErrSkipped) {
		t.Fatalf("race: %v", err)
	}
	e.starter.startErr = errors.New("access denied")
	if err := e.svc.startAudit("recheck"); err == nil || errors.Is(err, ErrSkipped) {
		t.Fatalf("start failure: %v", err)
	}
}

func TestHashesJobEvents(t *testing.T) {
	e := newSyncEnv(t)
	e.svc.UpdateStore = func(context.Context, string, func(context.Context, *hashstore.Writer) error, func(string) (uint64, error)) (hashstore.Manifest, error) {
		return hashstore.Manifest{}, hashstore.ErrNoSpace
	}
	if err := e.svc.hashesJob(context.Background()); !errors.Is(err, hashstore.ErrNoSpace) {
		t.Fatalf("err %v", err)
	}
	if ev := e.bus.byID(events.EvStoreInvalid); len(ev) != 1 || ev[0].Fields["detail"] != "no_space" {
		t.Fatalf("1300: %+v", ev)
	}
	e.svc.UpdateStore = func(context.Context, string, func(context.Context, *hashstore.Writer) error, func(string) (uint64, error)) (hashstore.Manifest, error) {
		return hashstore.Manifest{}, errors.New("range 0x00042: 503")
	}
	_ = e.svc.hashesJob(context.Background())
	if ev := e.bus.byID(events.EvDownloadFailed); len(ev) != 1 {
		t.Fatalf("1301: %+v", ev)
	}
	e.svc.UpdateStore = func(_ context.Context, root string, _ func(context.Context, *hashstore.Writer) error, _ func(string) (uint64, error)) (hashstore.Manifest, error) {
		if root != e.svc.Paths.Root {
			t.Errorf("root %q", root)
		}
		return hashstore.Manifest{Version: "20261204T001500Z", Count: 42}, nil
	}
	if err := e.svc.hashesJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	end := e.bus.byID(events.EvJobEnd)
	if len(end) != 3 || end[2].Fields["store_version"] != "20261204T001500Z" || end[2].Fields["outcome"] != "ok" {
		t.Fatalf("1001: %+v", end)
	}
	if n := len(e.bus.byID(events.EvJobStart)); n != 3 {
		t.Fatalf("%d 1000 events", n)
	}
}

func TestLastNightlyFromSnapshot(t *testing.T) {
	e := newSyncEnv(t)
	if last, err := e.svc.lastNightly(); err != nil || !last.IsZero() {
		t.Fatalf("no snapshot: %v %v", last, err)
	}
	// audit.db is never opened by the sync service: make it unreadable.
	if err := os.WriteFile(e.svc.Paths.AuditDB(), []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := state.Snapshot{Version: state.SnapshotVersion, WrittenAt: e.svc.Now(), Mode: state.ModeReportOnly,
		LastNightly: at(1, 31), OpenFlags: []state.SnapshotFlag{}}
	if err := state.WriteSnapshot(e.svc.Paths.Snapshot(), snap, nil); err != nil {
		t.Fatal(err)
	}
	if last, err := e.svc.lastNightly(); err != nil || !last.Equal(at(1, 31)) {
		t.Fatalf("got %v %v", last, err)
	}
	st := e.svc.StatusInfo(context.Background())
	if st.Mode != "report-only" || st.Flagged == nil || *st.Flagged != 0 {
		t.Fatalf("status %+v", st)
	}
	// A snapshot from the future is rejected, not believed.
	snap.LastNightly = e.svc.Now().Add(time.Hour)
	state.WriteSnapshot(e.svc.Paths.Snapshot(), snap, nil)
	if _, err := e.svc.lastNightly(); !errors.Is(err, state.ErrBadSnapshot) {
		t.Fatalf("future snapshot: %v", err)
	}
}

func TestDigestCountsEventsAndReports(t *testing.T) {
	e := newSyncEnv(t)
	if err := e.svc.syncJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	report := `{"type":"account","user":"jdoe","action":"flag","event":1100,"breached":true}
{"type":"account","user":"svc1","action":"report","event":1104,"breached":true}
{"type":"account","user":"ok1","action":"none","breached":false}
{"type":"summary","run_id":"x"}
`
	if err := os.WriteFile(filepath.Join(e.svc.Paths.Reports(), "20261204T013000Z-abcd.jsonl"), []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	e.now = time.Now()
	if err := e.svc.digestJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(e.bus.digests) != 1 {
		t.Fatal("no digest sent")
	}
	d := e.bus.digests[0]
	if d.Counts[events.EvSyncSummary] != 1 || d.Counts[events.EvFlagged] != 1 || d.Counts[1104] != 1 || len(d.Accounts[events.EvFlagged]) != 1 || d.Accounts[events.EvFlagged][0] != "jdoe" {
		t.Fatalf("digest: %+v", d)
	}
	// Counts reset after a digest.
	e.now = e.now.Add(time.Minute)
	if err := e.svc.digestJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := e.bus.digests[1]; len(d.Counts) != 0 {
		t.Fatalf("second digest counts: %v", d.Counts)
	}
}

func TestUserStatus(t *testing.T) {
	flaggedAt := at(1, 30)
	ft := func(t time.Time) int64 { return t.UnixNano()/100 + 116444736000000000 }
	u := ad.User{SAM: "jdoe", PwdLastSet: ft(flaggedAt.Add(time.Hour))}
	if us := userStatus(u, nil); us.Flagged || us.Status != "" || us.User != "jdoe" {
		t.Fatalf("never flagged: %+v", us)
	}
	open := &state.Flag{SAM: "jdoe", FlaggedAt: flaggedAt, ExpiresAt: flaggedAt.Add(14 * 24 * time.Hour), Offences: 1, Status: state.StatusFlagged}
	us := userStatus(u, open)
	if !us.Flagged || !us.PasswordChanged || !us.Deadline.Equal(open.ExpiresAt) || us.Offences != 1 {
		t.Fatalf("open flag: %+v", us)
	}
	u.PwdLastSet = ft(flaggedAt.Add(2 * time.Second)) // the tool's own write
	if us := userStatus(u, open); us.PasswordChanged {
		t.Fatal("own pwdLastSet write counted as a change")
	}
	closed := *open
	closed.Status, closed.CloseReason = state.StatusClosed, "password_passed"
	if us := userStatus(u, &closed); us.Flagged || !us.Cleared || us.CloseReason != "password_passed" {
		t.Fatalf("closed: %+v", us)
	}
}

// M-11: a password left at pwdLastSet = 0 (unexpire_failed, a forced
// expiry, or an administrator's "must change") is shown, flagged or not.
func TestUserStatusMustChange(t *testing.T) {
	u := ad.User{SAM: "jdoe", PwdLastSet: 0}
	if us := userStatus(u, nil); !us.MustChange {
		t.Fatalf("not flagged: %+v", us)
	}
	open := &state.Flag{SAM: "jdoe", FlaggedAt: at(1, 30), ExpiresAt: at(1, 30), Status: state.StatusFlagged}
	if us := userStatus(u, open); !us.MustChange || !us.Flagged || us.PasswordChanged {
		t.Fatalf("flagged: %+v", us)
	}
	u.PwdLastSet = 133000000000000000
	if us := userStatus(u, open); us.MustChange {
		t.Fatalf("normal password: %+v", us)
	}
}

func TestSecretSetEmitsAdminAction(t *testing.T) {
	e := newSyncEnv(t)
	store := &memSecrets{}
	h := e.svc.Handler(store)
	resp := h.Handle(context.Background(), Request{Op: OpSecretSet, Name: SecretSMTP, Secret: "pw", Reason: "new relay"}, Caller{Name: `CORP\admin1`, Admin: true})
	if !resp.OK || store.pw != "pw" {
		t.Fatalf("resp %+v stored %q", resp, store.pw)
	}
	ev := e.bus.byID(events.EvAdminAction)
	if len(ev) != 1 || ev[0].Fields["caller"] != `CORP\admin1` || ev[0].Fields["reason"] != "new relay" || ev[0].Fields["action"] != "secrets_set_smtp" {
		t.Fatalf("1900: %+v", ev)
	}
	for _, f := range ev[0].Fields {
		if f == "pw" {
			t.Fatal("secret in event")
		}
	}
}

type memSecrets struct{ pw string }

func (m *memSecrets) SMTPPassword() (string, error)   { return m.pw, nil }
func (m *memSecrets) SetSMTPPassword(pw string) error { m.pw = pw; return nil }

func TestRunJobViaPipeEmits1900AndRunsUnderTheService(t *testing.T) {
	e := newSyncEnv(t)
	var gotAllow bool
	done := make(chan struct{})
	e.svc.UpdateStoreWith = func(_ context.Context, _ string, o hashstore.UpdateOptions, _ func(context.Context, *hashstore.Writer) error, _ func(string) (uint64, error)) (hashstore.Manifest, error) {
		gotAllow = o.AllowUnreadableCurrent
		close(done)
		return hashstore.Manifest{Version: "v1", Count: 5}, nil
	}
	h := e.svc.Handler(&memSecrets{})
	resp := h.Handle(context.Background(), Request{Op: OpRunJob, Job: "hashes", AllowUnreadableCurrent: true, Reason: "store restored"}, Caller{Name: `CORP\admin1`, Admin: true})
	if !resp.OK {
		t.Fatalf("resp %+v", resp)
	}
	<-done
	e.svc.WaitJobs()
	if !gotAllow {
		t.Fatal("allow_unreadable_current not passed on")
	}
	ev := e.bus.byID(events.EvAdminAction)
	if len(ev) != 1 || ev[0].Fields["action"] != "hashes_update" || ev[0].Fields["caller"] != `CORP\admin1` || ev[0].Fields["reason"] != "store restored" {
		t.Fatalf("1900: %+v", ev)
	}
}

func TestRunJobRefusesWhileRunning(t *testing.T) {
	e := newSyncEnv(t)
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	e.svc.SyncRun = func(_ context.Context, _ ad.Directory, _ *config.Domain, _ syncer.Registry, _ syncer.FlagReader, _ syncer.Emitter, _, _ bool) (syncer.Result, error) {
		started <- struct{}{}
		<-release
		return syncer.Result{}, nil
	}
	h := e.svc.Handler(&memSecrets{})
	req := Request{Op: OpRunJob, Job: "sync", Reason: "r"}
	c := Caller{Name: `CORP\admin1`, Admin: true}
	if r := h.Handle(context.Background(), req, c); !r.OK {
		t.Fatalf("first: %+v", r)
	}
	<-started
	if r := h.Handle(context.Background(), req, c); r.OK || !strings.Contains(r.Error, "already running") {
		t.Fatalf("second: %+v", r)
	}
	close(release)
	e.svc.WaitJobs()
}

func TestPipeJobNeverRunsWithoutAStopContext(t *testing.T) {
	e := newSyncEnv(t)
	e.svc.runCtx = nil
	err := e.svc.runJobRequest(Caller{Name: `CORP\admin1`, Admin: true}, "sync", false, "r")
	if err == nil {
		t.Fatal("a pipe job was started without a stop context")
	}
	if len(e.bus.byID(events.EvAdminAction)) != 0 {
		t.Fatal("1900 emitted for a job that did not start")
	}
}

func TestPipeJobStopsWithTheServiceAndDrains(t *testing.T) {
	e := newSyncEnv(t)
	started := make(chan struct{})
	e.svc.SyncRun = func(ctx context.Context, _ ad.Directory, _ *config.Domain, _ syncer.Registry, _ syncer.FlagReader, _ syncer.Emitter, _, _ bool) (syncer.Result, error) {
		close(started)
		<-ctx.Done() // a pipe job runs on the service's stop context
		return syncer.Result{}, ctx.Err()
	}
	if err := e.svc.runJobRequest(Caller{Name: `CORP\admin1`, Admin: true}, "sync", false, "r"); err != nil {
		t.Fatal(err)
	}
	<-started
	if e.svc.WaitJobsTimeout(20 * time.Millisecond) {
		t.Fatal("drain reported done while the job was running")
	}
	e.stop()
	if !e.svc.WaitJobsTimeout(2 * time.Second) {
		t.Fatal("job did not finish after the stop context was cancelled")
	}
}

func TestPipeJobUpdatesTheTracker(t *testing.T) {
	e := newSyncEnv(t)
	e.svc.Tracker = NewTracker()
	e.err = errors.New("ldap down")
	if err := e.svc.runJobRequest(Caller{Name: `CORP\admin1`, Admin: true}, "sync", false, "r"); err != nil {
		t.Fatal(err)
	}
	e.svc.WaitJobs()
	var got *JobStatus
	for _, j := range e.svc.Tracker.Snapshot() {
		if j.Name == "sync" {
			j := j
			got = &j
		}
	}
	if got == nil || got.Running || got.LastStart.IsZero() || got.LastEnd.IsZero() || !strings.HasPrefix(got.LastResult, "error: ") {
		t.Fatalf("tracker = %+v", got)
	}
	st := e.svc.StatusInfo(context.Background())
	found := false
	for _, j := range st.Jobs {
		found = found || (j.Name == "sync" && strings.HasPrefix(j.LastResult, "error"))
	}
	if !found {
		t.Fatalf("status does not show the pipe job: %+v", st.Jobs)
	}
}

// TestNightlyWatchAlertsOncePerDay: a nightly audit older than 24h plus the
// window length raises an alert, at most once a day per condition.
func TestNightlyWatchAlertsOncePerDay(t *testing.T) {
	e := newSyncEnv(t)
	e.now = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	e.svc.started = e.now
	alerts := func() []events.Event { return e.bus.byID(events.EvRunMissedWindow) }
	check := func() {
		t.Helper()
		if err := e.svc.nightlyWatchJob(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// A fresh nightly: nothing.
	e.writeSnapNightly(t, e.now.Add(-8*time.Hour))
	check()
	if n := len(alerts()); n != 0 {
		t.Fatalf("%d alerts for a fresh nightly", n)
	}
	// 24h + 4h window = 28h. At 27h: nothing; past 28h: one alert.
	e.now = e.now.Add(19 * time.Hour) // 27h after the nightly
	check()
	if n := len(alerts()); n != 0 {
		t.Fatalf("%d alerts inside the limit", n)
	}
	e.now = e.now.Add(2 * time.Hour) // 29h
	check()
	ev := alerts()
	if len(ev) != 1 || ev[0].Fields["detail"] != "nightly_stale" || ev[0].Severity < 7 {
		t.Fatalf("1302: %+v", ev)
	}
	// Hourly checks for the rest of the day stay quiet; the next day alerts again.
	for i := 0; i < 23; i++ {
		e.now = e.now.Add(time.Hour)
		check()
	}
	if n := len(alerts()); n != 1 {
		t.Fatalf("%d alerts within a day", n)
	}
	e.now = e.now.Add(time.Hour)
	check()
	if n := len(alerts()); n != 2 {
		t.Fatalf("%d alerts after a day, want 2", n)
	}
}

func TestNightlyWatchWithoutSnapshot(t *testing.T) {
	e := newSyncEnv(t)
	e.now = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	e.svc.started = e.now
	// No snapshot: counted from the service start, so a new install is not
	// alarmed before its first night.
	if err := e.svc.nightlyWatchJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(e.bus.byID(events.EvRunMissedWindow)); n != 0 {
		t.Fatalf("%d alerts at start", n)
	}
	e.now = e.now.Add(29 * time.Hour)
	if err := e.svc.nightlyWatchJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ev := e.bus.byID(events.EvRunMissedWindow); len(ev) != 1 || ev[0].Fields["detail"] != "nightly_unknown" || ev[0].Severity < 7 {
		t.Fatalf("1302: %+v", ev)
	}
}

func TestDigestShowsNightlyAge(t *testing.T) {
	e := newSyncEnv(t)
	e.now = time.Date(2026, 12, 4, 5, 0, 0, 0, time.UTC)
	e.writeSnapNightly(t, e.now.Add(-3*time.Hour))
	if err := e.svc.digestJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := e.bus.digests[0]; d.NightlyAge != 3*time.Hour {
		t.Fatalf("nightly age %v", d.NightlyAge)
	}
}

func (e *syncEnv) writeSnapNightly(t *testing.T, last time.Time) {
	t.Helper()
	snap := state.Snapshot{Version: state.SnapshotVersion, WrittenAt: last, Mode: state.ModeReportOnly,
		LastNightly: last, OpenFlags: []state.SnapshotFlag{}}
	if err := state.WriteSnapshot(e.svc.Paths.Snapshot(), snap, nil); err != nil {
		t.Fatal(err)
	}
}

// TestSyncJobLogsTheCauseOfAnLDAPAbort: event 1601 carries only the reason
// code, so the underlying error goes to the diagnostic log with the rule
// index (test-run fix item 4).
func TestSyncJobLogsTheCauseOfAnLDAPAbort(t *testing.T) {
	e := newSyncEnv(t)
	var mu sync.Mutex
	var lines []string
	e.svc.Logf = func(f string, a ...any) { mu.Lock(); lines = append(lines, fmt.Sprintf(f, a...)); mu.Unlock() }
	e.result = syncer.Result{PerGroup: map[string]syncer.GroupResult{
		"PSO-Baseline": {Aborted: syncer.ReasonLDAPError, Rule: 1, Err: errors.New("LDAP Result Code 51 \"Busy\"")},
	}}
	e.err = fmt.Errorf("%w: ldap_error", syncer.ErrAborted)
	_ = e.svc.syncJob(context.Background())
	mu.Lock()
	defer mu.Unlock()
	all := strings.Join(lines, "\n")
	if !strings.Contains(all, "rule 1") || !strings.Contains(all, "ldap_error") || !strings.Contains(all, `Code 51 "Busy"`) {
		t.Fatalf("log lacks the rule index and cause:\n%s", all)
	}
}

// writePausedSnap publishes an enforced snapshot carrying a pause.
func (e *syncEnv) writePausedSnap(t *testing.T, p *state.SnapshotPause) {
	t.Helper()
	snap := state.Snapshot{Version: state.SnapshotVersion, WrittenAt: e.svc.Now(), Mode: state.ModeEnforced, OpenFlags: []state.SnapshotFlag{}, Pause: p}
	if err := state.WriteSnapshot(e.svc.Paths.Snapshot(), snap, nil); err != nil {
		t.Fatal(err)
	}
}

func TestSyncDryWhilePaused(t *testing.T) {
	now := at(2, 0)
	snap := &state.Snapshot{Mode: state.ModeEnforced, Pause: &state.SnapshotPause{Since: now.Add(-time.Hour), Until: now.Add(time.Hour), By: `CORP\admin`, Reason: "patching"}}
	if !syncDry(snap, nil, now) {
		t.Fatal("an active pause must make the sync dry")
	}
	snap.Pause.Until = now.Add(-time.Second)
	if syncDry(snap, nil, now) {
		t.Fatal("an expired pause must not make the sync dry")
	}
	snap.Pause = nil
	if syncDry(snap, nil, now) {
		t.Fatal("no pause, enforced: not dry")
	}
}

func TestSyncPausedRunsDryAndTellsTheSyncer(t *testing.T) {
	e := newSyncEnv(t)
	e.writePausedSnap(t, &state.SnapshotPause{Since: e.now.Add(-time.Hour), Until: e.now.Add(time.Hour), By: `CORP\admin`, Reason: "patching"})
	if err := e.svc.syncJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(e.dry) != 1 || !e.dry[0] || !e.paused[0] {
		t.Fatalf("dry %v paused %v, want both true", e.dry, e.paused)
	}
	e.writeSnap(t, state.ModeEnforced)
	if err := e.svc.syncJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.dry[1] || e.paused[1] {
		t.Fatalf("no pause: dry %v paused %v", e.dry, e.paused)
	}
}

// TestSyncPausedStillDownloadsAndChecksDrift: a pause stops only the audit's
// and the sync's writes; hash downloads and drift checks go on.
func TestSyncPausedStillDownloadsAndChecksDrift(t *testing.T) {
	e := newDriftEnv(t)
	e.writePausedSnap(t, &state.SnapshotPause{Since: e.now.Add(-time.Hour), Until: e.now.Add(time.Hour), By: `CORP\admin`, Reason: "patching"})
	downloads := 0
	e.svc.UpdateStore = func(context.Context, string, func(context.Context, *hashstore.Writer) error, func(string) (uint64, error)) (hashstore.Manifest, error) {
		downloads++
		return hashstore.Manifest{Version: "20261204T001500Z", Count: 1}, nil
	}
	if err := e.svc.hashesJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if downloads != 1 {
		t.Fatalf("hash download ran %d times while paused", downloads)
	}
	e.setMinLength(8)
	if err := e.run(t); err != nil {
		t.Fatal(err)
	}
	if ev := e.bus.byID(events.EvDriftDetected); len(ev) == 0 {
		t.Fatalf("no drift finding while paused; events: %+v", e.bus.evs)
	}
}

func TestStillPausedDaily(t *testing.T) {
	e := newSyncEnv(t)
	since := at(2, 0)
	until := since.Add(72 * time.Hour)
	e.writePausedSnap(t, &state.SnapshotPause{Since: since, Until: until, By: `CORP\admin`, Reason: "patching"})
	tick := func(d time.Duration) int {
		e.now = since.Add(d)
		e.writePausedSnapAt(t, since, until)
		if err := e.svc.syncJob(context.Background()); err != nil {
			t.Fatal(err)
		}
		return len(e.bus.byID(events.EvStillPaused))
	}
	for _, c := range []struct {
		at   time.Duration
		want int
	}{
		{time.Hour, 0}, {23 * time.Hour, 0}, {24 * time.Hour, 1}, {24*time.Hour + 30*time.Minute, 1},
		{25 * time.Hour, 1}, {47 * time.Hour, 1}, {48 * time.Hour, 2}, {71 * time.Hour, 2}, {73 * time.Hour, 2},
	} {
		if got := tick(c.at); got != c.want {
			t.Fatalf("after tick at Since+%s: %d 1922 events, want %d", c.at, got, c.want)
		}
	}
	ev := e.bus.byID(events.EvStillPaused)[0]
	if ev.Fields["caller"] != `CORP\admin` || ev.Fields["reason"] != "patching" || ev.Fields["since"] == "" || ev.Fields["until"] == "" {
		t.Fatalf("1922 fields: %+v", ev.Fields)
	}
}

func (e *syncEnv) writePausedSnapAt(t *testing.T, since, until time.Time) {
	t.Helper()
	e.writePausedSnap(t, &state.SnapshotPause{Since: since, Until: until, By: `CORP\admin`, Reason: "patching"})
}

// TestStillPausedSurvivesAConnectFailure: the 1922 is sent on the first tick
// after each 24 h even when that tick cannot reach a DC.
func TestStillPausedSurvivesAConnectFailure(t *testing.T) {
	for _, name := range []string{"pick", "open"} {
		t.Run(name, func(t *testing.T) {
			e := newSyncEnv(t)
			since := at(2, 0)
			until := since.Add(72 * time.Hour)
			e.now = since.Add(24 * time.Hour)
			e.writePausedSnapAt(t, since, until)
			if name == "pick" {
				e.svc.PickDC = func(context.Context, string, string, []string) (string, error) { return "", errors.New("no DC") }
			} else {
				e.svc.OpenDir = func(context.Context, string, string) (ad.Directory, error) { return nil, errors.New("refused") }
			}
			if err := e.svc.syncJob(context.Background()); err == nil {
				t.Fatal("want a connect error")
			}
			if n := len(e.bus.byID(events.EvStillPaused)); n != 1 {
				t.Fatalf("%d 1922 events, want 1", n)
			}
		})
	}
}

// TestHashesJobAlertsWhenItCannotRun: a refresh refused for lack of space or
// an unreadable store does not fix itself, so it is emailed (severity 7) on
// the first night, days before the store passes hashes.max_age. A failed
// download (1301) may be transient and stays below the alert threshold; the
// store watch catches it if it persists.
func TestHashesJobAlertsWhenItCannotRun(t *testing.T) {
	for _, c := range []struct {
		err    error
		detail string
	}{
		{hashstore.ErrNoSpace, "no_space"},
		{hashstore.ErrCurrentUnreadable, "current_unreadable"},
	} {
		t.Run(c.detail, func(t *testing.T) {
			e := newSyncEnv(t)
			e.svc.UpdateStore = func(context.Context, string, func(context.Context, *hashstore.Writer) error, func(string) (uint64, error)) (hashstore.Manifest, error) {
				return hashstore.Manifest{}, c.err
			}
			_ = e.svc.hashesJob(context.Background())
			ev := e.bus.byID(events.EvStoreInvalid)
			if len(ev) != 1 || ev[0].Fields["detail"] != c.detail || ev[0].Severity < alertSeverity {
				t.Fatalf("1300: %+v", ev)
			}
		})
	}
	e := newSyncEnv(t)
	e.svc.UpdateStore = func(context.Context, string, func(context.Context, *hashstore.Writer) error, func(string) (uint64, error)) (hashstore.Manifest, error) {
		return hashstore.Manifest{}, errors.New("range 0x00042: 503")
	}
	_ = e.svc.hashesJob(context.Background())
	if ev := e.bus.byID(events.EvDownloadFailed); len(ev) != 1 || ev[0].Severity >= alertSeverity {
		t.Fatalf("1301: %+v", ev)
	}
}

// TestStoreWatchWarnsBeforeMaxAge: the hourly watch emails 1300 store_aging
// once the store is within 2 days of hashes.max_age (7d here), at most once a
// day, and 1300 store_stale once it is past it, when every audit refuses it.
func TestStoreWatchWarnsBeforeMaxAge(t *testing.T) {
	e := newSyncEnv(t)
	m := writeTinyStore(t, e.svc.Paths.Root)
	e.svc.started = m.Finished
	e.writeSnapNightly(t, m.Finished) // keep the nightly check out of it
	check := func(age time.Duration) []events.Event {
		t.Helper()
		e.now = m.Finished.Add(age)
		e.writeSnapNightly(t, e.now.Add(-time.Hour))
		if err := e.svc.nightlyWatchJob(context.Background()); err != nil {
			t.Fatal(err)
		}
		return e.bus.byID(events.EvStoreInvalid)
	}
	if ev := check(4 * 24 * time.Hour); len(ev) != 0 {
		t.Fatalf("4d: %+v", ev)
	}
	ev := check(5*24*time.Hour + time.Hour)
	if len(ev) != 1 || ev[0].Fields["detail"] != "store_aging" || ev[0].Severity < alertSeverity ||
		ev[0].Fields["job"] != "hashes" || ev[0].Fields["limit"] != "168h0m0s" || ev[0].Fields["duration"] != "121h0m0s" {
		t.Fatalf("5d1h: %+v", ev)
	}
	if ev := check(5*24*time.Hour + 5*time.Hour); len(ev) != 1 {
		t.Fatalf("again within a day: %+v", ev)
	}
	ev = check(7*24*time.Hour + time.Hour)
	if len(ev) != 2 || ev[1].Fields["detail"] != "store_stale" || ev[1].Severity < alertSeverity {
		t.Fatalf("7d1h: %+v", ev)
	}
}

// TestStoreWatchWithoutStore: no store yet (a new install) is not a store
// alert; the nightly watch reports a nightly that never happens.
func TestStoreWatchWithoutStore(t *testing.T) {
	e := newSyncEnv(t)
	e.svc.started = e.now
	e.writeSnapNightly(t, e.now.Add(-time.Hour))
	if err := e.svc.nightlyWatchJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ev := e.bus.byID(events.EvStoreInvalid); len(ev) != 0 {
		t.Fatalf("1300: %+v", ev)
	}
}

// While paused a re-check could only end in outcome=paused, and the flagged
// account stays flagged, so every sync tick in the window would start one:
// the sync starts no re-check during a pause (Fable R3 review M6).
func TestSyncJobNoRecheckWhilePaused(t *testing.T) {
	e := newSyncEnv(t)
	e.result = syncer.Result{RecheckNeeded: true}
	e.now = at(2, 0)
	e.writePausedSnap(t, &state.SnapshotPause{Since: e.now.Add(-time.Hour), Until: e.now.Add(time.Hour), By: `CORP\admin`, Reason: "patching"})
	if err := e.svc.syncJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.starter.starts != 0 {
		t.Fatalf("%d re-check starts while paused, want 0", e.starter.starts)
	}
	e.now = at(3, 30) // the pause has lapsed
	if err := e.svc.syncJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.starter.starts != 1 {
		t.Fatalf("%d re-check starts after the pause, want 1", e.starter.starts)
	}
}

func writeDue(t *testing.T, e *syncEnv, times ...time.Time) {
	t.Helper()
	if err := os.MkdirAll(e.svc.Paths.PSODir(), 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(stage.Due{Version: 1, Due: times})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.svc.Paths.PSODue(), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func hasJob(s *SyncService, name string) bool {
	for _, j := range s.Jobs() {
		if j.Name == name {
			return true
		}
	}
	return false
}

func TestStartPSOJobDue(t *testing.T) {
	e := newSyncEnv(t)
	if hasJob(e.svc, "start-pso") {
		t.Fatal("start-pso present with staging off")
	}
	e.svc.Cfg.Domains[0].Policies.Staging = true
	if !hasJob(e.svc, "start-pso") {
		t.Fatal("start-pso missing with staging on")
	}
	run := func() error { return e.svc.startPSOJob(context.Background()) }

	// No due.json at all.
	if err := run(); err != nil || e.starter.starts != 0 {
		t.Fatalf("no file: %v, %d starts", err, e.starter.starts)
	}
	// Due tomorrow: none. (A due time older than 25 h starts it once a
	// day: TestStartPSOJobOldDueOncePerDay.)
	writeDue(t, e, e.now.Add(24*time.Hour))
	if err := run(); err != nil || e.starter.starts != 0 {
		t.Fatalf("not due: %v, %d starts", err, e.starter.starts)
	}
	// Due exactly now (also 25 h ago is inclusive on its own).
	writeDue(t, e, e.now)
	if err := run(); err != nil || e.starter.starts != 1 || e.starter.names[0] != PSOServiceName {
		t.Fatalf("due now: %v, %v", err, e.starter.names)
	}
	// Still running: skipped, no second start.
	if err := run(); !errors.Is(err, ErrSkipped) || e.starter.starts != 1 {
		t.Fatalf("running: %v, %d starts", err, e.starter.starts)
	}
	// 25 h ago is inside the window; already running counts as success.
	e.starter.running, e.starter.startErr = false, ErrAlreadyRunning
	writeDue(t, e, e.now.Add(-25*time.Hour))
	if err := run(); err != nil && !errors.Is(err, ErrSkipped) {
		t.Fatalf("raced start: %v", err)
	}
	e.starter.startErr = errors.New("access denied")
	if err := run(); err == nil || errors.Is(err, ErrSkipped) {
		t.Fatalf("start failure: %v", err)
	}
}

func TestStartPSOJobUnreadableDueLogsOncePerDay(t *testing.T) {
	e := newSyncEnv(t)
	e.svc.Cfg.Domains[0].Policies.Staging = true
	var logs int
	e.svc.Logf = func(string, ...any) { logs++ }
	if err := os.MkdirAll(e.svc.Paths.PSODir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.svc.Paths.PSODue(), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := e.svc.startPSOJob(context.Background()); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(time.Hour)
	}
	if logs != 1 || e.starter.starts != 0 {
		t.Fatalf("%d logs, %d starts within a day", logs, e.starter.starts)
	}
	e.now = e.now.Add(24 * time.Hour)
	_ = e.svc.startPSOJob(context.Background())
	if logs != 2 {
		t.Fatalf("%d logs after a day, want 2", logs)
	}
}
