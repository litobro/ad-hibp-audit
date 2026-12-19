package service

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/hashstore"
	"github.com/litobro/ad-hibp-audit/internal/hibp"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
	"github.com/litobro/ad-hibp-audit/internal/schedule"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/syncer"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

// Starter starts and queries the audit service. The sync gMSA holds only
// SERVICE_START and SERVICE_QUERY_STATUS on it.
type Starter interface {
	// Running reports whether the service is anything but stopped.
	Running(name string) (bool, error)
	// Start starts the service with no arguments. It returns
	// ErrAlreadyRunning if the service was started meanwhile.
	Start(name string) error
}

// ErrAlreadyRunning is returned by Starter.Start for a service already running.
var ErrAlreadyRunning = errors.New("service: already running")

// Bus is the sync service's event bus (outputs.Bus satisfies it).
type Bus interface {
	Emitter
	Digest(now time.Time, d outputs.DigestData) error
}

// SyncService holds the sync service's jobs and status sources. The function
// fields are seams; NewSyncService fills them with the real implementations.
type SyncService struct {
	Cfg     *config.Config
	Paths   Paths
	Bus     Bus
	Starter Starter
	Loc     *time.Location
	Logf    func(format string, args ...any)
	Now     func() time.Time
	Tracker *Tracker
	// Relay, when set, receives the audit service's alert-severity events
	// (an email-only bus): the audit process sends no email itself.
	Relay AlertSink
	// PSORelay, when set, receives adhibp-pso's events (an email and
	// syslog bus, psoRelayOutputs): adhibp-pso has neither.
	PSORelay AlertSink

	PickDC      func(ctx context.Context, realm, prefer string, fallbacks []string) (string, error)
	OpenDir     func(ctx context.Context, server, realm string) (ad.Directory, error)
	SyncRun     func(ctx context.Context, d ad.Directory, dom *config.Domain, reg syncer.Registry, ledger syncer.FlagReader, bus syncer.Emitter, dryRun, paused bool) (syncer.Result, error)
	UpdateStore func(ctx context.Context, root string, fetch func(ctx context.Context, w *hashstore.Writer) error, free func(path string) (uint64, error)) (hashstore.Manifest, error)
	// UpdateStoreWith is UpdateStore with options (an administrator's
	// allow-unreadable-current override).
	UpdateStoreWith func(ctx context.Context, root string, o hashstore.UpdateOptions, fetch func(ctx context.Context, w *hashstore.Writer) error, free func(path string) (uint64, error)) (hashstore.Manifest, error)
	Fetch           func(ctx context.Context, w *hashstore.Writer, o hibp.Options) error
	FreeSpace       func(path string) (uint64, error)
	// NewHostReader returns the host reader of the drift check
	// (drift.NewSyncHostReader when nil).
	NewHostReader func() drift.HostReader

	hashesMu sync.Mutex // one store update per root at a time
	syncMu   sync.Mutex // one sync at a time, scheduled or requested

	jobMu   sync.Mutex
	running map[string]bool // jobs started over the pipe
	jobWG   sync.WaitGroup
	runCtx  context.Context // set by Serve; jobs started over the pipe stop with it
	auditMu sync.Mutex      // serialises query-then-start of the audit service
	psoMu   sync.Mutex      // the same for adhibp-pso

	// psoDueLogged is when an unreadable due.json was last logged (once a day).
	psoDueLogged time.Time
	// psoAlerted is when each 1803 detail code last alerted (once a day);
	// psoOldStarted is when adhibp-pso was last started for due times
	// older than psoDueWindow only (once a day). Guarded by psoMu.
	psoAlerted    map[string]time.Time
	psoOldStarted time.Time
	// psoPoll is how often, and psoWait how long at most, start-pso asks
	// whether adhibp-pso has stopped (defaultPSOPoll and psoWaitMax when
	// zero); psoRelayMu serialises the PSO relay.
	psoPoll, psoWait time.Duration
	psoRelayMu       sync.Mutex

	mu         sync.Mutex
	gaps       *int
	lastDigest time.Time
	counts     map[int]int
	// started is when the service started: with no nightly recorded, the
	// stale-nightly alert counts from here.
	started time.Time
	// watchAlerted is when each nightly-watch condition last alerted.
	watchAlerted map[string]time.Time

	driftRun sync.Mutex // one drift check at a time
	// driftState is the state the last drift check left (also in
	// drift.json); driftAlerted is when each 1402 detail code last
	// alerted in this process, should drift.json not be writable.
	driftState   *drift.State
	driftAlerted map[string]time.Time

	// stillSince and stillSent are the pause (by its Since) that event 1922
	// was last sent for and the last whole 24 h multiple sent. They are in
	// memory only: a service restart during a pause may repeat one 1922.
	stillSince time.Time
	stillSent  int64
}

// NewSyncService wires the production dependencies.
func NewSyncService(cfg *config.Config, p Paths, bus Bus, starter Starter, loc *time.Location, logf func(string, ...any)) *SyncService {
	return &SyncService{
		Cfg: cfg, Paths: p, Bus: bus, Starter: starter, Loc: loc, Logf: logf, Now: time.Now, Tracker: NewTracker(), started: time.Now(),
		PickDC: ad.PickDC, OpenDir: ad.Open, SyncRun: syncer.Run,
		UpdateStore: hashstore.Update, UpdateStoreWith: hashstore.UpdateWithOptions, Fetch: hibp.Fetch, FreeSpace: hashstore.FreeSpace,
		NewHostReader: drift.NewSyncHostReader,
	}
}

func (s *SyncService) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Emit counts e for the digest and forwards it to the bus.
func (s *SyncService) Emit(e events.Event) {
	s.mu.Lock()
	if s.counts == nil {
		s.counts = map[int]int{}
	}
	s.counts[e.ID]++
	s.mu.Unlock()
	s.Bus.Emit(e)
}

// Jobs returns the sync service's scheduled jobs: sync (hourly), drift
// (hourly, after sync), hashes
// (daily), start-audit (daily at the audit time, inside the audit window)
// and digest (daily at the end of the audit window, when
// outputs.email.digest is "daily").
func (s *SyncService) Jobs() []Job {
	dom := s.Cfg.Domain()
	w := AuditWindow(dom, s.Loc)
	jobs := []Job{
		{Name: "sync", Spec: schedule.Hourly(), Run: s.syncJob},
		{Name: "drift", Spec: schedule.Hourly(), Run: s.driftJob},
		{Name: "hashes", Spec: schedule.Daily(s.Cfg.Schedule.Hashes, s.Loc), Run: s.hashesJob, LastRun: s.lastStoreUpdate},
		{Name: "start-audit", Spec: schedule.Daily(s.Cfg.Schedule.Audit, s.Loc), Window: &w, Run: s.startAuditJob, LastRun: s.lastNightly},
		{Name: "nightly-watch", Spec: schedule.Hourly(), Run: s.nightlyWatchJob},
	}
	if dom.Policies.Staging {
		jobs = append(jobs, Job{Name: "start-pso", Spec: schedule.Hourly(), Run: s.startPSOJob})
	}
	if s.Relay != nil || dom.Policies.Staging && s.PSORelay != nil {
		jobs = append(jobs, Job{Name: "relay-alerts", Spec: schedule.Hourly(), Run: s.relayJob})
	}
	if e := s.Cfg.Outputs.Email; e != nil && e.Digest == "daily" {
		jobs = append(jobs, Job{Name: "digest", Spec: schedule.Daily(w.End, s.Loc), Run: s.digestJob})
	}
	return jobs
}

// Serve runs the scheduler until ctx is done.
func (s *SyncService) Serve(ctx context.Context, clock Clock) {
	Loop(ctx, clock, s.Jobs(), WithEmitter(s), WithTracker(s.Tracker), WithLogf(s.logf), WithVersions(s.versions))
}

func (s *SyncService) versions() string {
	v := "adhibp=" + version.Version
	if m, err := s.storeManifest(); err == nil {
		v += " store=" + m.Version
	}
	return v
}

// relayJob sends new alert-severity events of the audit service by email,
// and the events of the PSO service when staging is on (relayPSO).
func (s *SyncService) relayJob(ctx context.Context) error {
	var err error
	if s.Relay != nil {
		var n int
		n, err = relayAuditAlerts(ctx, s.Paths.AuditEvents(), s.Paths.RelayCursor(), s.Now(), s.Relay)
		if n > 0 {
			s.logf("relay: %d audit alert(s) sent", n)
		}
	}
	return errors.Join(err, s.relayPSO(ctx))
}

// relayPSO sends adhibp-pso's new events (psoRelay) to PSORelay when
// staging is on.
func (s *SyncService) relayPSO(ctx context.Context) error {
	if !s.Cfg.Domain().Policies.Staging || s.PSORelay == nil {
		return nil
	}
	s.psoRelayMu.Lock()
	defer s.psoRelayMu.Unlock()
	n, err := relayAlerts(ctx, s.Paths.PSOEvents(), s.Paths.PSORelayCursor(), s.Now(), s.PSORelay, psoRelay)
	if n > 0 {
		s.logf("relay: %d pso event(s) sent", n)
	}
	return err
}

// emptyFlags stands in for the snapshot before the audit has written one.
type emptyFlags struct{}

func (emptyFlags) Flags() ([]state.Flag, error) { return nil, nil }

// snapshot reads and validates the audit service's snapshot.json. The sync
// service never opens audit.db: the snapshot is all it knows of the ledger,
// and it is untrusted input. A missing file returns (nil, nil).
func (s *SyncService) snapshot() (*state.Snapshot, error) {
	snap, err := state.ReadSnapshot(s.Paths.Snapshot(), s.Now())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return snap, err
}

// syncJob runs one sync against one DC and, if a flagged account changed
// its password, starts an early re-check while the audit window is open.
func (s *SyncService) syncJob(ctx context.Context) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	dom := s.Cfg.Domain()
	started := s.Now()
	var ledger syncer.FlagReader = emptyFlags{}
	snap, snapErr := s.snapshot()
	if snapErr != nil {
		s.logf("sync: audit snapshot unusable, no re-check detection; running dry: %v", snapErr)
	} else if snap != nil {
		ledger = snap
		s.noteStillPaused(snap, started)
	}

	dc, err := s.PickDC(ctx, dom.Name, dom.DC.Prefer, dom.DC.Fallbacks)
	if err != nil {
		return fmt.Errorf("pick DC: %w", err)
	}
	dir, err := s.OpenDir(ctx, dc, dom.Name)
	if err != nil {
		return fmt.Errorf("connect %s: %w", dc, err)
	}
	defer dir.Close()
	reg, err := state.OpenState(s.Paths.StateDB())
	if err != nil {
		return fmt.Errorf("open state.db: %w", err)
	}
	defer reg.Close()

	res, runErr := s.SyncRun(ctx, dir, dom, reg, ledger, s, syncDry(snap, snapErr, started), snapErr == nil && snap != nil && snap.Paused(started))
	if n := len(res.Unreadable); n > 0 {
		show := res.Unreadable
		if n > 5 {
			show = show[:5]
		}
		s.logf("sync: %d user object(s) with unreadable attributes skipped in the domain-wide read (left alone as non-user members): %s", n, strings.Join(show, "; "))
	}
	aborted := errors.Is(runErr, syncer.ErrAborted)

	run := state.SyncRun{Started: started, Finished: s.Now(), Version: version.Version, Aborted: aborted}
	// Event 1601 carries only the reason code; the cause goes to the
	// diagnostic log with the rule index (sorted for a stable log).
	groups := make([]string, 0, len(res.PerGroup))
	for name := range res.PerGroup {
		groups = append(groups, name)
	}
	sort.Strings(groups)
	for _, name := range groups {
		if g := res.PerGroup[name]; g.Aborted != "" {
			if g.Err != nil {
				s.logf("sync: rule %d (%s) aborted: %s: %v", g.Rule, name, g.Aborted, g.Err)
			} else {
				s.logf("sync: rule %d (%s) aborted: %s", g.Rule, name, g.Aborted)
			}
		}
	}
	if runErr != nil {
		s.logf("sync: %v", runErr)
	}
	for _, g := range res.PerGroup {
		run.Added += g.Added
		run.Removed += g.Removed
	}
	if res.Gaps != nil {
		n := len(res.Gaps)
		run.Gaps = n
		s.mu.Lock()
		s.gaps = &n
		s.mu.Unlock()
	}
	if runErr != nil {
		run.Detail = runErr.Error()
	}
	if err := reg.RecordSyncRun(run); err != nil {
		s.logf("sync: record run: %v", err)
	}

	paused := snapErr == nil && snap != nil && snap.Paused(s.Now())
	if res.RecheckNeeded && paused {
		// A re-check would only report outcome=paused, and the account
		// stays flagged, so every tick would start another: wait.
		s.logf("sync: re-check needed; waiting for the pause to end")
	} else if res.RecheckNeeded {
		if AuditWindow(dom, s.Loc).Contains(s.Now()) {
			if err := s.startAudit("recheck"); err != nil && !errors.Is(err, ErrSkipped) {
				s.logf("sync: start re-check: %v", err)
			}
		} else {
			s.logf("sync: re-check needed; waiting for the audit window")
		}
	}
	if aborted {
		// An aborted sync is an outcome (1601 was emitted), not a crash.
		return fmt.Errorf("%w: sync aborted", ErrSkipped)
	}
	return runErr
}

// syncDry decides whether the sync may write (design section 6.5). The audit
// ledger's mode is the only authority, and the sync learns it from the
// snapshot: report-only, no snapshot, or one that cannot be read means a dry
// run; auto or enforced means the sync writes. The config's
// enforcement.mode only seeds a new audit.db.
//
// An active pause (snap.Paused(now)) also makes the sync dry: the operator
// asked for no writes to AD. The sync still reads, so 1600 and the drift
// check carry on.
func syncDry(snap *state.Snapshot, err error, now time.Time) bool {
	if err != nil || snap == nil || snap.Paused(now) {
		return true
	}
	return snap.Mode != state.ModeAuto && snap.Mode != state.ModeEnforced
}

// startAuditJob is the nightly start of the audit service.
func (s *SyncService) startAuditJob(context.Context) error { return s.startAudit("nightly") }

// startAudit starts adhibp-audit unless it is already running. The audit
// decides for itself whether to run a Nightly or a Recheck.
func (s *SyncService) startAudit(why string) error {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	running, err := s.Starter.Running(AuditServiceName)
	if err != nil {
		return fmt.Errorf("query %s: %w", AuditServiceName, err)
	}
	if running {
		s.logf("%s: %s already running; not started", why, AuditServiceName)
		return fmt.Errorf("%w: audit already running", ErrSkipped)
	}
	if err := s.Starter.Start(AuditServiceName); err != nil {
		if errors.Is(err, ErrAlreadyRunning) {
			return fmt.Errorf("%w: audit already running", ErrSkipped)
		}
		return fmt.Errorf("start %s: %w", AuditServiceName, err)
	}
	s.logf("%s: started %s", why, AuditServiceName)
	return nil
}

// psoDueWindow is how far back a due time starts adhibp-pso every hour;
// an older one starts it at most once a day (it records the entry late).
const psoDueWindow = 25 * time.Hour

// 1803 detail codes: why a due staged change did not start adhibp-pso.
const (
	psoDueUnreadable = "due_unreadable"
	psoQueryFailed   = "query_failed"
	psoStartFailed   = "start_failed"
)

// defaultPSOPoll and psoWaitMax: start-pso asks every defaultPSOPoll, for
// at most psoWaitMax, whether adhibp-pso has stopped, then relays its
// events (the hourly relay sends whatever comes later).
const (
	defaultPSOPoll = 5 * time.Second
	psoWaitMax     = 10 * time.Minute
)

// startPSOJob starts adhibp-pso when a staged change is due: every hour
// for a due.json time in [now-25h, now], and at most once a day when every
// due time is older (adhibp-pso then records it late, and the CLI import
// removes it). The service itself handles pause, late and drift, so a
// pause does not stop the start. A due change that cannot be started
// raises 1803, at most once a day per cause. Once started, the job waits
// for adhibp-pso to stop (psoWaitMax at most) and relays its events, so
// they reach email and syslog within minutes.
func (s *SyncService) startPSOJob(ctx context.Context) error {
	started, err := s.startPSO()
	if !started {
		return err
	}
	s.waitPSO(ctx)
	if err := s.relayPSO(ctx); err != nil {
		s.logf("start-pso: relay: %v", err)
	}
	return nil
}

// waitPSO waits until adhibp-pso is no longer running, ctx is done or
// psoWaitMax has passed.
func (s *SyncService) waitPSO(ctx context.Context) {
	poll, wait := s.psoPoll, s.psoWait
	if poll <= 0 {
		poll = defaultPSOPoll
	}
	if wait <= 0 {
		wait = psoWaitMax
	}
	for start := time.Now(); time.Since(start) < wait; {
		t := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		if running, err := s.Starter.Running(PSOServiceName); err != nil || !running {
			return
		}
	}
	s.logf("start-pso: %s still running after %s; its events are relayed by the hourly relay", PSOServiceName, wait)
}

// startPSO is startPSOJob's start: it reports whether it started
// adhibp-pso.
func (s *SyncService) startPSO() (bool, error) {
	now := s.Now()
	s.psoMu.Lock()
	defer s.psoMu.Unlock()
	d, err := stage.ReadDue(s.Paths.PSODue())
	if err != nil {
		if s.psoDueLogged.IsZero() || now.Sub(s.psoDueLogged) >= 24*time.Hour {
			s.psoDueLogged = now
			s.logf("start-pso: due.json unreadable, not started: %v", err)
		}
		s.psoAlert(now, psoDueUnreadable)
		return false, nil
	}
	recent, old := false, false
	for _, t := range d.Due {
		switch {
		case t.After(now):
		case !t.Before(now.Add(-psoDueWindow)):
			recent = true
		default:
			old = true
		}
	}
	if !recent && (!old || !s.psoOldStarted.IsZero() && now.Sub(s.psoOldStarted) < 24*time.Hour) {
		return false, nil
	}
	running, err := s.Starter.Running(PSOServiceName)
	if err != nil {
		s.psoAlert(now, psoQueryFailed)
		return false, fmt.Errorf("query %s: %w", PSOServiceName, err)
	}
	if running {
		return false, fmt.Errorf("%w: pso already running", ErrSkipped)
	}
	if err := s.Starter.Start(PSOServiceName); err != nil {
		if errors.Is(err, ErrAlreadyRunning) {
			return false, fmt.Errorf("%w: pso already running", ErrSkipped)
		}
		s.psoAlert(now, psoStartFailed)
		return false, fmt.Errorf("start %s: %w", PSOServiceName, err)
	}
	if !recent {
		s.psoOldStarted = now
	}
	s.logf("start-pso: started %s", PSOServiceName)
	return true, nil
}

// psoAlert raises 1803 with detail unless it was raised in the last 24 h.
// The caller holds psoMu.
func (s *SyncService) psoAlert(now time.Time, detail string) {
	if t, ok := s.psoAlerted[detail]; ok && now.Sub(t) < 24*time.Hour {
		return
	}
	if s.psoAlerted == nil {
		s.psoAlerted = map[string]time.Time{}
	}
	s.psoAlerted[detail] = now
	emit(s, s.logf, events.EvPSONotStarted, map[string]string{"detail": detail})
}

// hashesJob downloads a new hash store version (design section 6.2).
func (s *SyncService) hashesJob(ctx context.Context) error { return s.hashesJobWith(ctx, false) }

func (s *SyncService) hashesJobWith(ctx context.Context, allowUnreadable bool) error {
	s.hashesMu.Lock()
	defer s.hashesMu.Unlock()
	start := s.Now()
	emit(s, s.logf, events.EvJobStart, map[string]string{"job": "hashes"})
	opts := hibp.Options{Concurrency: s.Cfg.Hashes.Concurrency, UserAgent: "adhibp/" + version.Version}
	fetch := func(ctx context.Context, w *hashstore.Writer) error { return s.Fetch(ctx, w, opts) }
	var m hashstore.Manifest
	var err error
	if allowUnreadable {
		m, err = s.UpdateStoreWith(ctx, s.Paths.Root, hashstore.UpdateOptions{AllowUnreadableCurrent: true}, fetch, s.FreeSpace)
	} else {
		m, err = s.UpdateStore(ctx, s.Paths.Root, fetch, s.FreeSpace)
	}
	end := map[string]string{"job": "hashes", "duration": s.Now().Sub(start).Round(time.Second).String()}
	switch {
	case err == nil:
		end["store_version"] = m.Version
		end["counts"] = "hashes=" + strconv.FormatUint(m.Count, 10)
		end["outcome"] = "ok"
	// no_space and an unreadable store do not fix themselves: alert on the
	// first night, not once the store has passed hashes.max_age.
	case errors.Is(err, hashstore.ErrNoSpace):
		emitSev(s, s.logf, events.EvStoreInvalid, alertSeverity, map[string]string{"detail": "no_space"})
		end["outcome"] = "no_space"
	case errors.Is(err, hashstore.ErrCurrentUnreadable), errors.Is(err, hashstore.ErrPreviousUnreadable):
		emitSev(s, s.logf, events.EvStoreInvalid, alertSeverity, map[string]string{"detail": "current_unreadable"})
		end["outcome"] = "store_unreadable"
	case ctx.Err() != nil:
		end["outcome"] = "cancelled"
	default:
		emit(s, s.logf, events.EvDownloadFailed, map[string]string{"detail": "update_failed"})
		end["outcome"] = "failed"
	}
	emit(s, s.logf, events.EvJobEnd, end)
	return err
}

// nightlyWatchJob raises an alert (1302, severity 7) when the last nightly
// audit is older than 24 hours plus the audit window's length, so a
// silently failing audit service is noticed (design section 2: it must not
// stop enforcing without anyone finding out). detail is nightly_stale, or
// nightly_unknown when no nightly is recorded or the snapshot cannot be
// read, counted then from the service start. Each condition alerts at most
// once a day. It also runs the store watch (storeWatch).
func (s *SyncService) nightlyWatchJob(context.Context) error {
	now := s.Now()
	s.storeWatch(now)
	limit := 24*time.Hour + windowLength(s.Cfg.Domain().Audit.Window)
	detail, base := "nightly_stale", time.Time{}
	if snap, err := s.snapshot(); err == nil && snap != nil && !snap.LastNightly.IsZero() {
		base = snap.LastNightly
	} else {
		detail, base = "nightly_unknown", s.started
	}
	if base.IsZero() || now.Sub(base) <= limit || !s.watchDue(detail, now) {
		return nil
	}
	emitSev(s, s.logf, events.EvRunMissedWindow, alertSeverity, map[string]string{
		"job": "audit", "detail": detail, "duration": now.Sub(base).Round(time.Minute).String(),
	})
	return nil
}

// storeWarnLead is how long before hashes.max_age the store watch warns
// (at most half of max_age).
const storeWarnLead = 48 * time.Hour

// storeWatch raises 1300 (severity 7) when the current store nears
// hashes.max_age (store_aging) or has passed it (store_stale), after which
// every audit refuses the store and checks no account. A refresh failing
// night after night for any reason is thus noticed before the audit stops.
// No store yet is not an alert. Each condition alerts at most once a day.
func (s *SyncService) storeWatch(now time.Time) {
	maxAge := s.Cfg.Hashes.MaxAge.Std()
	if maxAge <= 0 {
		return
	}
	m, err := s.storeManifest()
	if err != nil || m.Finished.IsZero() {
		return
	}
	age := now.Sub(m.Finished)
	detail := ""
	switch {
	case age > maxAge:
		detail = "store_stale"
	case age > maxAge-min(storeWarnLead, maxAge/2):
		detail = "store_aging"
	default:
		return
	}
	if !s.watchDue(detail, now) {
		return
	}
	emitSev(s, s.logf, events.EvStoreInvalid, alertSeverity, map[string]string{
		"job": "hashes", "detail": detail, "store_version": m.Version,
		"duration": age.Round(time.Minute).String(), "limit": maxAge.String(),
	})
}

// watchDue reports whether a watch condition may alert now (at most once a
// day each), and records that it does.
func (s *SyncService) watchDue(detail string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.watchAlerted[detail]; ok && now.Sub(last) < 24*time.Hour {
		return false
	}
	if s.watchAlerted == nil {
		s.watchAlerted = map[string]time.Time{}
	}
	s.watchAlerted[detail] = now
	return true
}

// windowLength is the length of an "HH:MM-HH:MM" window, 0 if malformed.
func windowLength(w string) time.Duration {
	start, end, err := config.ParseWindow(strings.TrimSpace(w))
	if err != nil {
		return 0
	}
	return time.Duration((end-start+24*60)%(24*60)) * time.Minute
}

// lastStoreUpdate is when the current store finished downloading.
func (s *SyncService) lastStoreUpdate() (time.Time, error) {
	m, err := s.storeManifest()
	if err != nil {
		return time.Time{}, nil // no store yet: the run is due
	}
	return m.Finished, nil
}

// lastNightly is the start of the last completed nightly audit.
func (s *SyncService) lastNightly() (time.Time, error) {
	snap, err := s.snapshot()
	if err != nil || snap == nil {
		return time.Time{}, err // no snapshot: never audited
	}
	return snap.LastNightly, nil
}

func (s *SyncService) storeManifest() (hashstore.Manifest, error) {
	st, err := hashstore.Open(s.Paths.Root)
	if err != nil {
		return hashstore.Manifest{}, err
	}
	defer st.Close()
	return st.Manifest(), nil
}

// digestJob sends the daily digest: the sync service's own event counts plus
// the per-account lines of the audit reports written since the last digest.
func (s *SyncService) digestJob(context.Context) error {
	now := s.Now()
	s.mu.Lock()
	counts := s.counts
	s.counts = map[int]int{}
	since := s.lastDigest
	s.lastDigest = now
	s.mu.Unlock()
	if since.IsZero() {
		since = now.Add(-24 * time.Hour)
	}
	d := outputs.DigestData{Counts: map[int]int{}, Accounts: map[int][]string{}, NextRuns: s.Tracker.NextRuns()}
	for id, n := range counts {
		d.Counts[id] += n
	}
	if err := readReports(s.Paths.Reports(), since, d.Counts, d.Accounts); err != nil {
		s.logf("digest: reports: %v", err)
	}
	if m, err := s.storeManifest(); err == nil {
		d.StoreAge = now.Sub(m.Finished)
	}
	if snap, err := s.snapshot(); err == nil && snap != nil && !snap.LastNightly.IsZero() {
		d.NightlyAge = now.Sub(snap.LastNightly)
	}
	d.Drift = s.driftDigestLines()
	return s.Bus.Digest(now, d)
}

// readReports adds the account lines of every report modified after since.
func readReports(dir string, since time.Time, counts map[int]int, accounts map[int][]string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var errs []error
	for _, de := range ents {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".jsonl") {
			continue
		}
		info, err := de.Info()
		if err != nil || !info.ModTime().After(since) {
			continue
		}
		if err := readReport(filepath.Join(dir, de.Name()), counts, accounts); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func readReport(path string, counts map[int]int, accounts map[int][]string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var line struct {
			Type  string `json:"type"`
			User  string `json:"user"`
			Event int    `json:"event"`
		}
		if json.Unmarshal(sc.Bytes(), &line) != nil || line.Type != "account" || line.Event == 0 {
			continue
		}
		counts[line.Event]++
		if line.User != "" {
			accounts[line.Event] = append(accounts[line.Event], line.User)
		}
	}
	return sc.Err()
}

// StatusInfo answers the status pipe's "status" operation.
func (s *SyncService) StatusInfo(context.Context) Status {
	now := s.Now()
	st := Status{Version: version.Version, Now: now.UTC(), Jobs: s.Tracker.Snapshot()}
	if m, err := s.storeManifest(); err == nil {
		st.Store = &StoreStatus{Version: m.Version, Count: m.Count, Finished: m.Finished.UTC(), AgeSeconds: int64(now.Sub(m.Finished) / time.Second)}
	} else {
		st.Errors = append(st.Errors, "store: "+err.Error())
	}
	s.mu.Lock()
	if s.gaps != nil {
		n := *s.gaps
		st.CoverageGaps = &n
	}
	s.mu.Unlock()
	if v, err := s.DriftInfo(context.Background()); err != nil {
		st.Errors = append(st.Errors, "drift: "+err.Error())
	} else {
		st.Drift = &DriftSummary{Open: len(v.Open), CheckedAt: v.CheckedAt, Problem: v.Problem}
	}
	snap, err := s.snapshot()
	switch {
	case err != nil:
		st.Errors = append(st.Errors, "audit snapshot: "+err.Error())
		return st
	case snap == nil:
		st.Errors = append(st.Errors, "audit snapshot: none yet (the audit has not run)")
		return st
	}
	n, runs := len(snap.OpenFlags), snap.CleanRuns
	st.Flagged = &n
	st.Mode, st.CleanRuns = string(snap.Mode), &runs
	st.LastNightly = snap.LastNightly
	if snap.Paused(now) {
		p := snap.Pause
		st.Pause = &PauseInfo{Since: p.Since, Until: p.Until, By: p.By, Reason: p.Reason}
	}
	return st
}

// FlagsInfo answers the status pipe's "flags" operation from the audit
// snapshot, newest flag first. No snapshot yet is an empty list.
func (s *SyncService) FlagsInfo(context.Context) ([]FlagRow, error) {
	snap, err := s.snapshot()
	if err != nil {
		return nil, fmt.Errorf("audit snapshot: %w", err)
	}
	rows := []FlagRow{}
	if snap == nil {
		return rows, nil
	}
	for _, f := range snap.OpenFlags {
		rows = append(rows, FlagRow{User: f.SAM, Status: f.Status, FlaggedAt: f.FlaggedAt, Deadline: f.ExpiresAt, Offences: f.Offences})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].FlaggedAt.After(rows[j].FlaggedAt) })
	return rows, nil
}

// DriftInfo answers the status pipe's "drift" operation from drift.json.
// A missing file is an empty view with a zero CheckedAt. drift.json does not
// record when the check ran, but the job rewrites it after every completed
// check, so the file's modification time is the time of the last check.
func (s *SyncService) DriftInfo(context.Context) (DriftView, error) {
	path := s.Paths.DriftState()
	st, err := drift.LoadState(path)
	if err != nil {
		return DriftView{}, err
	}
	v := DriftView{Version: st.Version, Problem: st.DesiredProblem, Open: make([]DriftRow, 0, len(st.Open))}
	if fi, err := os.Stat(path); err == nil {
		v.CheckedAt = fi.ModTime().UTC()
	}
	for _, o := range st.Open {
		v.Open = append(v.Open, DriftRow{Object: o.Finding.Object, Attribute: o.Finding.Attribute, Expected: o.Finding.Expected, Found: o.Finding.Found, FirstSeen: o.FirstSeen})
	}
	sort.Slice(v.Open, func(i, j int) bool {
		a, b := v.Open[i], v.Open[j]
		if !a.FirstSeen.Equal(b.FirstSeen) {
			return a.FirstSeen.Before(b.FirstSeen)
		}
		if a.Object != b.Object {
			return a.Object < b.Object
		}
		return a.Attribute < b.Attribute
	})
	return v, nil
}

// UserInfo answers the status pipe's "user" operation: the account is found
// by sAMAccountName on one DC, then looked up in the ledger by objectGUID.
func (s *SyncService) UserInfo(ctx context.Context, sam string) (UserStatus, error) {
	dom := s.Cfg.Domain()
	dc, err := s.PickDC(ctx, dom.Name, dom.DC.Prefer, dom.DC.Fallbacks)
	if err != nil {
		return UserStatus{}, fmt.Errorf("pick DC: %w", err)
	}
	dir, err := s.OpenDir(ctx, dc, dom.Name)
	if err != nil {
		return UserStatus{}, fmt.Errorf("connect %s: %w", dc, err)
	}
	defer dir.Close()
	users, err := dir.SearchUsers(ctx, domainDN(dom.Name), "(sAMAccountName="+ldap.EscapeFilter(sam)+")", false)
	if err != nil {
		return UserStatus{}, fmt.Errorf("find %s: %w", sam, err)
	}
	if len(users) != 1 {
		return UserStatus{}, fmt.Errorf("find %s: %d matches", sam, len(users))
	}
	u := users[0]
	snap, err := s.snapshot()
	if err != nil {
		return UserStatus{}, fmt.Errorf("audit snapshot: %w", err)
	}
	var f *state.Flag
	if snap != nil {
		f = snap.FlagOf(u.GUID) // open flags only: a cleared flag reads as not flagged
	}
	return userStatus(u, f), nil
}

func userStatus(u ad.User, f *state.Flag) UserStatus {
	us := UserStatus{User: u.SAM, MustChange: u.PwdLastSet == 0}
	if f == nil {
		return us
	}
	us.Status, us.FlaggedAt, us.Offences = f.Status, f.FlaggedAt, f.Offences
	if f.Status == state.StatusClosed {
		us.Cleared, us.CloseReason = true, f.CloseReason
		return us
	}
	us.Flagged, us.Deadline = true, f.ExpiresAt
	us.PasswordChanged = u.PwdLastSet > 0 && filetimeToTime(u.PwdLastSet).After(f.FlaggedAt.Add(changeTolerance))
	return us
}

// changeTolerance matches the audit and sync: the tool's own pwdLastSet
// write lands at or just after FlaggedAt and is not a user change.
const changeTolerance = 5 * time.Second

func filetimeToTime(ft int64) time.Time {
	const epochOffset = 116444736000000000 // 100ns ticks from 1601 to 1970
	return time.Unix(0, (ft-epochOffset)*100).UTC()
}

// Handler returns the pipe handler backed by this service.
func (s *SyncService) Handler(secrets SecretStore) *Handler {
	h := &Handler{Status: s.StatusInfo, User: s.UserInfo, Flags: s.FlagsInfo, Drift: s.DriftInfo, RunJob: s.runJobRequest}
	if secrets != nil {
		h.SetSecret = func(caller Caller, name, value, reason string) error {
			if err := secrets.SetSMTPPassword(value); err != nil {
				return err
			}
			f := map[string]string{"action": "secrets_set_" + name, "caller": caller.Name}
			if reason != "" {
				f["reason"] = reason
			}
			emit(s, s.logf, events.EvAdminAction, f)
			return nil
		}
	}
	return h
}

// SecretStore keeps the SMTP password (DPAPI on Windows).
type SecretStore interface {
	outputs.SecretSource
	SetSMTPPassword(pw string) error
}

// runJobRequest starts a job asked for over the pipe. It runs under this
// service's identity, not the administrator's, and records the pipe caller in
// event 1900 before starting. It returns once the job has started.
func (s *SyncService) runJobRequest(caller Caller, job string, allowUnreadable bool, reason string) error {
	action := "run_sync"
	if job == "hashes" {
		action = "hashes_update"
	}
	f := map[string]string{"caller": caller.Name, "action": action, "reason": reason}
	if allowUnreadable {
		f["detail"] = "allow_unreadable_current"
	}
	ev, err := events.New(events.EvAdminAction, f)
	if err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	s.jobMu.Lock()
	if s.running[job] {
		s.jobMu.Unlock()
		return fmt.Errorf("%s is already running", job)
	}
	if s.running == nil {
		s.running = map[string]bool{}
	}
	ctx := s.runCtx
	if ctx == nil {
		s.jobMu.Unlock()
		return errors.New("the service is not ready to run jobs")
	}
	s.running[job] = true
	s.jobWG.Add(1)
	s.jobMu.Unlock()
	s.Emit(ev)
	go func() {
		defer s.jobWG.Done()
		defer func() { s.jobMu.Lock(); delete(s.running, job); s.jobMu.Unlock() }()
		// The same bookkeeping as a scheduled run, so status shows it. The
		// jobs emit their own failure events.
		if s.Tracker != nil {
			s.Tracker.start(job, s.Now())
		}
		var err error
		if job == "hashes" {
			err = s.hashesJobWith(ctx, allowUnreadable)
		} else {
			err = s.syncJob(ctx)
		}
		if s.Tracker != nil {
			s.Tracker.finish(job, s.Now(), err)
		}
		if err != nil {
			s.logf("run %s: %v", job, err)
		}
	}()
	return nil
}

// SetRunContext sets the context jobs started over the pipe run on. The
// service sets it, cancelled on stop, before the pipe is served; until then
// such jobs are refused rather than run unstoppable.
func (s *SyncService) SetRunContext(ctx context.Context) {
	s.jobMu.Lock()
	s.runCtx = ctx
	s.jobMu.Unlock()
}

// WaitJobsTimeout waits up to d for jobs started over the pipe and reports
// whether they all finished.
func (s *SyncService) WaitJobsTimeout(d time.Duration) bool {
	done := make(chan struct{})
	go func() { s.jobWG.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// WaitJobs waits for jobs started over the pipe to finish.
func (s *SyncService) WaitJobs() { s.jobWG.Wait() }

// noteStillPaused emits 1922 at the first sync tick at or after each whole
// 24 h since the pause began, while the pause is active. The last multiple
// sent is kept in memory (stillSince, stillSent), so a service restart may
// repeat one 1922. It runs on every tick before the DC is picked, so a DC or
// state.db outage does not lose it. An unreadable snapshot means no 1922 (the
// pause cannot be read), and several missed multiples collapse into one 1922.
func (s *SyncService) noteStillPaused(snap *state.Snapshot, now time.Time) {
	if !snap.Paused(now) {
		return
	}
	p := snap.Pause
	n := int64(now.Sub(p.Since) / (24 * time.Hour))
	s.mu.Lock()
	if !s.stillSince.Equal(p.Since) {
		s.stillSince, s.stillSent = p.Since, 0
	}
	due := n >= 1 && n > s.stillSent
	if due {
		s.stillSent = n
	}
	s.mu.Unlock()
	if !due {
		return
	}
	emit(s, s.logf, events.EvStillPaused, map[string]string{
		"since": p.Since.UTC().Format(time.RFC3339), "until": p.Until.UTC().Format(time.RFC3339),
		"reason": p.Reason, "caller": p.By,
	})
}
