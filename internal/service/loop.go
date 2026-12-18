// Package service runs adhibp as two Windows services (design sections 5 and
// 6): adhibp-sync (scheduler, hourly sync, nightly hash update, digest and
// the status pipe) and adhibp-audit (one audit run per start). The scheduler,
// the job wiring, the pipe protocol and the Nightly/Recheck decision are
// platform-neutral; only the SCM, named pipe and DPAPI glue is Windows-only.
package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/schedule"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

// Clock is the loop's time source. Tests use a fake.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now() }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// RealClock is the wall clock.
var RealClock Clock = realClock{}

// Emitter receives events (outputs.Bus satisfies it).
type Emitter interface {
	Emit(events.Event)
}

// Job is one scheduled job.
type Job struct {
	Name string
	Spec schedule.Spec
	// Window, when set, bounds every run of the job: a run that falls due
	// outside it is not started and emits 1302.
	Window *schedule.Window
	Run    func(context.Context) error
	// LastRun, when set, reports when the job last ran. At start the loop
	// compares it with the job's previous scheduled time to detect a run
	// missed while the service was down, and catches up (inside the window
	// only). A nil LastRun means no catch-up.
	LastRun func() (time.Time, error)
}

// ErrSkipped is returned (wrapped) by a job that chose not to act, e.g. the
// audit service was already running. The loop records it as "skipped".
var ErrSkipped = errors.New("service: skipped")

// maxSleep bounds one wait so a suspended host or a wall-clock change is
// noticed within a minute.
const maxSleep = time.Minute

// Missed-run details (1302 "detail").
const (
	detailOutsideWindow = "outside_window"
	detailStillRunning  = "still_running"
)

// LoopOption customises Loop.
type LoopOption func(*loopOpts)

type loopOpts struct {
	bus      Emitter
	tracker  *Tracker
	logf     func(format string, args ...any)
	versions func() string
}

// WithEmitter sets where 1302 and the 1700 heartbeat go.
func WithEmitter(e Emitter) LoopOption { return func(o *loopOpts) { o.bus = e } }

// WithTracker records next runs and last results for the status pipe.
func WithTracker(t *Tracker) LoopOption { return func(o *loopOpts) { o.tracker = t } }

// WithLogf sets the diagnostic logger (default: discard).
func WithLogf(f func(format string, args ...any)) LoopOption {
	return func(o *loopOpts) { o.logf = f }
}

// WithVersions sets the heartbeat "versions" value (default: the adhibp version).
func WithVersions(f func() string) LoopOption { return func(o *loopOpts) { o.versions = f } }

// Loop runs jobs on their schedules until ctx is done, then waits for running
// jobs to return. Each job runs in its own goroutine and never overlaps
// itself; a run that falls due while the previous one is still going is
// skipped. A heartbeat (1700) is emitted at the top of every hour.
//
// A job whose Spec yields no next time (an invalid hh:mm gives the zero
// time) is disabled and logged rather than retried, so the loop never spins.
func Loop(ctx context.Context, clock Clock, jobs []Job, opts ...LoopOption) {
	o := loopOpts{logf: func(string, ...any) {}, versions: func() string { return "adhibp=" + version.Version }}
	for _, f := range opts {
		f(&o)
	}
	if o.tracker == nil {
		o.tracker = NewTracker()
	}
	l := &loop{ctx: ctx, clock: clock, o: o, next: make([]time.Time, len(jobs)), running: make([]bool, len(jobs))}
	l.jobs = jobs
	l.run()
}

type loop struct {
	ctx   context.Context
	clock Clock
	o     loopOpts
	jobs  []Job

	next    []time.Time // zero = disabled
	mu      sync.Mutex
	running []bool
	wg      sync.WaitGroup
}

func (l *loop) run() {
	defer l.wg.Wait()
	now := l.clock.Now()
	for i := range l.jobs {
		l.schedule(i, now)
	}
	for i, j := range l.jobs {
		if l.next[i].IsZero() || j.LastRun == nil {
			continue
		}
		prev := prevOccurrence(j.Spec, now)
		if prev.IsZero() {
			continue
		}
		last, err := j.LastRun()
		if err != nil {
			l.o.logf("job %s: last run unknown, no catch-up: %v", j.Name, err)
			continue
		}
		if last.Before(prev) {
			if last.IsZero() && j.Window != nil && !j.Window.Contains(now) {
				// No run was ever recorded, so none was missed: starting
				// outside the window is not an alert (the nightly watch
				// reports a nightly that never happens).
				l.o.logf("job %s: no run recorded yet; next at %s", j.Name, l.next[i].UTC().Format(time.RFC3339))
				continue
			}
			l.o.logf("job %s: missed run at %s", j.Name, prev.UTC().Format(time.RFC3339))
			l.due(i, now)
		}
	}
	hb := schedule.Hourly().Next(now)
	for {
		now = l.clock.Now()
		wake := hb
		for _, n := range l.next {
			if !n.IsZero() && n.Before(wake) {
				wake = n
			}
		}
		d := min(max(wake.Sub(now), 0), maxSleep)
		select {
		case <-l.ctx.Done():
			return
		case <-l.clock.After(d):
		}
		// Wall-clock time only (no monotonic reading): the run times are
		// wall-clock times, and a timer can wake a few ms before one.
		now = l.clock.Now().Round(0)
		for i := range l.jobs {
			if !l.next[i].IsZero() && !now.Before(l.next[i]) {
				l.due(i, now)
				l.schedule(i, now)
			}
		}
		if !now.Before(hb) {
			l.heartbeat()
			hb = schedule.Hourly().Next(now)
		}
	}
}

// schedule sets next[i] to the job's first run strictly after now, or
// disables the job if its Spec gives none.
func (l *loop) schedule(i int, now time.Time) {
	j := l.jobs[i]
	n := j.Spec.Next(now)
	if n.IsZero() || !n.After(now) {
		l.o.logf("job %s: schedule gives no next run; job disabled", j.Name)
		l.next[i] = time.Time{}
		l.o.tracker.setNext(j.Name, time.Time{})
		return
	}
	l.next[i] = n
	l.o.tracker.setNext(j.Name, n)
}

// due starts job i unless it is outside its window or still running.
func (l *loop) due(i int, now time.Time) {
	j := l.jobs[i]
	if j.Window != nil && !j.Window.Contains(now) {
		l.missed(j.Name, detailOutsideWindow)
		return
	}
	l.mu.Lock()
	if l.running[i] {
		l.mu.Unlock()
		l.o.logf("job %s: previous run still going; skipped", j.Name)
		l.o.tracker.setResult(j.Name, "skipped: "+detailStillRunning)
		return
	}
	l.running[i] = true
	l.mu.Unlock()
	l.o.tracker.start(j.Name, now)
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		err := j.Run(l.ctx)
		l.mu.Lock()
		l.running[i] = false
		l.mu.Unlock()
		l.o.tracker.finish(j.Name, l.clock.Now(), err)
		if err != nil && !errors.Is(err, ErrSkipped) {
			l.o.logf("job %s: %v", j.Name, err)
		}
	}()
}

func (l *loop) missed(job, detail string) {
	l.o.logf("job %s: run missed its window (%s)", job, detail)
	l.o.tracker.setResult(job, "missed: "+detail)
	emit(l.o.bus, l.o.logf, events.EvRunMissedWindow, map[string]string{"job": job, "detail": detail})
}

func (l *loop) heartbeat() {
	var parts []string
	for _, js := range l.o.tracker.Snapshot() {
		if !js.Next.IsZero() {
			parts = append(parts, js.Name+"="+js.Next.UTC().Format(time.RFC3339))
		}
	}
	emit(l.o.bus, l.o.logf, events.EvHeartbeat, map[string]string{
		"versions": l.o.versions(), "next_runs": strings.Join(parts, ","),
	})
}

// prevOccurrence returns the latest scheduled time at or before now within
// the last 26 hours, or the zero time.
func prevOccurrence(s schedule.Spec, now time.Time) time.Time {
	var prev time.Time
	t := now.Add(-26 * time.Hour)
	for k := 0; k < 64; k++ {
		n := s.Next(t)
		if n.IsZero() || n.After(now) || !n.After(t) {
			break
		}
		prev, t = n, n
	}
	return prev
}

// emit builds and sends one event; a build failure is logged, never fatal.
func emit(bus Emitter, logf func(string, ...any), id int, fields map[string]string) {
	emitSev(bus, logf, id, 0, fields)
}

// alertSeverity is the email alert threshold (outputs.email.alerts).
const alertSeverity = 7

// emitSev is emit with the severity raised to sev (0 keeps the default).
func emitSev(bus Emitter, logf func(string, ...any), id, sev int, fields map[string]string) {
	if bus == nil {
		return
	}
	e, err := events.New(id, fields)
	if err != nil {
		if logf != nil {
			logf("event %d not emitted: %v", id, err)
		}
		return
	}
	if sev > e.Severity {
		e.Severity = sev
	}
	bus.Emit(e)
}

// Tracker records the state of each job for the status pipe.
type Tracker struct {
	mu   sync.Mutex
	jobs map[string]*JobStatus
}

// NewTracker returns an empty tracker.
func NewTracker() *Tracker { return &Tracker{jobs: map[string]*JobStatus{}} }

func (t *Tracker) get(name string) *JobStatus {
	js, ok := t.jobs[name]
	if !ok {
		js = &JobStatus{Name: name}
		t.jobs[name] = js
	}
	return js
}

func (t *Tracker) setNext(name string, n time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.get(name).Next = n
}

func (t *Tracker) setResult(name, r string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.get(name).LastResult = r
}

func (t *Tracker) start(name string, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	js := t.get(name)
	js.Running, js.LastStart = true, at
}

func (t *Tracker) finish(name string, at time.Time, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	js := t.get(name)
	js.Running, js.LastEnd = false, at
	switch {
	case err == nil:
		js.LastResult = "ok"
	case errors.Is(err, ErrSkipped):
		js.LastResult = "skipped: " + strings.TrimPrefix(err.Error(), ErrSkipped.Error()+": ")
	default:
		js.LastResult = fmt.Sprintf("error: %v", err)
	}
}

// Snapshot returns every job's status, sorted by name.
func (t *Tracker) Snapshot() []JobStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]JobStatus, 0, len(t.jobs))
	for _, js := range t.jobs {
		out = append(out, *js)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// NextRuns returns each enabled job's next run.
func (t *Tracker) NextRuns() map[string]time.Time {
	m := map[string]time.Time{}
	for _, js := range t.Snapshot() {
		if !js.Next.IsZero() {
			m[js.Name] = js.Next
		}
	}
	return m
}
