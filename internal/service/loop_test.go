package service

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/schedule"
)

// fakeClock is a manual clock. Each After with d > 0 registers a waiter and
// signals blocked, so a test can wait until the loop is idle.
type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	waiters []fakeWaiter
	blocked chan struct{}
}

type fakeWaiter struct {
	at time.Time
	ch chan time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t, blocked: make(chan struct{}, 1000)}
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	if d <= 0 {
		ch <- c.now
		return ch
	}
	c.waiters = append(c.waiters, fakeWaiter{c.now.Add(d), ch})
	c.blocked <- struct{}{}
	return ch
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	var keep []fakeWaiter
	for _, w := range c.waiters {
		if !w.at.After(c.now) {
			w.ch <- c.now
		} else {
			keep = append(keep, w)
		}
	}
	c.waiters = keep
}

// waitBlocked waits until the loop has registered its next wait.
func (c *fakeClock) waitBlocked(t *testing.T) {
	t.Helper()
	select {
	case <-c.blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not block on the clock")
	}
}

// step advances the clock and waits for the loop to go idle again.
func (c *fakeClock) step(t *testing.T, d time.Duration) {
	t.Helper()
	c.Advance(d)
	c.waitBlocked(t)
}

type recEmitter struct {
	mu  sync.Mutex
	evs []events.Event
}

func (r *recEmitter) Emit(e events.Event) { r.mu.Lock(); r.evs = append(r.evs, e); r.mu.Unlock() }

func (r *recEmitter) byID(id int) []events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []events.Event
	for _, e := range r.evs {
		if e.ID == id {
			out = append(out, e)
		}
	}
	return out
}

// counter is a job body that counts runs and signals each one.
type counter struct {
	mu  sync.Mutex
	n   int
	ran chan struct{}
}

func newCounter() *counter { return &counter{ran: make(chan struct{}, 100)} }

func (c *counter) run(context.Context) error {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	c.ran <- struct{}{}
	return nil
}

func (c *counter) count() int { c.mu.Lock(); defer c.mu.Unlock(); return c.n }

func (c *counter) waitRun(t *testing.T) {
	t.Helper()
	select {
	case <-c.ran:
	case <-time.After(5 * time.Second):
		t.Fatal("job did not run")
	}
}

// startLoop runs Loop in the background and returns a stop function that
// cancels it and waits for it to return.
func startLoop(t *testing.T, clk *fakeClock, jobs []Job, opts ...LoopOption) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Loop(ctx, clk, jobs, opts...); close(done) }()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("loop did not stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

func at(h, m int) time.Time { return time.Date(2026, 12, 4, h, m, 0, 0, time.UTC) }

func TestLoopRunsDueJobs(t *testing.T) {
	clk := newFakeClock(at(10, 30))
	hourly, daily := newCounter(), newCounter()
	tr := NewTracker()
	stop := startLoop(t, clk, []Job{
		{Name: "sync", Spec: schedule.Hourly(), Run: hourly.run},
		{Name: "hashes", Spec: schedule.Daily("12:00", time.UTC), Run: daily.run},
	}, WithTracker(tr))
	clk.waitBlocked(t)
	if hourly.count() != 0 || daily.count() != 0 {
		t.Fatal("ran before due")
	}

	clk.step(t, 30*time.Minute) // 11:00
	hourly.waitRun(t)
	if daily.count() != 0 {
		t.Fatal("daily job ran at 11:00")
	}
	clk.step(t, time.Hour) // 12:00
	hourly.waitRun(t)
	daily.waitRun(t)
	stop()
	if hourly.count() != 2 || daily.count() != 1 {
		t.Fatalf("runs: hourly %d daily %d, want 2 and 1", hourly.count(), daily.count())
	}
	snap := tr.Snapshot()
	if len(snap) != 2 || snap[0].Name != "hashes" || !snap[0].Next.Equal(time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)) || snap[0].LastResult != "ok" {
		t.Fatalf("tracker: %+v", snap)
	}
}

func TestLoopCatchUpOnlyInWindow(t *testing.T) {
	w := schedule.Window{Start: "01:00", End: "05:00", Loc: time.UTC}
	never := func() (time.Time, error) { return time.Time{}, nil }

	t.Run("outside window, never run: no 1302, no run", func(t *testing.T) {
		// Nothing was missed: no run is recorded at all (a fresh install,
		// or report-only testing with forced runs). The nightly watch
		// raises nightly_unknown if that lasts (test-run fix item 5).
		clk := newFakeClock(at(6, 0))
		job, bus := newCounter(), &recEmitter{}
		stop := startLoop(t, clk, []Job{{Name: "start-audit", Spec: schedule.Daily("01:30", time.UTC), Window: &w, Run: job.run, LastRun: never}}, WithEmitter(bus))
		clk.waitBlocked(t)
		stop()
		if job.count() != 0 || len(bus.byID(events.EvRunMissedWindow)) != 0 {
			t.Fatalf("runs %d, 1302 events %d; want none", job.count(), len(bus.byID(events.EvRunMissedWindow)))
		}
	})

	t.Run("outside window, missed: 1302, no run", func(t *testing.T) {
		clk := newFakeClock(at(6, 0))
		job, bus := newCounter(), &recEmitter{}
		yesterday := func() (time.Time, error) { return at(1, 31).Add(-24 * time.Hour), nil }
		stop := startLoop(t, clk, []Job{{Name: "start-audit", Spec: schedule.Daily("01:30", time.UTC), Window: &w, Run: job.run, LastRun: yesterday}}, WithEmitter(bus))
		clk.waitBlocked(t)
		stop()
		if job.count() != 0 {
			t.Fatal("caught up outside the window")
		}
		ev := bus.byID(events.EvRunMissedWindow)
		if len(ev) != 1 || ev[0].Fields["job"] != "start-audit" || ev[0].Fields["detail"] != detailOutsideWindow {
			t.Fatalf("1302: %+v", ev)
		}
	})

	t.Run("inside window: catch up", func(t *testing.T) {
		clk := newFakeClock(at(2, 0))
		job, bus := newCounter(), &recEmitter{}
		startLoop(t, clk, []Job{{Name: "start-audit", Spec: schedule.Daily("01:30", time.UTC), Window: &w, Run: job.run, LastRun: never}}, WithEmitter(bus))
		job.waitRun(t)
		if n := len(bus.byID(events.EvRunMissedWindow)); n != 0 {
			t.Fatalf("%d 1302 events for a caught-up run", n)
		}
	})

	t.Run("already ran: nothing", func(t *testing.T) {
		clk := newFakeClock(at(6, 0))
		job, bus := newCounter(), &recEmitter{}
		ran := func() (time.Time, error) { return at(1, 31), nil }
		stop := startLoop(t, clk, []Job{{Name: "start-audit", Spec: schedule.Daily("01:30", time.UTC), Window: &w, Run: job.run, LastRun: ran}}, WithEmitter(bus))
		clk.waitBlocked(t)
		stop()
		if job.count() != 0 || len(bus.byID(events.EvRunMissedWindow)) != 0 {
			t.Fatal("acted on a run that was not missed")
		}
	})

	t.Run("no window: catch up any time", func(t *testing.T) {
		clk := newFakeClock(at(15, 0))
		job := newCounter()
		startLoop(t, clk, []Job{{Name: "hashes", Spec: schedule.Daily("00:15", time.UTC), Run: job.run, LastRun: never}})
		job.waitRun(t)
	})
}

func TestLoopScheduledRunOutsideWindow(t *testing.T) {
	// A job that falls due outside its window (e.g. audit time set outside
	// audit.window) is not started and emits 1302.
	w := schedule.Window{Start: "01:00", End: "05:00", Loc: time.UTC}
	clk := newFakeClock(at(5, 30))
	job, bus := newCounter(), &recEmitter{}
	stop := startLoop(t, clk, []Job{{Name: "start-audit", Spec: schedule.Daily("06:00", time.UTC), Window: &w, Run: job.run}}, WithEmitter(bus))
	clk.waitBlocked(t)
	clk.step(t, 30*time.Minute)
	stop()
	if job.count() != 0 || len(bus.byID(events.EvRunMissedWindow)) != 1 {
		t.Fatalf("runs %d, 1302 events %d; want 0 and 1", job.count(), len(bus.byID(events.EvRunMissedWindow)))
	}
}

func TestLoopHeartbeatHourly(t *testing.T) {
	clk := newFakeClock(at(10, 30))
	bus := &recEmitter{}
	stop := startLoop(t, clk, []Job{{Name: "sync", Spec: schedule.Hourly(), Run: func(context.Context) error { return nil }}}, WithEmitter(bus))
	clk.waitBlocked(t)
	if n := len(bus.byID(events.EvHeartbeat)); n != 0 {
		t.Fatalf("%d heartbeats before the hour", n)
	}
	clk.step(t, 30*time.Minute)
	for i := 0; i < 3; i++ {
		clk.step(t, 20*time.Minute) // sub-hour steps must not add heartbeats
	}
	stop()
	hb := bus.byID(events.EvHeartbeat)
	if len(hb) != 2 { // 11:00 and 12:00
		t.Fatalf("%d heartbeats, want 2", len(hb))
	}
	if hb[0].Fields["versions"] == "" || hb[0].Fields["next_runs"] == "" {
		t.Fatalf("heartbeat fields: %v", hb[0].Fields)
	}
}

func TestLoopInvalidScheduleDoesNotSpin(t *testing.T) {
	clk := newFakeClock(at(10, 30))
	job := newCounter()
	tr := NewTracker()
	stop := startLoop(t, clk, []Job{{Name: "bad", Spec: schedule.Daily("25:00", time.UTC), Run: job.run, LastRun: func() (time.Time, error) { return time.Time{}, nil }}}, WithTracker(tr))
	clk.waitBlocked(t)
	// Idle: no further waits are registered until the clock moves.
	select {
	case <-clk.blocked:
		t.Fatal("loop registered a second wait without the clock moving")
	case <-time.After(50 * time.Millisecond):
	}
	clk.step(t, 48*time.Hour)
	stop()
	if job.count() != 0 {
		t.Fatal("disabled job ran")
	}
	if s := tr.Snapshot(); len(s) != 1 || !s[0].Next.IsZero() {
		t.Fatalf("tracker: %+v", s)
	}
}

func TestLoopSkipsOverlappingRun(t *testing.T) {
	clk := newFakeClock(at(10, 30))
	release := make(chan struct{})
	started := make(chan struct{}, 10)
	tr := NewTracker()
	stop := startLoop(t, clk, []Job{{Name: "sync", Spec: schedule.Hourly(), Run: func(ctx context.Context) error {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil
	}}}, WithTracker(tr))
	clk.waitBlocked(t)
	clk.step(t, 30*time.Minute) // 11:00: starts
	<-started
	clk.step(t, time.Hour) // 12:00: still running, skipped
	if s := tr.Snapshot(); s[0].LastResult != "skipped: "+detailStillRunning || !s[0].Running {
		t.Fatalf("tracker: %+v", s)
	}
	close(release)
	stop()
	if len(started) != 0 {
		t.Fatal("overlapping run started")
	}
}

func TestPrevOccurrence(t *testing.T) {
	if got := prevOccurrence(schedule.Daily("01:30", time.UTC), at(6, 0)); !got.Equal(at(1, 30)) {
		t.Fatalf("got %v", got)
	}
	if got := prevOccurrence(schedule.Daily("07:00", time.UTC), at(6, 0)); !got.Equal(at(7, 0).Add(-24 * time.Hour)) {
		t.Fatalf("got %v", got)
	}
	if got := prevOccurrence(schedule.Daily("bad", time.UTC), at(6, 0)); !got.IsZero() {
		t.Fatalf("got %v", got)
	}
}
