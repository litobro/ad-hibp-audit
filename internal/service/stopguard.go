package service

import (
	"errors"
	"os"
	"path/filepath"
	"runtime/pprof"
	"sync"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
)

// Bounded stop (test-run fix item 3). A service asked to stop gets
// stopGrace to finish; after that the guard writes every goroutine's stack
// to logs\<service>\stop-hang-<UTC>.txt, emits 1310 at alert severity and
// the process reports Stopped and exits non-zero. Checkpoints stop advancing
// at stopGrace, so the SCM never waits much longer than stopGrace +
// stopMargin.
const (
	stopGrace  = 60 * time.Second
	stopMargin = 15 * time.Second
	// stopTick is how often the StopPending checkpoint advances.
	stopTick = 5 * time.Second
	// hangEmitWait bounds the 1310 emit: the bus itself may be what hangs.
	hangEmitWait = 5 * time.Second
)

// ErrStopTimedOut is returned when the service did not stop within
// stopGrace; the stacks were dumped and 1310 emitted.
var ErrStopTimedOut = errors.New("service: stop timed out; goroutine stacks dumped")

// stopGuard bounds a service's stop. All methods are safe on a nil guard;
// a nil guard's await waits for the body without a bound.
type stopGuard struct {
	svc      string // "sync" or "audit"
	dir      string // the service's log folder
	grace    time.Duration
	tick     time.Duration
	emitWait time.Duration
	now      func() time.Time
	logf     func(string, ...any)
	// direct writes an event to the Event Log synchronously, bypassing
	// the bus (outputs.WriteEventLogNow). A seam for tests.
	direct func(events.Event) error

	mu sync.Mutex
	em Emitter
}

func newStopGuard(root, svc string, logf func(string, ...any)) *stopGuard {
	if logf == nil {
		logf = stderrLogf
	}
	return &stopGuard{svc: svc, dir: Paths{Root: root}.Logs(svc), grace: stopGrace, tick: stopTick,
		emitWait: hangEmitWait, now: time.Now, logf: logf, direct: outputs.WriteEventLogNow}
}

// setEmitter names the bus 1310 goes to (the service sets it once its bus
// exists).
func (g *stopGuard) setEmitter(e Emitter) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.em = e
	g.mu.Unlock()
}

// await waits, after a stop was requested, for the service body to return
// on done, calling progress every tick (to advance the SCM checkpoint). It
// returns the body's result, or ErrStopTimedOut once grace has passed, after
// dumping the stacks and emitting 1310.
func (g *stopGuard) await(done <-chan error, progress func()) error {
	if g == nil {
		return <-done
	}
	deadline := time.NewTimer(g.grace)
	defer deadline.Stop()
	t := time.NewTicker(g.tick)
	defer t.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-t.C:
			progress()
		case <-deadline.C:
			g.reportHang()
			return ErrStopTimedOut
		}
	}
}

// reportHang writes the goroutine dump, then records 1310 durably before
// anything can wait on the bus: synchronously in the Event Log through its
// own handle, and as a line in the service log file. Only then does it
// offer the event to the bus (syslog, the JSON lines file the sync relays
// by email), for at most emitWait, because the bus may be what hangs.
func (g *stopGuard) reportHang() {
	name := "stop-hang-" + g.now().UTC().Format("20060102T150405Z") + ".txt"
	path := filepath.Join(g.dir, name)
	f := map[string]string{"job": g.svc, "detail": "stop_timeout", "duration": g.grace.String()}
	if err := g.dump(path); err != nil {
		// No fallback folder (TEMP has an ACL apply does not control):
		// the event says that no dump was written.
		g.logf("stop timed out after %s; no stack dump: %v", g.grace, err)
		f["outcome"] = "dump_failed"
	} else {
		g.logf("stop timed out after %s; goroutine stacks written to %s", g.grace, path)
		f["dump"] = name
	}
	ev, err := events.New(events.EvStopTimeout, f)
	if err != nil {
		g.logf("event 1310 not built: %v", err)
		return
	}
	if ev.Severity < alertSeverity {
		ev.Severity = alertSeverity
	}
	g.logf("event 1310 %s", events.JSON(ev))
	if g.direct != nil {
		if err := g.direct(ev); err != nil {
			g.logf("event 1310 not written to the Event Log: %v", err)
		}
	}
	g.mu.Lock()
	em := g.em
	g.mu.Unlock()
	if em == nil {
		return
	}
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		em.Emit(ev)
	}()
	select {
	case <-sent:
	case <-time.After(g.emitWait):
		g.logf("event 1310 not handed to the outputs within %s", g.emitWait)
	}
}

// dump writes every goroutine's stack. The sync service writes the full
// form (debug=2: goroutine states and wait times). The audit service holds
// key material, and debug=2 prints argument words, so it writes the
// aggregated form (debug=1: functions and lines, no argument values).
func (g *stopGuard) dump(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	debug := 2
	if g.svc == "audit" {
		debug = 1
	}
	werr := pprof.Lookup("goroutine").WriteTo(f, debug)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}
