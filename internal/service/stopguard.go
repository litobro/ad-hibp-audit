package service

import (
	"errors"
	"os"
	"path/filepath"
	"runtime/pprof"
	"sync"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/events"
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

// stopGuard bounds a service's stop. All methods are safe on a nil guard.
type stopGuard struct {
	svc      string // "sync" or "audit"
	dir      string // the service's log folder
	grace    time.Duration
	tick     time.Duration
	emitWait time.Duration
	now      func() time.Time
	logf     func(string, ...any)

	mu sync.Mutex
	em Emitter
}

func newStopGuard(root, svc string, logf func(string, ...any)) *stopGuard {
	if logf == nil {
		logf = stderrLogf
	}
	return &stopGuard{svc: svc, dir: Paths{Root: root}.Logs(svc), grace: stopGrace, tick: stopTick,
		emitWait: hangEmitWait, now: time.Now, logf: logf}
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

// reportHang writes the goroutine dump and emits 1310 with its file name.
func (g *stopGuard) reportHang() {
	name := "stop-hang-" + g.now().UTC().Format("20060102T150405Z") + ".txt"
	path := filepath.Join(g.dir, name)
	err := g.dump(path)
	if err != nil {
		// The log folder may be missing (apply not yet re-run): fall back
		// to the service account's temporary folder.
		g.logf("stop-hang dump to %s failed: %v", path, err)
		path = filepath.Join(os.TempDir(), name)
		err = g.dump(path)
	}
	if err != nil {
		g.logf("stop timed out after %s; stack dump failed: %v", g.grace, err)
		name = ""
	} else {
		g.logf("stop timed out after %s; goroutine stacks written to %s", g.grace, path)
	}
	g.mu.Lock()
	em := g.em
	g.mu.Unlock()
	if em == nil {
		return
	}
	f := map[string]string{"job": g.svc, "detail": "stop_timeout", "duration": g.grace.String()}
	if name != "" {
		f["dump"] = name
	}
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		emitSev(em, g.logf, events.EvStopTimeout, alertSeverity, f)
	}()
	select {
	case <-sent:
	case <-time.After(g.emitWait):
		g.logf("event 1310 not delivered within %s", g.emitWait)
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
