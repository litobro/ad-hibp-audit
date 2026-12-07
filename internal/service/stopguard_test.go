package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/events"
)

type chanBus struct {
	mu sync.Mutex
	ev []events.Event
}

func (b *chanBus) Emit(e events.Event) { b.mu.Lock(); b.ev = append(b.ev, e); b.mu.Unlock() }

func (b *chanBus) all() []events.Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]events.Event(nil), b.ev...)
}

func testGuard(t *testing.T) (*stopGuard, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "logs", "sync"), 0o700); err != nil {
		t.Fatal(err)
	}
	g := newStopGuard(dir, "sync", t.Logf)
	g.grace, g.tick = 120*time.Millisecond, 20*time.Millisecond
	g.now = func() time.Time { return time.Date(2026, 12, 7, 16, 30, 0, 0, time.UTC) }
	return g, dir
}

// A body that returns within the grace period: its error is passed on and
// nothing is dumped.
func TestStopGuardReturnsTheBodyResult(t *testing.T) {
	g, dir := testGuard(t)
	done := make(chan error, 1)
	want := errors.New("body error")
	go func() { time.Sleep(30 * time.Millisecond); done <- want }()
	var ticks atomic.Int32
	err := g.await(done, func() { ticks.Add(1) })
	if !errors.Is(err, want) {
		t.Fatalf("err %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, "logs", "sync")); len(ents) != 0 {
		t.Fatalf("dumped without a hang: %v", ents)
	}
}

// A body that never returns: after the grace period the guard writes every
// goroutine's stack to logs\<svc>\stop-hang-<UTC>.txt, emits 1310 at alert
// severity naming the file, and returns ErrStopTimedOut so the process can
// report Stopped and exit non-zero. Checkpoint progress stops at the grace.
func TestStopGuardDumpsStacksAndAlertsOnHang(t *testing.T) {
	g, dir := testGuard(t)
	bus := &chanBus{}
	g.setEmitter(bus)
	block := make(chan struct{})
	defer close(block)
	go func() { <-block }() // a goroutine that shows in the dump
	var ticks atomic.Int32
	start := time.Now()
	err := g.await(make(chan error), func() { ticks.Add(1) })
	if !errors.Is(err, ErrStopTimedOut) {
		t.Fatalf("err %v, want ErrStopTimedOut", err)
	}
	if el := time.Since(start); el > g.grace+stopMargin {
		t.Fatalf("took %s", el)
	}
	if n := ticks.Load(); n < 2 || n > 8 {
		t.Fatalf("%d checkpoint ticks, want about grace/tick", n)
	}
	name := "stop-hang-20261207T163000Z.txt"
	b, rerr := os.ReadFile(filepath.Join(dir, "logs", "sync", name))
	if rerr != nil {
		t.Fatalf("dump: %v", rerr)
	}
	if !strings.Contains(string(b), "goroutine") || !strings.Contains(string(b), "TestStopGuardDumpsStacksAndAlertsOnHang") {
		t.Fatalf("dump lacks stacks:\n%.500s", b)
	}
	evs := bus.all()
	if len(evs) != 1 || evs[0].ID != events.EvStopTimeout || evs[0].Severity < 7 ||
		evs[0].Fields["dump"] != name || evs[0].Fields["job"] != "sync" {
		t.Fatalf("events %+v", evs)
	}
}

// An emitter that is itself stuck (the bus may be what hangs) does not stop
// the guard from returning.
func TestStopGuardBlockedEmitterDoesNotHang(t *testing.T) {
	g, _ := testGuard(t)
	g.emitWait = 50 * time.Millisecond
	block := make(chan struct{})
	defer close(block)
	g.setEmitter(blockingEmitter{block})
	start := time.Now()
	if err := g.await(make(chan error), func() {}); !errors.Is(err, ErrStopTimedOut) {
		t.Fatalf("err %v", err)
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("blocked emitter held the guard for %s", el)
	}
}

type blockingEmitter struct{ c chan struct{} }

func (b blockingEmitter) Emit(events.Event) { <-b.c }

// The audit service's dump leaves out argument values (debug=1): an
// argument word could hold key material.
func TestStopGuardAuditDumpOmitsArguments(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "logs", "audit"), 0o700); err != nil {
		t.Fatal(err)
	}
	g := newStopGuard(dir, "audit", t.Logf)
	g.grace, g.tick = 50*time.Millisecond, 10*time.Millisecond
	if err := g.await(make(chan error), func() {}); !errors.Is(err, ErrStopTimedOut) {
		t.Fatalf("err %v", err)
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "logs", "audit"))
	if len(ents) != 1 {
		t.Fatalf("dump files %v", ents)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "logs", "audit", ents[0].Name()))
	if !strings.Contains(string(b), "goroutine profile:") {
		t.Fatalf("audit dump is not the aggregated (debug=1) form:\n%.300s", b)
	}
}

// A nil guard is inert (tests and the foreground path without a log).
func TestStopGuardNilIsSafe(t *testing.T) {
	var g *stopGuard
	g.setEmitter(&chanBus{})
}
