package service

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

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
