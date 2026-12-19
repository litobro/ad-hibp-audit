package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/events"
)

// fakeSink accepts up to limit events (limit < 0: unlimited).
type fakeSink struct {
	mu    sync.Mutex
	limit int
	evs   []events.Event
}

func (f *fakeSink) TryEmit(e events.Event) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.limit >= 0 && len(f.evs) >= f.limit {
		return false
	}
	f.evs = append(f.evs, e)
	return true
}

func (f *fakeSink) byID(id int) []events.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []events.Event
	for _, e := range f.evs {
		if e.ID == id {
			out = append(out, e)
		}
	}
	return out
}

func eventLine(t *testing.T, id int, at time.Time, fields map[string]string) []byte {
	t.Helper()
	e, err := events.New(id, fields)
	if err != nil {
		t.Fatal(err)
	}
	e.Time = at
	return append(events.JSON(e), '\n')
}

type relayEnv struct {
	p    Paths
	file string
	now  time.Time
}

func newRelayEnv(t *testing.T) *relayEnv {
	t.Helper()
	root := t.TempDir()
	mkdirs(t, root)
	p := Paths{Root: root}
	if err := os.MkdirAll(p.AuditEvents(), 0o755); err != nil {
		t.Fatal(err)
	}
	return &relayEnv{p: p, file: filepath.Join(p.AuditEvents(), "events-2026-12-04.jsonl"), now: time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)}
}

func (r *relayEnv) write(t *testing.T, data []byte) {
	t.Helper()
	if err := os.WriteFile(r.file, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (r *relayEnv) appendData(t *testing.T, data []byte) {
	t.Helper()
	f, err := os.OpenFile(r.file, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
}

func (r *relayEnv) run(ctx context.Context, out AlertSink) (int, error) {
	return relayAuditAlerts(ctx, r.p.AuditEvents(), r.p.RelayCursor(), r.now, out)
}

func TestRelayAuditAlerts(t *testing.T) {
	r := newRelayEnv(t)
	var data []byte
	data = append(data, eventLine(t, events.EvPrivilegedFlag, r.now.Add(-time.Hour), map[string]string{"user": "admin1", "run_id": "r1"})...)
	data = append(data, eventLine(t, events.EvPrivilegedFlag, r.now.Add(-time.Hour), map[string]string{"user": "admin2", "run_id": "r1"})...)
	data = append(data, eventLine(t, events.EvJobEnd, r.now.Add(-time.Hour), map[string]string{"run_id": "r1"})...)             // severity 1: not relayed
	data = append(data, eventLine(t, events.EvCircuitBreaker, r.now.Add(-72*time.Hour), map[string]string{"run_id": "r0"})...)  // too old
	data = append(data, eventLine(t, events.EvCircuitBreaker, r.now.Add(10*time.Minute), map[string]string{"run_id": "rF"})...) // future
	partial := eventLine(t, events.EvPrivLookupFail, r.now.Add(-time.Minute), map[string]string{"job": "audit-nightly", "errors": "1"})
	data = append(data, partial[:20]...) // the writer is mid-line
	r.write(t, data)

	out := &fakeSink{limit: -1}
	n, err := r.run(context.Background(), out)
	if err != nil || n != 2 {
		t.Fatalf("first pass: %d sent, %v", n, err)
	}
	ev := out.byID(events.EvPrivilegedFlag)
	if len(ev) != 2 || ev[0].Account != "admin1" || ev[1].Account != "admin2" || ev[0].Fields["run_id"] != "r1" || ev[0].Severity != 9 {
		t.Fatalf("relayed: %+v", out.evs)
	}

	// The partial line completes; nothing already sent is repeated.
	r.appendData(t, partial[20:])
	n, err = r.run(context.Background(), out)
	if err != nil || n != 1 || len(out.byID(events.EvPrivLookupFail)) != 1 || len(out.evs) != 3 {
		t.Fatalf("second pass: %d sent, %v, %d total", n, err, len(out.evs))
	}

	// A rewritten file (offset reset) does not resend alerts already sent.
	r.write(t, data[:len(data)-20])
	if n, err := r.run(context.Background(), out); err != nil || n != 0 {
		t.Fatalf("after rewrite: %d sent, %v", n, err)
	}
}

func TestRelayTakesNameAndSeverityFromTable(t *testing.T) {
	r := newRelayEnv(t)
	ts := r.now.Add(-time.Minute).Format(time.RFC3339Nano)
	lines := fmt.Sprintf(`{"id":1000,"name":"Privileged account flagged","severity":3,"time":%q,"fields":{"job":"x"}}
{"id":4242,"name":"Bogus","severity":9,"time":%q}
{"id":1102,"name":"Nothing to see","severity":0,"time":%q,"account":"admin1","fields":{"run_id":"r1"}}
`, ts, ts, ts)
	r.write(t, []byte(lines))
	out := &fakeSink{limit: -1}
	if n, err := r.run(context.Background(), out); err != nil || n != 1 {
		t.Fatalf("%d sent, %v (events %+v)", n, err, out.evs)
	}
	e := out.evs[0]
	if e.ID != events.EvPrivilegedFlag || e.Severity != 9 || e.Name != "Privileged account flagged" || e.Account != "admin1" {
		t.Fatalf("event not rebuilt from the table: %+v", e)
	}
}

func TestRelayKeepsRaisedSeverity(t *testing.T) {
	r := newRelayEnv(t)
	ts := r.now.Add(-time.Minute).Format(time.RFC3339Nano)
	lines := fmt.Sprintf(`{"id":1300,"severity":7,"time":%q,"fields":{"detail":"secrets_missing","run_id":"a"}}
{"id":1103,"severity":9,"time":%q,"account":"admin1","fields":{"run_id":"a"}}
{"id":1104,"severity":9,"time":%q,"account":"admin2","fields":{"run_id":"a"}}
{"id":1105,"severity":9,"time":%q,"account":"admin3","fields":{"run_id":"a"}}
{"id":1102,"severity":1,"time":%q,"account":"admin4","fields":{"run_id":"a"}}
{"id":1300,"severity":6,"time":%q,"fields":{"detail":"max_age_unset","run_id":"b"}}
{"id":1300,"severity":99,"time":%q,"fields":{"detail":"x","run_id":"c"}}
`, ts, ts, ts, ts, ts, ts, ts)
	r.write(t, []byte(lines))
	out := &fakeSink{limit: -1}
	if n, err := r.run(context.Background(), out); err != nil || n != 6 {
		t.Fatalf("%d sent, %v (events %+v)", n, err, out.evs)
	}
	want := []struct{ id, sev int }{{1300, 7}, {1103, 9}, {1104, 9}, {1105, 9}, {1102, 9}, {1300, 9}}
	for i, w := range want {
		if out.evs[i].ID != w.id || out.evs[i].Severity != w.sev {
			t.Errorf("event %d: got %d sev %d, want %d sev %d", i, out.evs[i].ID, out.evs[i].Severity, w.id, w.sev)
		}
	}
}

// cancelSink cancels its context after accepting n events.
type cancelSink struct {
	*fakeSink
	n      int
	cancel context.CancelFunc
}

func (c *cancelSink) TryEmit(e events.Event) bool {
	ok := c.fakeSink.TryEmit(e)
	if c.n--; c.n == 0 {
		c.cancel()
	}
	return ok
}

func TestRelayCapDelaysNeverDrops(t *testing.T) {
	r := newRelayEnv(t)
	const total = 120
	var data []byte
	for i := 0; i < total; i++ {
		data = append(data, eventLine(t, events.EvPrivilegedFlag, r.now.Add(-time.Hour), map[string]string{"user": "u" + strconv.Itoa(i), "run_id": "r1"})...)
	}
	r.write(t, data)
	out := &fakeSink{limit: -1}

	// Pass 1: the cap is reached; the rest wait, with a 1305 notice.
	if n, err := r.run(context.Background(), out); err != nil || n != relayMaxPerPass {
		t.Fatalf("pass 1: %d sent, %v", n, err)
	}
	if ev := out.byID(events.EvAlertsDropped); len(ev) != 1 || ev[0].Fields["detail"] != "cap_reached" {
		t.Fatalf("pass 1 notice: %+v", ev)
	}

	// Pass 2: cancelled after 20 alerts.
	ctx, cancel := context.WithCancel(context.Background())
	if n, err := r.run(ctx, &cancelSink{fakeSink: out, n: 20, cancel: cancel}); n != 20 || !errors.Is(err, context.Canceled) {
		t.Fatalf("pass 2: %d sent, %v", n, err)
	}

	// Pass 3: the remaining 50.
	if n, err := r.run(context.Background(), out); err != nil || n != total-relayMaxPerPass-20 {
		t.Fatalf("pass 3: %d sent, %v", n, err)
	}
	// Nothing left; no further notice.
	notices := len(out.byID(events.EvAlertsDropped))
	if n, err := r.run(context.Background(), out); err != nil || n != 0 {
		t.Fatalf("pass 4: %d sent, %v", n, err)
	}
	ev := out.byID(events.EvPrivilegedFlag)
	if len(ev) != total {
		t.Fatalf("%d alerts delivered, want %d", len(ev), total)
	}
	for i, e := range ev {
		if e.Account != "u"+strconv.Itoa(i) {
			t.Fatalf("alert %d is %q: lost or out of order", i, e.Account)
		}
	}
	if len(out.byID(events.EvAlertsDropped)) != notices {
		t.Fatal("cap notice on a pass that did not reach the cap")
	}
}

func TestRelayCapNoticeRefusedLosesNothing(t *testing.T) {
	r := newRelayEnv(t)
	var data []byte
	for i := 0; i < relayMaxPerPass+5; i++ {
		data = append(data, eventLine(t, events.EvPrivilegedFlag, r.now.Add(-time.Hour), map[string]string{"user": "u" + strconv.Itoa(i), "run_id": "r1"})...)
	}
	r.write(t, data)
	out := &fakeSink{limit: relayMaxPerPass} // full after the alerts: the notice is refused
	if n, _ := r.run(context.Background(), out); n != relayMaxPerPass {
		t.Fatalf("%d sent", n)
	}
	out.limit = -1
	if n, _ := r.run(context.Background(), out); n != 5 {
		t.Fatalf("%d sent on the next pass, want 5", n)
	}
}

func TestRelayRefusedEventIsRetried(t *testing.T) {
	r := newRelayEnv(t)
	var data []byte
	for i := 0; i < 3; i++ {
		data = append(data, eventLine(t, events.EvPrivilegedFlag, r.now.Add(-time.Hour), map[string]string{"user": "u" + strconv.Itoa(i), "run_id": "r1"})...)
	}
	r.write(t, data)
	out := &fakeSink{limit: 1} // the bus takes one, then is full
	if n, _ := r.run(context.Background(), out); n != 1 {
		t.Fatalf("%d sent", n)
	}
	out.limit = -1
	if n, _ := r.run(context.Background(), out); n != 2 {
		t.Fatalf("%d sent after the bus drained, want the 2 refused", n)
	}
	if ev := out.byID(events.EvPrivilegedFlag); len(ev) != 3 || ev[1].Account != "u1" || ev[2].Account != "u2" {
		t.Fatalf("events: %+v", ev)
	}
}

func TestRelayStopsOnCancel(t *testing.T) {
	r := newRelayEnv(t)
	r.write(t, eventLine(t, events.EvPrivilegedFlag, r.now.Add(-time.Hour), map[string]string{"user": "admin1", "run_id": "r1"}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := &fakeSink{limit: -1}
	if n, err := r.run(ctx, out); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("%d sent, %v", n, err)
	}
	if n, err := r.run(context.Background(), out); n != 1 || err != nil {
		t.Fatalf("after cancel: %d sent, %v", n, err)
	}
}

func TestRelaySentSetBounded(t *testing.T) {
	c := relayCursor{Sent: map[string]int64{}}
	now := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
	for i := 0; i < relayMaxSent+100; i++ {
		c.Sent["k"+strconv.Itoa(i)] = now.Add(-time.Hour).Unix() + int64(i)
	}
	c.Sent["stale"] = now.Add(-relayMaxAge - time.Hour).Unix()
	c.prune(now)
	if len(c.Sent) != relayMaxSent {
		t.Fatalf("%d keys, want %d", len(c.Sent), relayMaxSent)
	}
	if _, ok := c.Sent["k0"]; ok {
		t.Fatal("oldest key kept")
	}
	if _, ok := c.Sent["k"+strconv.Itoa(relayMaxSent+99)]; !ok {
		t.Fatal("newest key dropped")
	}
}

func TestRelayOversizedLineAdvances(t *testing.T) {
	r := newRelayEnv(t)
	r.write(t, bytes.Repeat([]byte("x"), relayReadChunk+10))
	out := &fakeSink{limit: -1}
	if _, err := r.run(context.Background(), out); err != nil {
		t.Fatal(err)
	}
	if ev := out.byID(events.EvAlertsDropped); len(ev) != 1 || ev[0].Fields["detail"] != "oversized_line" {
		t.Fatalf("warning: %+v", out.evs)
	}
	r.appendData(t, append([]byte("\n"), eventLine(t, events.EvPrivilegedFlag, r.now.Add(-time.Hour), map[string]string{"user": "admin1", "run_id": "r1"})...))
	if n, err := r.run(context.Background(), out); err != nil || n != 1 {
		t.Fatalf("after oversized line: %d sent, %v", n, err)
	}
}

func TestRelayNoDirectory(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root)
	p := Paths{Root: root}
	if n, err := relayAuditAlerts(context.Background(), p.AuditEvents(), p.RelayCursor(), time.Now(), &fakeSink{limit: -1}); n != 0 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
}

func TestRelayJobWiring(t *testing.T) {
	e := newSyncEnv(t)
	for _, j := range e.svc.Jobs() {
		if j.Name == "relay-alerts" {
			t.Fatal("relay job without a relay output")
		}
	}
	e.svc.Relay = &fakeSink{limit: -1}
	found := false
	for _, j := range e.svc.Jobs() {
		found = found || j.Name == "relay-alerts"
	}
	if !found {
		t.Fatal("no relay job")
	}
}

func TestBusSinkAcceptance(t *testing.T) {
	fast := busSink{&recEmitter{}}
	if !fast.TryEmit(events.Event{ID: events.EvPrivilegedFlag}) {
		t.Fatal("prompt Emit not accepted")
	}
}

// The audit's 1300 replication_failed (test-run fix item 7) is relayed at
// its raised severity with its counts, so a DC refusing replication is
// emailed.
func TestRelayReplicationFailedAlert(t *testing.T) {
	r := newRelayEnv(t)
	ev, err := events.New(events.EvStoreInvalid, map[string]string{"detail": "replication_failed", "run_id": "r1", "counts": "failed=2 attempted=2"})
	if err != nil {
		t.Fatal(err)
	}
	ev.Severity, ev.Time = 7, r.now.Add(-time.Minute)
	r.write(t, append(events.JSON(ev), '\n'))
	out := &fakeSink{limit: -1}
	if n, err := r.run(context.Background(), out); err != nil || n != 1 {
		t.Fatalf("%d sent, %v", n, err)
	}
	got := out.byID(events.EvStoreInvalid)
	if len(got) != 1 || got[0].Severity != 7 || got[0].Fields["detail"] != "replication_failed" || got[0].Fields["counts"] != "failed=2 attempted=2" {
		t.Fatalf("relayed %+v", got)
	}
}

func TestRelayPSOAlerts(t *testing.T) {
	r := newRelayEnv(t)
	if err := os.MkdirAll(r.p.PSOEvents(), 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(r.p.PSOEvents(), "events-2026-12-04.jsonl")
	line := eventLine(t, events.EvStagedNotApplied, r.now.Add(-time.Hour), map[string]string{"id": "s1", "detail": "late"})
	if err := os.WriteFile(f, line, 0o644); err != nil {
		t.Fatal(err)
	}
	out := &fakeSink{limit: -1}
	for i := 0; i < 2; i++ {
		n, err := relayAlerts(context.Background(), r.p.PSOEvents(), r.p.PSORelayCursor(), r.now, out, psoRelay)
		if err != nil || (i == 0 && n != 1) || (i == 1 && n != 0) {
			t.Fatalf("pass %d: n=%d err=%v", i, n, err)
		}
	}
	if _, err := os.Stat(r.p.RelayCursor()); err == nil {
		t.Fatal("audit cursor written by the PSO relay")
	}
	// relayJob relays both directories, each with its own cursor (the PSO
	// events to PSORelay).
	s := &SyncService{Cfg: testConfig(), Paths: r.p, Now: func() time.Time { return r.now }, Relay: &fakeSink{limit: -1}, PSORelay: out}
	s.Cfg.Domains[0].Policies.Staging = true
	if err := os.WriteFile(f, append(line, eventLine(t, events.EvStagedNotApplied, r.now.Add(-time.Minute), map[string]string{"id": "s2", "detail": "late"})...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.relayJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(out.evs) != 2 {
		t.Fatalf("%d events relayed, want 2", len(out.evs))
	}
}
