package service

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/events"
)

func eventLine(t *testing.T, id int, at time.Time, fields map[string]string) []byte {
	t.Helper()
	e, err := events.New(id, fields)
	if err != nil {
		t.Fatal(err)
	}
	e.Time = at
	return append(events.JSON(e), '\n')
}

func TestRelayAuditAlerts(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root)
	p := Paths{Root: root}
	if err := os.MkdirAll(p.AuditEvents(), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
	file := filepath.Join(p.AuditEvents(), "events-2026-12-04.jsonl")
	var data []byte
	data = append(data, eventLine(t, events.EvPrivilegedFlag, now.Add(-time.Hour), map[string]string{"user": "admin1", "run_id": "r1"})...)
	data = append(data, eventLine(t, events.EvPrivilegedFlag, now.Add(-time.Hour), map[string]string{"user": "admin2", "run_id": "r1"})...)
	data = append(data, eventLine(t, events.EvJobEnd, now.Add(-time.Hour), map[string]string{"run_id": "r1"})...)            // severity 1: not relayed
	data = append(data, eventLine(t, events.EvCircuitBreaker, now.Add(-72*time.Hour), map[string]string{"run_id": "r0"})...) // too old
	partial := eventLine(t, events.EvPrivLookupFail, now.Add(-time.Minute), map[string]string{"job": "audit-nightly", "errors": "1"})
	data = append(data, partial[:20]...) // the writer is mid-line
	if err := os.WriteFile(file, data, 0o644); err != nil {
		t.Fatal(err)
	}

	out := &recEmitter{}
	n, err := relayAuditAlerts(p.AuditEvents(), p.RelayCursor(), now, out)
	if err != nil || n != 2 {
		t.Fatalf("first pass: %d sent, %v", n, err)
	}
	if ev := out.byID(events.EvPrivilegedFlag); len(ev) != 2 || ev[0].Account != "admin1" || ev[1].Account != "admin2" || ev[0].Fields["run_id"] != "r1" {
		t.Fatalf("relayed: %+v", out.evs)
	}

	// The partial line completes; nothing already sent is repeated.
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(partial[20:])
	f.Close()
	n, err = relayAuditAlerts(p.AuditEvents(), p.RelayCursor(), now, out)
	if err != nil || n != 1 || len(out.byID(events.EvPrivLookupFail)) != 1 || len(out.evs) != 3 {
		t.Fatalf("second pass: %d sent, %v, %d total", n, err, len(out.evs))
	}

	// A rewritten file (offset reset) does not resend alerts already sent.
	if err := os.WriteFile(file, data[:len(data)-20], 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := relayAuditAlerts(p.AuditEvents(), p.RelayCursor(), now, out); err != nil || n != 0 {
		t.Fatalf("after rewrite: %d sent, %v", n, err)
	}
}

func TestRelayNoDirectory(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root)
	p := Paths{Root: root}
	if n, err := relayAuditAlerts(p.AuditEvents(), p.RelayCursor(), time.Now(), &recEmitter{}); n != 0 || err != nil {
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
	e.svc.Relay = &recEmitter{}
	found := false
	for _, j := range e.svc.Jobs() {
		found = found || j.Name == "relay-alerts"
	}
	if !found {
		t.Fatal("no relay job")
	}
}
