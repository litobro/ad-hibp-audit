package audit

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drsr"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// reportLines reads the run's per-account report lines.
func (e *env) reportLines() []map[string]any {
	e.t.Helper()
	ents, err := os.ReadDir(e.deps.ReportDir)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []map[string]any
	for _, de := range ents {
		f, err := os.Open(filepath.Join(e.deps.ReportDir, de.Name()))
		if err != nil {
			e.t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) == nil && m["type"] == "account" {
				out = append(out, m)
			}
		}
		f.Close()
	}
	return out
}

func (e *env) reportLine(sam string) map[string]any {
	e.t.Helper()
	for _, m := range e.reportLines() {
		if m["user"] == sam {
			return m
		}
	}
	e.t.Fatalf("no report line for %s", sam)
	return nil
}

// --- item 1: replication lag must never produce a wrong clear ---

// A flagged user changed to a clean password. The replication DC returns a
// clean hash but a pwdLastSet that differs from the write DC's: the hash
// may be stale, so the account is not decided this run (outcome deferred,
// detail replication_lag) and stays flagged.
func TestRunReplicationLagDefersClear(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(false, time.Hour, nil) // pwdLastSet an hour ago, after the flag
	e.flagged(u, runNow.Add(-48*time.Hour), state.StatusFlagged)
	e.repl.pls[u.GUID] = u.PwdLastSet - 1 // the replication DC lags
	e.deps.RequireReplPwdLastSet = true

	s := e.mustRun(Nightly)
	if f := e.flagOf(u.GUID); f.Status != state.StatusFlagged || !e.members()[u.GUID] {
		t.Fatalf("lagging replica cleared the flag: %+v", f)
	}
	if callIndex(e.dir.Calls, "remove:") >= 0 {
		t.Fatalf("removed members: %v", e.dir.Calls)
	}
	if s.Cleared != 0 || len(e.bus.byID(events.EvCleared)) != 0 {
		t.Fatalf("clear emitted: %+v", s)
	}
	l := e.reportLine(u.SAM)
	if l["outcome"] != "deferred" || l["detail"] != "replication_lag" {
		t.Fatalf("report line %v", l)
	}
}

// Without a pwdLastSet from the replication DC, a different replication DC
// also defers (nothing proves the replica is current).
func TestRunReplicationLagUnknownDefers(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(false, time.Hour, nil)
	e.flagged(u, runNow.Add(-48*time.Hour), state.StatusFlagged)
	e.deps.RequireReplPwdLastSet = true

	e.mustRun(Nightly)
	if f := e.flagOf(u.GUID); f.Status != state.StatusFlagged {
		t.Fatalf("cleared without proof the replica is current: %+v", f)
	}
	if l := e.reportLine(u.SAM); l["outcome"] != "deferred" || l["detail"] != "replication_lag" {
		t.Fatalf("report line %v", l)
	}
}

// Matching pwdLastSet: the clear goes ahead.
func TestRunReplicationInSyncClears(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(false, time.Hour, nil)
	e.flagged(u, runNow.Add(-48*time.Hour), state.StatusFlagged)
	e.repl.pls[u.GUID] = u.PwdLastSet
	e.deps.RequireReplPwdLastSet = true

	s := e.mustRun(Nightly)
	if f := e.flagOf(u.GUID); f.Status != state.StatusClosed || e.members()[u.GUID] {
		t.Fatalf("not cleared: %+v", f)
	}
	if s.Cleared != 1 {
		t.Fatalf("summary %+v", s)
	}
}

// A mismatch defers a new flag too (fewer writes on stale data), and is
// detected even on the same DC (a change between the read and the
// replication).
func TestRunReplicationLagDefersNewFlag(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.repl.pls[u.GUID] = u.PwdLastSet + 10_000_000

	s := e.mustRun(Nightly)
	if f := e.flagOf(u.GUID); f != nil {
		t.Fatalf("flagged on a mismatched replica: %+v", f)
	}
	// A possibly stale hash is not counted or reported as breached.
	if l := e.reportLine(u.SAM); l["outcome"] != "deferred" || l["detail"] != "replication_lag" || l["breached"] != false {
		t.Fatalf("report line %v", l)
	}
	if s.Breached != 0 {
		t.Fatalf("lagged account counted as breached: %+v", s)
	}
}

// --- item 2: parallel replication ---

// concRepl counts calls in flight.
type concRepl struct {
	inner     *testRepl
	in, max   atomic.Int32
	delay     time.Duration
	callsDone atomic.Int32
}

func (c *concRepl) NTHash(ctx context.Context, g ad.GUID, out *[16]byte) (drsr.Result, error) {
	n := c.in.Add(1)
	defer c.in.Add(-1)
	for {
		m := c.max.Load()
		if n <= m || c.max.CompareAndSwap(m, n) {
			break
		}
	}
	time.Sleep(c.delay)
	c.callsDone.Add(1)
	return c.inner.NTHash(ctx, g, out)
}

func (c *concRepl) Close() error { return nil }

func TestRunReplicationConcurrencyBounded(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 24; i++ {
		e.addUser(i%3 == 0, 90*24*time.Hour, nil)
	}
	cr := &concRepl{inner: e.repl, delay: 5 * time.Millisecond}
	e.deps.Repl = cr
	e.deps.Concurrency = 3
	s := e.mustRun(Nightly)
	if got := cr.max.Load(); got > 3 || got < 2 {
		t.Fatalf("max in flight %d, want 2..3", got)
	}
	if s.Scanned != 24 || cr.callsDone.Load() != 24 || s.Breached != 8 {
		t.Fatalf("summary %+v, calls %d", s, cr.callsDone.Load())
	}
}

// The window closing mid-scan stops new dispatches and makes the run
// partial, with concurrency as without.
func TestRunConcurrentWindowCloseIsPartial(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	for i := 0; i < 12; i++ {
		e.addUser(false, 90*24*time.Hour, nil)
	}
	old := e.addUser(false, time.Hour, nil)
	e.flagged(old, runNow.Add(-48*time.Hour), state.StatusFlagged)
	e.clock.after = 6
	e.clock.then = time.Date(2026, 12, 3, 5, 30, 0, 0, time.UTC)
	cr := &concRepl{inner: e.repl, delay: time.Millisecond}
	e.deps.Repl = cr
	e.deps.Concurrency = 4

	s := e.mustRun(Nightly)
	if !s.Partial || s.Clean || s.Scanned >= 13 {
		t.Fatalf("summary %+v", s)
	}
	if int(cr.callsDone.Load()) != s.Scanned {
		t.Fatalf("%d replications for %d scanned", cr.callsDone.Load(), s.Scanned)
	}
	if f := e.flagOf(old.GUID); f.Status != state.StatusFlagged {
		t.Fatalf("partial run cleared: %+v", f)
	}
}

// Concurrency 1 and 4 decide identically: same events in the same order and
// the same report.
func TestRunConcurrencyOneMatchesFour(t *testing.T) {
	type outcome struct {
		events []string
		report []string
		sum    Summary
	}
	run := func(n int) outcome {
		e := newEnv(t)
		e.setMode(state.ModeEnforced, 1)
		e.markBacklogDone()
		for i := 0; i < 20; i++ {
			u := e.addUser(i%4 == 0, time.Duration(90+i)*24*time.Hour, nil)
			if i%5 == 0 {
				e.flagged(u, runNow.Add(-24*time.Hour*time.Duration(200)), state.StatusFlagged)
			}
		}
		bad := e.addUser(false, time.Hour, nil)
		e.repl.fail[bad.GUID] = true
		e.deps.Repl = &concRepl{inner: e.repl, delay: time.Millisecond}
		e.deps.Concurrency = n
		s := e.mustRun(Nightly)
		var o outcome
		o.sum = s
		e.bus.mu.Lock()
		for _, ev := range e.bus.ev {
			if ev.ID == events.EvJobStart || ev.ID == events.EvJobEnd {
				continue
			}
			o.events = append(o.events, fmt.Sprintf("%d %s %s %s", ev.ID, ev.Account, ev.Fields["reason"], ev.Fields["outcome"]))
		}
		e.bus.mu.Unlock()
		for _, l := range e.reportLines() {
			o.report = append(o.report, fmt.Sprintf("%v %v %v %v", l["user"], l["action"], l["outcome"], l["error"]))
		}
		return o
	}
	a, b := run(1), run(4)
	if strings.Join(a.events, "\n") != strings.Join(b.events, "\n") {
		t.Fatalf("events differ:\n%s\n---\n%s", strings.Join(a.events, "\n"), strings.Join(b.events, "\n"))
	}
	if strings.Join(a.report, "\n") != strings.Join(b.report, "\n") {
		t.Fatalf("reports differ")
	}
	a.sum.Errors, b.sum.Errors = 0, 0
	if a.sum != b.sum {
		t.Fatalf("summaries differ: %+v vs %+v", a.sum, b.sum)
	}
}

// --- item 7: replication refused is an alert ---

func TestRunAllReplicationFailedAlerts(t *testing.T) {
	e := newEnv(t)
	var mu sync.Mutex
	var logs []string
	e.deps.Logf = func(f string, a ...any) { mu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); mu.Unlock() }
	for i := 0; i < 2; i++ {
		u := e.addUser(false, 90*24*time.Hour, nil)
		e.repl.fail[u.GUID] = true
	}
	s := e.mustRun(Nightly)
	if !s.Partial || s.Clean {
		t.Fatalf("summary %+v", s)
	}
	var got []events.Event
	for _, ev := range e.bus.byID(events.EvStoreInvalid) {
		if ev.Fields["detail"] == "replication_failed" {
			got = append(got, ev)
		}
	}
	if len(got) != 1 || got[0].Severity != 7 || got[0].Fields["counts"] != "failed=2 attempted=2" {
		t.Fatalf("1300 replication_failed: %+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	all := strings.Join(logs, "\n")
	if !strings.Contains(all, "injected replication error") || !strings.Contains(all, guidHex(guidN(0))) {
		t.Fatalf("DRSR error not logged with the GUID:\n%s", all)
	}
}

func TestRunFewReplicationFailuresNoAlert(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 150; i++ {
		e.addUser(false, 90*24*time.Hour, nil)
	}
	e.repl.fail[guidN(7)] = true
	s := e.mustRun(Nightly)
	if !s.Partial || s.Clean {
		t.Fatalf("summary %+v", s)
	}
	for _, ev := range e.bus.byID(events.EvStoreInvalid) {
		if ev.Fields["detail"] == "replication_failed" {
			t.Fatalf("alert below the threshold: %+v", ev)
		}
	}
}

// Both thresholds trip: both alerts.
func TestRunSecretsMissingAndReplicationFailedBothAlert(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 4; i++ {
		u := e.addUser(false, 90*24*time.Hour, nil)
		if i < 2 {
			e.repl.fail[u.GUID] = true
		} else {
			delete(e.repl.hashes, u.GUID)
		}
	}
	e.mustRun(Nightly)
	details := map[string]bool{}
	for _, ev := range e.bus.byID(events.EvStoreInvalid) {
		details[ev.Fields["detail"]] = true
	}
	if !details["replication_failed"] || !details["secrets_missing"] {
		t.Fatalf("details %v", details)
	}
}

// The DRSR error log is bounded per run.
func TestRunReplicationErrorLogBounded(t *testing.T) {
	e := newEnv(t)
	n := 0
	e.deps.Logf = func(string, ...any) { n++ }
	e.repl = &testRepl{hashes: e.repl.hashes, fail: e.repl.fail, pls: e.repl.pls}
	for i := 0; i < 40; i++ {
		u := e.addUser(false, 90*24*time.Hour, nil)
		e.repl.fail[u.GUID] = true
	}
	e.deps.Repl = errRepl{}
	e.mustRun(Nightly)
	if n > maxReplErrLogs+2 {
		t.Fatalf("%d log lines for 40 failures", n)
	}
}

type errRepl struct{}

var errCount atomic.Int32

func (errRepl) NTHash(context.Context, ad.GUID, *[16]byte) (drsr.Result, error) {
	return drsr.Result{}, fmt.Errorf("drsr: GetNCChanges: code %d", errCount.Add(1))
}
func (errRepl) Close() error { return nil }

var _ = errors.New

// --- item 6: the full store hash once per version ---

func TestRunHashesTheStoreOncePerVersion(t *testing.T) {
	e := newEnv(t)
	e.addUser(false, 90*24*time.Hour, nil)
	n := 0
	e.deps.StoreHasher = func(p string) (string, error) { n++; return sha256File(p) }
	e.mustRun(Nightly)
	if n != 2 {
		t.Fatalf("first run hashed %d files, want 2", n)
	}
	n = 0
	e.mustRun(Recheck)
	e.mustRun(Nightly)
	if n != 0 {
		t.Fatalf("later runs of the same version hashed %d files", n)
	}
	// A changed file identity forces a full verification again.
	cur := e.store.Manifest()
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(cur.Dir, "ntlm.bin"), later, later); err != nil {
		t.Fatal(err)
	}
	e.mustRun(Nightly)
	if n != 2 {
		t.Fatalf("identity change: hashed %d files, want 2", n)
	}
}

// A store whose sums do not match on the first verification is refused
// (1300 invalid) as before, and nothing is recorded as verified.
func TestRunStoreMismatchStillRefused(t *testing.T) {
	e := newEnv(t)
	e.addUser(false, 90*24*time.Hour, nil)
	e.deps.StoreHasher = func(string) (string, error) { return strings.Repeat("00", 32), nil }
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "invalid")
	if _, ok, _ := e.ledger.StoreVerified(); ok {
		t.Fatal("a refused store was recorded as verified")
	}
}

func sha256File(p string) (string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// --- security review (b): lag-deferred accounts make the run not clean ---

func lagAlerts(e *env) []events.Event {
	var out []events.Event
	for _, ev := range e.bus.byID(events.EvStoreInvalid) {
		if ev.Fields["detail"] == "replication_lag" {
			out = append(out, ev)
		}
	}
	return out
}

func TestRunLagMakesRunNotCleanAndAlertsAboveThreshold(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeAuto, 6) // one clean run short of the switch
	for i := 0; i < 3; i++ {
		u := e.addUser(false, 90*24*time.Hour, nil)
		e.repl.pls[u.GUID] = u.PwdLastSet + 1
	}
	s := e.mustRun(Nightly)
	if s.Clean || s.Partial {
		t.Fatalf("summary %+v: want not clean, not partial", s)
	}
	if m, _, _ := e.ledger.Mode(); m != state.ModeAuto {
		t.Fatalf("a run with lagging accounts counted towards auto: mode %s", m)
	}
	al := lagAlerts(e)
	if len(al) != 1 || al[0].Severity != 7 || al[0].Fields["counts"] != "lagged=3 replicated=3" {
		t.Fatalf("1300 replication_lag: %+v", al)
	}
}

// Fix round 2 ruling: below the alert threshold, deferred accounts are
// re-checked next run and the run can still be clean (multi-site domains
// see a little lag every night).
func TestRunFewLaggedStillCleanNoAlert(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 150; i++ {
		e.addUser(false, 90*24*time.Hour, nil)
	}
	e.repl.pls[guidN(9)] = 1
	s := e.mustRun(Nightly)
	if !s.Clean || s.Partial {
		t.Fatalf("summary %+v", s)
	}
	if al := lagAlerts(e); len(al) != 0 {
		t.Fatalf("alert below the threshold: %+v", al)
	}
}

// --- fix round 2, I-A: a lagged account is not decided ---

// The reviewer's scenario: waves per_day=1, three breached accounts; one run
// where every account lags must not empty the backlog queue, and the next
// run must take the queue as backlog (no breaker trip).
func TestRunAllLagKeepsBacklogQueue(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 0)
	e.deps.Dom.Enforcement.Backlog = config.Backlog{Mode: "waves", PerDay: 1}
	var us []ad.User
	for i := 0; i < 3; i++ {
		us = append(us, e.addUser(true, time.Duration(100+i)*24*time.Hour, nil))
	}
	s := e.mustRun(Nightly)
	if s.Flagged != 1 || s.Queued != 2 {
		t.Fatalf("run 1 %+v", s)
	}

	e.clock.now = runNow.Add(24 * time.Hour)
	for _, u := range us {
		e.repl.pls[u.GUID] = u.PwdLastSet + 1
	}
	s = e.mustRun(Nightly)
	if s.Queued != 2 || s.Flagged != 0 || s.BreakerTripped {
		t.Fatalf("all-lag run %+v: the queue must stay", s)
	}

	e.clock.now = runNow.Add(48 * time.Hour)
	for _, u := range us {
		delete(e.repl.pls, u.GUID)
	}
	e.deps.Dom.Enforcement.MaxNewPerRun = 0
	s = e.mustRun(Nightly)
	if s.BreakerTripped || s.Flagged != 1 || s.Queued != 1 {
		t.Fatalf("run 3 %+v: the queued accounts must stay backlog", s)
	}
}

// A lagged report-only run does not lower the stored breached count, so the
// next run's hypothetical breaker does not see a false jump.
func TestRunLagDoesNotLowerBreachedBaseline(t *testing.T) {
	e := newEnv(t)
	var us []ad.User
	for i := 0; i < 5; i++ {
		us = append(us, e.addUser(true, 90*24*time.Hour, nil))
	}
	e.mustRun(Nightly)
	if n, ok, _ := e.ledger.LastBreachedCount(); !ok || n != 5 {
		t.Fatalf("baseline %d %v", n, ok)
	}
	for _, u := range us {
		e.repl.pls[u.GUID] = u.PwdLastSet + 1
	}
	e.mustRun(Nightly)
	if n, _, _ := e.ledger.LastBreachedCount(); n != 5 {
		t.Fatalf("a lagged run lowered the baseline to %d", n)
	}
	for _, u := range us {
		delete(e.repl.pls, u.GUID)
	}
	e.deps.Dom.Enforcement.MaxNewPerRun = 1
	if s := e.mustRun(Nightly); s.BreakerTripped || !s.Clean {
		t.Fatalf("false breaker trip after a lagged run: %+v", s)
	}
}

// --- fix round 2, minor 1: cancellation is not a replication failure ---

type cancelRepl struct {
	inner  *testRepl
	cancel context.CancelFunc
	after  int32
	n      atomic.Int32
}

func (c *cancelRepl) NTHash(ctx context.Context, g ad.GUID, out *[16]byte) (drsr.Result, error) {
	if c.n.Add(1) == c.after {
		c.cancel()
	}
	if err := ctx.Err(); err != nil {
		return drsr.Result{}, fmt.Errorf("drsr: GetNCChanges: %w", err)
	}
	return c.inner.NTHash(ctx, g, out)
}
func (c *cancelRepl) Close() error { return nil }

func TestRunCancelledReplicationsAreNotFailures(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 20; i++ {
		e.addUser(false, 90*24*time.Hour, nil)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cr := &cancelRepl{inner: e.repl, cancel: cancel, after: 3}
	e.deps.Repl = cr
	e.deps.Concurrency = 1
	s, err := Run(ctx, e.deps, Nightly)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Partial || s.Clean || s.Errors != 0 {
		t.Fatalf("summary %+v: want partial, no errors", s)
	}
	if s.Scanned != 2 {
		t.Fatalf("scanned %d, want the 2 replicated before the stop", s.Scanned)
	}
	for _, ev := range e.bus.byID(events.EvStoreInvalid) {
		if ev.Fields["detail"] == "replication_failed" {
			t.Fatalf("a stop raised %+v", ev)
		}
	}
}
