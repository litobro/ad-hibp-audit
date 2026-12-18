package audit

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drsr"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/hashstore"
	"github.com/litobro/ad-hibp-audit/internal/schedule"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

const (
	testDomainDN = "DC=corp,DC=contoso,DC=com"
	scopeDN      = "CN=PSO-Baseline,OU=Groups," + testDomainDN
	rotateDN     = "CN=PSO-Rotate,OU=Groups," + testDomainDN
)

// runClock is a fake clock. After `after` calls it jumps to `then`.
type runClock struct {
	mu    sync.Mutex
	now   time.Time
	calls int
	after int
	then  time.Time
}

func (c *runClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.after > 0 && c.calls > c.after {
		return c.then
	}
	return c.now
}

type recBus struct {
	mu sync.Mutex
	ev []events.Event
}

func (b *recBus) Emit(e events.Event) { b.mu.Lock(); b.ev = append(b.ev, e); b.mu.Unlock() }

func (b *recBus) byID(id int) []events.Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []events.Event
	for _, e := range b.ev {
		if e.ID == id {
			out = append(out, e)
		}
	}
	return out
}

// testRepl is a Replicator with error injection that records requests.
type testRepl struct {
	mu     sync.Mutex
	hashes map[ad.GUID][16]byte
	fail   map[ad.GUID]bool
	calls  []ad.GUID
	// pls, when it has an entry, is the pwdLastSet the replicating DC
	// reports for that account.
	pls map[ad.GUID]int64
}

func (r *testRepl) NTHash(_ context.Context, g ad.GUID, out *[16]byte) (drsr.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, g)
	if r.fail[g] {
		return drsr.Result{}, errors.New("injected replication error")
	}
	var res drsr.Result
	if v, ok := r.pls[g]; ok {
		res.PwdLastSet, res.HavePwdLastSet = v, true
	}
	h, ok := r.hashes[g]
	if !ok {
		return res, nil
	}
	*out = h
	res.HasPwd = true
	return res, nil
}

func (r *testRepl) Close() error { return nil }

type env struct {
	t      *testing.T
	dir    *ad.Fake
	repl   *testRepl
	ledger *state.AuditDB
	bus    *recBus
	clock  *runClock
	root   string
	store  *hashstore.Store
	deps   Deps
	nUsers int
}

var runNow = time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)

// breachedHash is in the test store; cleanHash is not.
func breachedHash(i int) [16]byte {
	var h [16]byte
	h[0] = byte(i % 16 << 4)
	h[1], h[2], h[3] = 0xAB, byte(i>>8), byte(i)
	return h
}

func cleanHash(i int) [16]byte {
	h := breachedHash(i)
	h[1] = 0xCD
	return h
}

// buildTestStore writes a 4-bit store of the given hashes under
// root/hashes/<version>, sets its finished time and points current at it.
func buildTestStore(t *testing.T, root, version string, hashes [][16]byte, finished time.Time) hashstore.Manifest {
	t.Helper()
	dir := filepath.Join(root, "hashes", version)
	w, err := hashstore.NewWriterBits(dir, 4)
	if err != nil {
		t.Fatal(err)
	}
	buckets := make([][]string, 16)
	for _, h := range hashes {
		s := strings.ToUpper(hex.EncodeToString(h[:]))
		buckets[h[0]>>4] = append(buckets[h[0]>>4], s[1:]+":3")
	}
	for p := range buckets {
		if err := w.AddRange(uint32(p), strings.NewReader(strings.Join(buckets[p], "\r\n"))); err != nil {
			t.Fatal(err)
		}
	}
	m, err := w.Finish("test")
	if err != nil {
		t.Fatal(err)
	}
	// Rewrite the finished time (not covered by the file hashes).
	mf := filepath.Join(dir, "manifest.json")
	b, err := os.ReadFile(mf)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	raw["finished"] = finished.UTC().Format(time.RFC3339Nano)
	b, _ = json.Marshal(raw)
	if err := os.WriteFile(mf, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "hashes", "current"), []byte(version+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.Finished = finished.UTC()
	return m
}

func testDomain() *config.Domain {
	return &config.Domain{
		Name:  "corp.contoso.com",
		Audit: config.Audit{Scope: []string{"PSO-Baseline"}, GraceDays: 14, Window: "01:00-05:00"},
		Enforcement: config.Enforcement{
			Mode: "report-only", ReportOnlyRuns: 7,
			Backlog:      config.Backlog{Mode: "waves", PerDay: 100},
			MaxNewPerRun: 200,
		},
	}
}

// newEnv builds a fake domain with the privileged groups, a scope group and
// a rotate group, and a 4-bit store holding breachedHash(0..999).
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, dir: ad.NewFake(), repl: &testRepl{hashes: map[ad.GUID][16]byte{}, fail: map[ad.GUID]bool{}, pls: map[ad.GUID]int64{}},
		bus: &recBus{}, clock: &runClock{now: runNow}, root: t.TempDir()}
	for _, g := range privilegedGroupDNs(testDomainDN) {
		e.dir.AddGroup(g.dn)
	}
	e.dir.AddGroup(scopeDN)
	e.dir.AddGroup(rotateDN)

	var hs [][16]byte
	for i := 0; i < 1000; i++ {
		hs = append(hs, breachedHash(i))
	}
	buildTestStore(t, e.root, "20261203T001500Z", hs, runNow.Add(-90*time.Minute))
	st, err := hashstore.Open(e.root)
	if err != nil {
		t.Fatal(err)
	}
	e.store = st
	t.Cleanup(func() { st.Close() })

	l, err := state.OpenAudit(filepath.Join(t.TempDir(), "audit.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	e.ledger = l
	t.Cleanup(func() { l.Close() })

	e.deps = Deps{
		Dir: e.dir, Repl: e.repl, Store: st, Ledger: l, Bus: e.bus, Dom: testDomain(),
		Window: schedule.Window{Start: "01:00", End: "05:00", Loc: time.UTC},
		Now:    e.clock.Now, RotateGroupDN: rotateDN, ReportDir: t.TempDir(),
		MaxStoreAge: 7 * 24 * time.Hour, ScopeGroupDNs: []string{scopeDN}, AllowTestStore: true,
	}
	return e
}

func guidN(i int) ad.GUID {
	var g ad.GUID
	g[0], g[14], g[15] = 0x01, byte(i>>8), byte(i)
	return g
}

// addUser adds an enabled scope member whose password was set `age` before
// runNow; breached selects its hash.
func (e *env) addUser(breached bool, age time.Duration, mod func(*ad.User)) ad.User {
	i := e.nUsers
	e.nUsers++
	u := ad.User{GUID: guidN(i), SAM: fmt.Sprintf("user%03d", i), DN: fmt.Sprintf("CN=user%03d,OU=Staff,%s", i, testDomainDN),
		Enabled: true, PwdLastSet: FileTime(runNow.Add(-age))}
	if mod != nil {
		mod(&u)
	}
	e.dir.AddUser(u)
	e.dir.AddMember(scopeDN, u.GUID)
	if breached {
		e.repl.hashes[u.GUID] = breachedHash(i)
	} else {
		e.repl.hashes[u.GUID] = cleanHash(i)
	}
	return u
}

// flagged records an open flag at flaggedAt and puts the user in the rotate group.
func (e *env) flagged(u ad.User, flaggedAt time.Time, status string) {
	e.t.Helper()
	if err := e.ledger.Flag(state.Flag{GUID: u.GUID, SAM: u.SAM, FlaggedAt: flaggedAt, OrigPwdLastSet: 1,
		ExpiresAt: flaggedAt.Add(14 * 24 * time.Hour), Status: status}); err != nil {
		e.t.Fatal(err)
	}
	if status == state.StatusFlagged {
		e.dir.AddMember(rotateDN, u.GUID)
	}
}

func (e *env) setMode(m state.Mode, cleanRuns int) {
	e.t.Helper()
	if err := e.ledger.SetMode(m, "test", "test"); err != nil {
		e.t.Fatal(err)
	}
	for i := 0; i < cleanRuns; i++ {
		if _, err := e.ledger.RecordRun(true); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *env) markBacklogDone() {
	e.t.Helper()
	if err := e.ledger.SetBacklogDone(true); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) run(kind RunKind) (Summary, error) {
	e.t.Helper()
	return Run(context.Background(), e.deps, kind)
}

func (e *env) mustRun(kind RunKind) Summary {
	e.t.Helper()
	s, err := e.run(kind)
	if err != nil {
		e.t.Fatalf("Run: %v", err)
	}
	return s
}

func (e *env) members() map[ad.GUID]bool {
	m, err := e.dir.DirectMembers(context.Background(), rotateDN)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[ad.GUID]bool{}
	for _, g := range m {
		out[g] = true
	}
	return out
}

func (e *env) flagOf(g ad.GUID) *state.Flag {
	e.t.Helper()
	f, err := e.ledger.FlagOf(g)
	if err != nil {
		e.t.Fatal(err)
	}
	return f
}

func callIndex(calls []string, prefix string) int {
	for i, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func fromFileTime(ft int64) time.Time {
	return time.Unix(0, (ft-filetimeEpochOffset)*100).UTC()
}

// --- store handling (ruling 1) ---

func assertStoreRefused(t *testing.T, e *env, s Summary, err error, detail string) {
	t.Helper()
	if !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("err = %v, want ErrStoreInvalid", err)
	}
	ev := e.bus.byID(events.EvStoreInvalid)
	if len(ev) != 1 || ev[0].Fields["detail"] != detail {
		t.Fatalf("1300 events = %+v, want detail %q", ev, detail)
	}
	if len(e.dir.Calls) != 0 {
		t.Fatalf("directory writes: %v", e.dir.Calls)
	}
	if s.Flagged != 0 || s.Cleared != 0 || s.Clean {
		t.Fatalf("summary = %+v", s)
	}
	if len(e.repl.calls) != 0 {
		t.Fatalf("replicated %d accounts after a store failure", len(e.repl.calls))
	}
}

func TestRunRefusesShrunkStore(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 3)
	e.addUser(true, 90*24*time.Hour, nil)
	old := e.addUser(false, time.Hour, nil) // flagged, changed, clean: would clear
	e.flagged(old, runNow.Add(-48*time.Hour), state.StatusFlagged)

	prev := e.store.Manifest()
	prev.Count *= 10
	prev.Version = "20261202T001500Z"
	e.deps.PrevManifest = &prev
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "invalid")
	if f := e.flagOf(old.GUID); f == nil || f.Status != state.StatusFlagged {
		t.Fatalf("existing flag changed: %+v", f)
	}
	if !e.members()[old.GUID] {
		t.Fatal("existing flag removed from the rotate group")
	}
	if _, n, _ := e.ledger.Mode(); n != 0 {
		t.Fatalf("clean-run counter %d after a refused store, want 0", n)
	}
}

func TestRunPreviousUnreadable(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.addUser(true, 90*24*time.Hour, nil)
	e.deps.PrevErr = fmt.Errorf("%w: test", hashstore.ErrPreviousUnreadable)
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "previous_unreadable")
}

func TestRunStaleStore(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.addUser(true, 90*24*time.Hour, nil)
	e.clock.now = runNow.Add(8 * 24 * time.Hour)
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "stale")
}

func TestRunStoreRefusedResetsAutoCounter(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeAuto, 5)
	e.clock.now = runNow.Add(8 * 24 * time.Hour)
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "stale")
	if m, n, _ := e.ledger.Mode(); m != state.ModeAuto || n != 0 {
		t.Fatalf("mode %s counter %d, want auto 0", m, n)
	}
}

func TestRunStoreRollback(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.addUser(true, 90*24*time.Hour, nil)
	prev := e.store.Manifest()
	prev.Version = "20261204T001500Z" // newer than current
	prev.Dir = filepath.Join(e.root, "hashes", prev.Version)
	e.deps.PrevManifest = &prev
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "rollback")
}

func TestRunNoStore(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.deps.Store = nil
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "unavailable")
}

func TestStoreBootstrap(t *testing.T) {
	cases := []struct {
		bits      int
		count     uint64
		allowTest bool
		ok        bool
	}{
		{20, 499_999_999, false, false},
		{20, 500_000_000, false, true},
		{20, 1, true, false},
		{4, 1, false, false},
		{16, 600_000_000, false, false},
		{4, 1, true, true},
	}
	for _, c := range cases {
		if got := bootstrapOK(hashstore.Manifest{PrefixBits: c.bits, Count: c.count}, c.allowTest); got != c.ok {
			t.Fatalf("bits=%d count=%d allowTest=%v: got %v", c.bits, c.count, c.allowTest, got)
		}
	}
}

func TestVersionOlder(t *testing.T) {
	cases := []struct {
		a, b  string
		older bool
	}{
		{"20261202T001500Z", "20261203T001500Z", true},
		{"20261203T001500Z", "20261203T001500Z", true}, // not newer
		{"20261203T001500Z-2", "20261203T001500Z", false},
		{"20261203T001500Z-2", "20261203T001500Z-10", true},
		{"20261204T001500Z", "20261203T001500Z-9", false},
	}
	for _, c := range cases {
		if got := notNewer(c.a, c.b); got != c.older {
			t.Fatalf("notNewer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

// --- modes (ruling 6) ---

// Outside enforced mode the only writes are removals (I-5): a complete
// run still clears clean flagged users and closes deleted accounts' flags,
// but never flags, resets or adds anyone.
func TestRunReportOnlyWritesOnlyRemovals(t *testing.T) {
	for _, mode := range []state.Mode{state.ModeReportOnly, state.ModeAuto} {
		e := newEnv(t)
		if mode != state.ModeReportOnly {
			e.setMode(mode, 0)
		}
		b := e.addUser(true, 90*24*time.Hour, nil)
		old := e.addUser(false, time.Hour, nil) // changed since flag, clean
		e.flagged(old, runNow.Add(-48*time.Hour), state.StatusFlagged)
		gone := ad.GUID{0x02, 0x99}
		if err := e.ledger.Flag(state.Flag{GUID: gone, SAM: "gone", FlaggedAt: runNow.Add(-72 * time.Hour), Status: state.StatusFlagged}); err != nil {
			t.Fatal(err)
		}
		// A clean rotate-group member with no ledger row (v1's, side by
		// side) is not touched outside enforced mode.
		v1 := e.addUser(false, time.Hour, nil)
		e.dir.AddMember(rotateDN, v1.GUID)

		s := e.mustRun(Nightly)
		if !e.members()[v1.GUID] {
			t.Fatalf("%s: removed a rotate-group member with no ledger row", mode)
		}
		for _, c := range e.dir.Calls {
			if !strings.HasPrefix(c, "remove:") {
				t.Fatalf("%s: wrote more than removals: %v", mode, e.dir.Calls)
			}
		}
		ev := e.bus.byID(events.EvFlagged)
		if len(ev) != 1 || ev[0].Account != b.SAM || ev[0].Fields["mode"] != "report-only" {
			t.Fatalf("%s: 1100 events = %+v", mode, ev)
		}
		if f := e.flagOf(b.GUID); f != nil || e.members()[b.GUID] {
			t.Fatalf("%s: new breach was flagged: %+v", mode, f)
		}
		if f := e.flagOf(old.GUID); f == nil || f.Status != state.StatusClosed || f.CloseReason != "clean" || e.members()[old.GUID] {
			t.Fatalf("%s: clean flagged user not released: %+v", mode, f)
		}
		if f := e.flagOf(gone); f == nil || f.Status != state.StatusClosed || f.CloseReason != "deleted" {
			t.Fatalf("%s: deleted account's flag not closed: %+v", mode, f)
		}
		var cl []events.Event
		for _, c := range e.bus.byID(events.EvCleared) {
			if c.Account != v1.SAM {
				cl = append(cl, c)
			}
		}
		if len(cl) != 2 {
			t.Fatalf("%s: 1101 events = %+v", mode, cl)
		}
		for _, c := range cl {
			if c.Fields["outcome"] != "applied" {
				t.Fatalf("%s: 1101 without outcome=applied: %+v", mode, c)
			}
		}
		if s.Flagged != 0 || s.Cleared != 1 || s.Breached != 1 || !s.Clean {
			t.Fatalf("%s: summary = %+v", mode, s)
		}
	}
}

func TestRunReportOnlyPartialNoClears(t *testing.T) {
	e := newEnv(t)
	bad := e.addUser(false, 90*24*time.Hour, nil)
	e.repl.fail[bad.GUID] = true
	old := e.addUser(false, time.Hour, nil)
	e.flagged(old, runNow.Add(-48*time.Hour), state.StatusFlagged)
	s := e.mustRun(Nightly)
	if !s.Partial || len(e.dir.Calls) != 0 {
		t.Fatalf("partial report-only run wrote: %v (%+v)", e.dir.Calls, s)
	}
	if f := e.flagOf(old.GUID); f == nil || f.Status != state.StatusFlagged || !e.members()[old.GUID] {
		t.Fatalf("partial report-only run cleared: %+v", f)
	}
}

func TestRunAutoSwitch(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeAuto, 0)
	e.addUser(true, 90*24*time.Hour, nil)
	for i := 1; i <= 7; i++ {
		e.clock.now = runNow.Add(time.Duration(i-1) * 24 * time.Hour) // store stays under 7d old
		s := e.mustRun(Nightly)
		if !s.Clean {
			t.Fatalf("run %d not clean: %+v", i, s)
		}
		m, _, _ := e.ledger.Mode()
		if i < 7 && m != state.ModeAuto {
			t.Fatalf("run %d: mode %s", i, m)
		}
		if i == 7 && m != state.ModeEnforced {
			t.Fatalf("after 7 clean runs mode = %s", m)
		}
	}
	if len(e.dir.Calls) != 0 {
		t.Fatalf("auto (pre-switch) wrote: %v", e.dir.Calls)
	}
	ev := e.bus.byID(events.EvEnforceMode)
	if len(ev) != 1 || ev[0].Fields["from"] != "auto" || ev[0].Fields["to"] != "enforced" {
		t.Fatalf("1910 = %+v", ev)
	}
}

func TestRunAutoUncleanResets(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeAuto, 6)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.repl.fail[u.GUID] = true
	s := e.mustRun(Nightly)
	if s.Clean || !s.Partial {
		t.Fatalf("summary = %+v", s)
	}
	if m, n, _ := e.ledger.Mode(); m != state.ModeAuto || n != 0 {
		t.Fatalf("mode %s n=%d, want auto 0", m, n)
	}
}

// --- enforcement order (ruling 5) ---

func TestRunEnforcedFlagWritesResetThenGroup(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)

	before := time.Now()
	s := e.mustRun(Nightly)
	pw := callIndex(e.dir.Calls, "pwdlastset")
	add := callIndex(e.dir.Calls, "add:")
	if pw < 0 || add < 0 || pw > add {
		t.Fatalf("calls %v: want pwdlastset then add", e.dir.Calls)
	}
	f := e.flagOf(u.GUID)
	if f == nil || f.Status != state.StatusFlagged {
		t.Fatalf("flag = %+v", f)
	}
	if f.OrigPwdLastSet != u.PwdLastSet {
		t.Fatalf("OrigPwdLastSet = %d, want %d", f.OrigPwdLastSet, u.PwdLastSet)
	}
	dcUser, _ := e.dir.ReadUser(context.Background(), u.GUID)
	if want := fromFileTime(dcUser.PwdLastSet); !f.FlaggedAt.Equal(want) {
		t.Fatalf("FlaggedAt = %v, want DC pwdLastSet %v", f.FlaggedAt, want)
	}
	if f.FlaggedAt.Before(before.Add(-time.Second)) || f.FlaggedAt.Equal(runNow) {
		t.Fatalf("FlaggedAt %v came from the host clock, not the DC", f.FlaggedAt)
	}
	if !f.ExpiresAt.Equal(f.FlaggedAt.Add(14 * 24 * time.Hour)) {
		t.Fatalf("ExpiresAt = %v, want FlaggedAt+14d", f.ExpiresAt)
	}
	if !e.members()[u.GUID] {
		t.Fatal("not in rotate group")
	}
	ev := e.bus.byID(events.EvFlagged)
	if len(ev) != 1 || ev[0].Fields["mode"] != "enforced" || ev[0].Fields["objectGUID"] == "" {
		t.Fatalf("1100 = %+v", ev)
	}
	if s.Flagged != 1 {
		t.Fatalf("summary = %+v", s)
	}

	// The next run must not see the tool's own -1 write as a user change.
	e.clock.now = runNow.Add(24 * time.Hour)
	e.bus = &recBus{}
	e.deps.Bus = e.bus
	e.mustRun(Nightly)
	if n := len(e.bus.byID(events.EvRepeatOffence)); n != 0 {
		t.Fatalf("own reset counted as a repeat offence (%d events)", n)
	}
}

func TestRunResetDeniedSkipsGroup(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.dir.DenyPwdLastSet(u.GUID)
	e.mustRun(Nightly)
	if callIndex(e.dir.Calls, "add:") >= 0 || e.members()[u.GUID] {
		t.Fatalf("group add after a denied reset: %v", e.dir.Calls)
	}
	if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusEnforceFailed {
		t.Fatalf("flag = %+v, want enforce_failed", f)
	}
	ev := e.bus.byID(events.EvEnforceFailed)
	if len(ev) != 1 || ev[0].Severity != 7 {
		t.Fatalf("1107 = %+v", ev)
	}
	if n := len(e.bus.byID(events.EvFlagged)); n != 0 {
		t.Fatalf("%d 1100 events for an unenforced account", n)
	}
}

func TestRunEnforceRetrySucceeds(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.flagged(u, runNow.Add(-24*time.Hour), state.StatusEnforceFailed)
	e.mustRun(Nightly)
	if pw, add := callIndex(e.dir.Calls, "pwdlastset"), callIndex(e.dir.Calls, "add:"); pw < 0 || add < pw {
		t.Fatalf("calls %v", e.dir.Calls)
	}
	f := e.flagOf(u.GUID)
	dcUser, _ := e.dir.ReadUser(context.Background(), u.GUID)
	if f == nil || f.Status != state.StatusFlagged || !f.FlaggedAt.Equal(fromFileTime(dcUser.PwdLastSet)) || f.OrigPwdLastSet != 1 {
		t.Fatalf("flag after retry = %+v", f)
	}
}

func TestRunPwdLastSetZeroNoReset(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 0, func(u *ad.User) { u.PwdLastSet = 0 })
	e.mustRun(Nightly)
	if callIndex(e.dir.Calls, "pwdlastset") >= 0 {
		t.Fatalf("-1 written over pwdLastSet=0: %v", e.dir.Calls)
	}
	if !e.members()[u.GUID] {
		t.Fatal("not added to the rotate group")
	}
	if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusFlagged || f.OrigPwdLastSet != 0 {
		t.Fatalf("flag = %+v", f)
	}
}

func TestRunPrivilegedNoGrace(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.dir.AddMember("CN=Domain Admins,CN=Users,"+testDomainDN, u.GUID)
	e.mustRun(Nightly)
	exp, add := callIndex(e.dir.Calls, "expirepwd"), callIndex(e.dir.Calls, "add:")
	if callIndex(e.dir.Calls, "pwdlastset") >= 0 || exp < 0 || add < exp || !e.members()[u.GUID] {
		t.Fatalf("privileged: calls %v, want pwdLastSet=0 then group add", e.dir.Calls)
	}
	if dc, _ := e.dir.ReadUser(context.Background(), u.GUID); dc.PwdLastSet != 0 {
		t.Fatalf("pwdLastSet = %d, want 0 (expired now)", dc.PwdLastSet)
	}
	f := e.flagOf(u.GUID)
	if f == nil || f.Status != state.StatusFlagged || f.OrigPwdLastSet != u.PwdLastSet || !f.ExpiresAt.Equal(runNow) {
		t.Fatalf("flag = %+v", f)
	}
	ev := e.bus.byID(events.EvPrivilegedFlag)
	if len(ev) != 1 || ev[0].Severity != 9 || ev[0].Fields["expires_at"] != runNow.Format(time.RFC3339) {
		t.Fatalf("1102 = %+v", ev)
	}

	// The admin changes the password to a clean one: the next run clears it.
	changed := u
	changed.PwdLastSet = FileTime(runNow.Add(12 * time.Hour))
	e.dir.AddUser(changed)
	e.repl.hashes[u.GUID] = cleanHash(0)
	e.clock.now = runNow.Add(24 * time.Hour)
	s := e.mustRun(Nightly)
	if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusClosed || e.members()[u.GUID] || s.Cleared != 1 {
		t.Fatalf("changed privileged password not cleared: %+v %+v", f, s)
	}
}

func TestRunPrivilegedRetryKeepsOriginal(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.dir.AddMember("CN=Domain Admins,CN=Users,"+testDomainDN, u.GUID)
	e.flagged(u, runNow.Add(-24*time.Hour), state.StatusEnforceFailed) // OrigPwdLastSet 1
	e.mustRun(Nightly)
	if callIndex(e.dir.Calls, "expirepwd") < 0 || !e.members()[u.GUID] {
		t.Fatalf("retry: calls %v", e.dir.Calls)
	}
	f := e.flagOf(u.GUID)
	if f == nil || f.Status != state.StatusFlagged || f.OrigPwdLastSet != 1 || !f.ExpiresAt.Equal(runNow) {
		t.Fatalf("flag after retry = %+v", f)
	}
}

// A denied pwdLastSet = 0 write falls back to the group add with the true
// expiry (fix round 1): the account is still enforced, and 1102 says the
// expiry was not forced. The next enforced run tries the write again.
func TestRunPrivilegedExpireDeniedFallsBackToGroup(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 3*24*time.Hour, nil) // set 3 days ago: AD expires it in 11
	e.dir.AddMember("CN=Domain Admins,CN=Users,"+testDomainDN, u.GUID)
	e.dir.DenyPwdLastSet(u.GUID)
	e.mustRun(Nightly)
	if !e.members()[u.GUID] {
		t.Fatalf("not added to the rotate group: %v", e.dir.Calls)
	}
	want := runNow.Add(11 * 24 * time.Hour)
	f := e.flagOf(u.GUID)
	if f == nil || f.Status != state.StatusFlagged || !f.GroupOnly || !f.ExpiresAt.Equal(want) || f.OrigPwdLastSet != u.PwdLastSet {
		t.Fatalf("flag = %+v, want flagged group_only expiring %v", f, want)
	}
	ev := e.bus.byID(events.EvPrivilegedFlag)
	if len(ev) != 1 || ev[0].Severity != 9 || ev[0].Fields["outcome"] != "group_only" ||
		ev[0].Fields["detail"] != "expire_denied" || ev[0].Fields["expires_at"] != want.Format(time.RFC3339) {
		t.Fatalf("1102 = %+v", ev)
	}
	if n := len(e.bus.byID(events.EvEnforceFailed)); n != 0 {
		t.Fatalf("%d 1107 events for an account that was enforced", n)
	}

	// The right is granted later: the next nightly forces the expiry.
	e.dir.AllowPwdLastSet(u.GUID)
	e.dir.Calls = nil
	e.bus = &recBus{}
	e.deps.Bus = e.bus
	e.clock.now = runNow.Add(24 * time.Hour)
	e.mustRun(Nightly)
	if callIndex(e.dir.Calls, "expirepwd") < 0 {
		t.Fatalf("forced expiry not retried: %v", e.dir.Calls)
	}
	f = e.flagOf(u.GUID)
	if f == nil || f.Status != state.StatusFlagged || f.GroupOnly || !f.ExpiresAt.Equal(e.clock.now) || f.OrigPwdLastSet != u.PwdLastSet {
		t.Fatalf("flag after the retry = %+v", f)
	}
	if ev := e.bus.byID(events.EvPrivilegedFlag); len(ev) != 1 || ev[0].Fields["outcome"] == "group_only" {
		t.Fatalf("1102 after the retry = %+v", ev)
	}

	// Forced now: later runs write nothing more.
	e.dir.Calls = nil
	e.clock.now = runNow.Add(48 * time.Hour)
	e.mustRun(Nightly)
	if len(e.dir.Calls) != 0 {
		t.Fatalf("writes after a forced expiry: %v", e.dir.Calls)
	}
}

// A denied write on an old password: AD expires it at the group add, so
// the true expiry is now, not a date in the past.
func TestRunPrivilegedExpireDeniedOldPassword(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.dir.AddMember("CN=Domain Admins,CN=Users,"+testDomainDN, u.GUID)
	e.dir.DenyPwdLastSet(u.GUID)
	e.mustRun(Nightly)
	if f := e.flagOf(u.GUID); f == nil || !f.GroupOnly || !f.ExpiresAt.Equal(runNow) {
		t.Fatalf("flag = %+v", f)
	}
}

// Denied expiry and a failed group add: enforce_failed, 1107 at 9.
func TestRunPrivilegedExpireDeniedGroupAddFails(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.dir.AddMember("CN=Domain Admins,CN=Users,"+testDomainDN, u.GUID)
	e.dir.DenyPwdLastSet(u.GUID)
	e.deps.Dir = &failAddDir{Fake: e.dir}
	e.mustRun(Nightly)
	if e.members()[u.GUID] {
		t.Fatal("added to the rotate group")
	}
	if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusEnforceFailed || f.OrigPwdLastSet != u.PwdLastSet {
		t.Fatalf("flag = %+v, want enforce_failed", f)
	}
	ev := e.bus.byID(events.EvEnforceFailed)
	if len(ev) != 1 || ev[0].Fields["reason"] != "group_add_failed" || ev[0].Severity != 9 {
		t.Fatalf("1107 = %+v", ev)
	}
	if n := len(e.bus.byID(events.EvPrivilegedFlag)); n != 0 {
		t.Fatalf("%d 1102 events for an unenforced account", n)
	}
}

// A network error on the expiry write keeps the enforce_failed path.
func TestRunPrivilegedExpireErrorEnforceFailed(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.dir.AddMember("CN=Domain Admins,CN=Users,"+testDomainDN, u.GUID)
	e.deps.Dir = &staleDir{Fake: e.dir, stale: true}
	e.mustRun(Nightly)
	if e.members()[u.GUID] {
		t.Fatal("added to the rotate group after a failed write")
	}
	if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusEnforceFailed {
		t.Fatalf("flag = %+v, want enforce_failed", f)
	}
	ev := e.bus.byID(events.EvEnforceFailed)
	if len(ev) != 1 || ev[0].Fields["reason"] != "expire_failed" || ev[0].Severity != 9 {
		t.Fatalf("1107 = %+v", ev)
	}
}

// failAddDir fails every group add.
type failAddDir struct{ *ad.Fake }

func (d *failAddDir) AddMembers(context.Context, string, []ad.GUID) error {
	return errors.New("injected add failure")
}

func TestRunDeletedLedgerAccountClosed(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	gone := ad.GUID{0x02, 0x99}
	if err := e.ledger.Flag(state.Flag{GUID: gone, SAM: "gone", FlaggedAt: runNow.Add(-72 * time.Hour), OrigPwdLastSet: 5, Status: state.StatusFlagged}); err != nil {
		t.Fatal(err)
	}
	e.mustRun(Nightly)
	f := e.flagOf(gone)
	if f == nil || f.Status != state.StatusClosed || f.CloseReason != "deleted" {
		t.Fatalf("flag = %+v", f)
	}
	if callIndex(e.dir.Calls, "remove:") < 0 {
		t.Fatalf("no group removal: %v", e.dir.Calls)
	}
	ev := e.bus.byID(events.EvCleared)
	if len(ev) != 1 || ev[0].Fields["reason"] != "deleted" {
		t.Fatalf("1101 = %+v", ev)
	}
}

func TestRunLedgerOutOfScopeStillAudited(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	// A flagged account outside the scope group that changed to a clean password.
	u := ad.User{GUID: ad.GUID{0x03, 1}, SAM: "moved", DN: "CN=moved,OU=Elsewhere," + testDomainDN, Enabled: true,
		PwdLastSet: FileTime(runNow.Add(-time.Hour))}
	e.dir.AddUser(u)
	e.repl.hashes[u.GUID] = cleanHash(500)
	e.flagged(u, runNow.Add(-48*time.Hour), state.StatusFlagged)
	s := e.mustRun(Nightly)
	if f := e.flagOf(u.GUID); f.Status != state.StatusClosed || e.members()[u.GUID] || s.Cleared != 1 {
		t.Fatalf("out-of-scope ledger account not cleared: %+v %+v", f, s)
	}
}

// --- partial runs (rulings 4, 7) ---

func TestRunPartialNeverClears(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	bad := e.addUser(false, 90*24*time.Hour, nil)
	e.repl.fail[bad.GUID] = true
	old := e.addUser(false, time.Hour, nil)
	e.flagged(old, runNow.Add(-48*time.Hour), state.StatusFlagged)
	nw := e.addUser(true, 90*24*time.Hour, nil)

	s := e.mustRun(Nightly)
	if !s.Partial || s.Clean || s.Errors == 0 {
		t.Fatalf("summary = %+v", s)
	}
	if f := e.flagOf(old.GUID); f.Status != state.StatusFlagged || !e.members()[old.GUID] {
		t.Fatalf("partial run cleared: %+v", f)
	}
	if callIndex(e.dir.Calls, "remove:") >= 0 {
		t.Fatalf("partial run removed members: %v", e.dir.Calls)
	}
	if f := e.flagOf(nw.GUID); f == nil || f.Status != state.StatusFlagged {
		t.Fatalf("partial run must still add new flags: %+v", f)
	}
}

func TestRunOverrunWindowIsPartial(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	for i := 0; i < 5; i++ {
		e.addUser(false, 90*24*time.Hour, nil)
	}
	old := e.addUser(false, time.Hour, nil)
	e.flagged(old, runNow.Add(-48*time.Hour), state.StatusFlagged)
	e.clock.after = 4
	e.clock.then = time.Date(2026, 12, 3, 5, 30, 0, 0, time.UTC)

	s := e.mustRun(Nightly)
	if !s.Partial || s.Clean {
		t.Fatalf("summary = %+v", s)
	}
	if s.Scanned >= 6 {
		t.Fatalf("scanned %d accounts after the window closed", s.Scanned)
	}
	if f := e.flagOf(old.GUID); f.Status != state.StatusFlagged {
		t.Fatalf("overrun run cleared: %+v", f)
	}
}

// --- backlog and breaker (ruling 6) ---

func TestRunBacklogWaves(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 0) // just switched: this is the backlog run
	var us []ad.User
	for i := 0; i < 250; i++ {
		// distinct ages; user i is older for larger i
		us = append(us, e.addUser(true, time.Duration(100+i)*24*time.Hour, nil))
	}
	oldestFirst := append([]ad.User(nil), us...)
	sort.Slice(oldestFirst, func(i, j int) bool { return oldestFirst[i].PwdLastSet < oldestFirst[j].PwdLastSet })

	s := e.mustRun(Nightly)
	if s.Flagged != 100 || s.Queued != 150 || s.BreakerTripped {
		t.Fatalf("run 1 summary = %+v", s)
	}
	for i, u := range oldestFirst {
		f := e.flagOf(u.GUID)
		if (i < 100) != (f != nil && f.Status == state.StatusFlagged) {
			t.Fatalf("run 1: account %d (age rank %d) flag = %+v", i, i, f)
		}
	}

	e.clock.now = runNow.Add(24 * time.Hour)
	s = e.mustRun(Nightly)
	if s.Flagged != 100 || s.Queued != 50 || s.BreakerTripped {
		t.Fatalf("run 2 summary = %+v", s)
	}
	for i, u := range oldestFirst {
		f := e.flagOf(u.GUID)
		if (i < 200) != (f != nil && f.Status == state.StatusFlagged) {
			t.Fatalf("run 2: account rank %d flag = %+v", i, f)
		}
	}
}

func TestRunBreaker(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 2)
	e.markBacklogDone() // not the backlog run
	var news []ad.User
	for i := 0; i < 201; i++ {
		news = append(news, e.addUser(true, 90*24*time.Hour, nil))
	}
	old := e.addUser(false, time.Hour, nil)
	e.flagged(old, runNow.Add(-48*time.Hour), state.StatusFlagged)

	s := e.mustRun(Nightly)
	if !s.BreakerTripped || s.Clean || s.Flagged != 0 {
		t.Fatalf("summary = %+v", s)
	}
	ev := e.bus.byID(events.EvCircuitBreaker)
	if len(ev) != 1 || ev[0].Fields["new_flags"] != "201" || ev[0].Fields["limit"] != "200" {
		t.Fatalf("1200 = %+v", ev)
	}
	if callIndex(e.dir.Calls, "pwdlastset") >= 0 || callIndex(e.dir.Calls, "add:") >= 0 {
		t.Fatalf("breaker enforced new flags: %v", e.dir.Calls)
	}
	for _, u := range news {
		if f := e.flagOf(u.GUID); f != nil {
			t.Fatalf("ledger row for suppressed flag: %+v", f)
		}
	}
	if f := e.flagOf(old.GUID); f.Status != state.StatusClosed || e.members()[old.GUID] || s.Cleared != 1 {
		t.Fatalf("breaker run did not clear: %+v", f)
	}
	for _, x := range e.bus.byID(events.EvFlagged) {
		if x.Fields["mode"] != "report-only" {
			t.Fatalf("suppressed flag event without mode=report-only: %+v", x)
		}
	}
}

// --- recheck (ruling 8) ---

func TestRecheckOnlyChangedFlags(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	changed := e.addUser(false, time.Hour, nil)
	e.flagged(changed, runNow.Add(-48*time.Hour), state.StatusFlagged)
	same := e.addUser(true, 72*time.Hour, nil)
	e.flagged(same, runNow.Add(-48*time.Hour), state.StatusFlagged)
	other := e.addUser(true, 90*24*time.Hour, nil)

	s := e.mustRun(Recheck)
	if len(e.repl.calls) != 1 || e.repl.calls[0] != changed.GUID {
		t.Fatalf("recheck replicated %v, want only the changed flag", e.repl.calls)
	}
	if f := e.flagOf(changed.GUID); f.Status != state.StatusClosed || s.Cleared != 1 {
		t.Fatalf("changed flag not cleared: %+v", f)
	}
	if f := e.flagOf(same.GUID); f.Status != state.StatusFlagged {
		t.Fatalf("unchanged flag touched: %+v", f)
	}
	if f := e.flagOf(other.GUID); f != nil {
		t.Fatalf("recheck flagged a new account: %+v", f)
	}
	if _, n, _ := e.ledger.Mode(); n != 1 {
		t.Fatalf("recheck fed the clean-run counter: %d", n)
	}
}

func TestRecheckRespectsWindow(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	changed := e.addUser(false, time.Hour, nil)
	e.flagged(changed, runNow.Add(-48*time.Hour), state.StatusFlagged)
	e.clock.now = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	s := e.mustRun(Recheck)
	if len(e.repl.calls) != 0 || !s.Partial {
		t.Fatalf("recheck outside window: %v %+v", e.repl.calls, s)
	}
	if f := e.flagOf(changed.GUID); f.Status != state.StatusFlagged {
		t.Fatalf("flag changed outside window: %+v", f)
	}
}

// --- report (ruling 9) ---

var hexRun32 = regexp.MustCompile(`[0-9a-fA-F]{32,}`)

func TestReportHasNoHashes(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	for i := 0; i < 5; i++ {
		e.addUser(i%2 == 0, 90*24*time.Hour, nil)
	}
	e.mustRun(Nightly)
	files, err := filepath.Glob(filepath.Join(e.deps.ReportDir, "*.jsonl"))
	if err != nil || len(files) != 1 {
		t.Fatalf("reports: %v %v", files, err)
	}
	id := strings.TrimSuffix(filepath.Base(files[0]), ".jsonl")
	if hexRun32.MatchString(id) {
		t.Fatalf("run_id %q looks like a hash", id)
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	lines, summaries := 0, 0
	for sc.Scan() {
		lines++
		if hexRun32.Match(sc.Bytes()) {
			t.Fatalf("report line has a 32-hex run: %s", sc.Text())
		}
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("bad JSON line %q: %v", sc.Text(), err)
		}
		if m["type"] == "summary" {
			summaries++
		}
	}
	if lines != 6 || summaries != 1 {
		t.Fatalf("lines=%d summaries=%d, want 5 accounts + 1 summary", lines, summaries)
	}
	for _, ev := range e.bus.ev {
		for k, v := range ev.Fields {
			if k != "objectGUID" && hexRun32.MatchString(v) {
				t.Fatalf("event %d field %s = %q", ev.ID, k, v)
			}
		}
	}
	if n := len(e.bus.byID(events.EvJobEnd)); n != 1 {
		t.Fatalf("%d 1001 events", n)
	}
}

func TestRunPartialDefersExceptedClear(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	bad := e.addUser(false, 90*24*time.Hour, nil)
	e.repl.fail[bad.GUID] = true
	ex := e.addUser(true, 90*24*time.Hour, nil)
	e.flagged(ex, runNow.Add(-48*time.Hour), state.StatusFlagged)
	if err := e.ledger.AddException(state.Exception{GUID: ex.GUID, Owner: "o", Reason: "r",
		Created: runNow.Add(-time.Hour), Expires: runNow.Add(30 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := e.mustRun(Nightly)
	if !s.Partial || s.Cleared != 0 || callIndex(e.dir.Calls, "remove:") >= 0 {
		t.Fatalf("partial run cleared an excepted flag: %+v %v", s, e.dir.Calls)
	}
	if f := e.flagOf(ex.GUID); f.Status != state.StatusFlagged {
		t.Fatalf("flag = %+v", f)
	}
	// A complete run clears it.
	delete(e.repl.fail, bad.GUID)
	s = e.mustRun(Nightly)
	if f := e.flagOf(ex.GUID); f.Status != state.StatusClosed || f.CloseReason != "excepted" || s.Cleared != 1 {
		t.Fatalf("complete run: flag = %+v, summary %+v", f, s)
	}
}

// --- fix round 1 ---

// repeatEnv has one flagged account whose user changed the password after
// the flag (still breached).
func repeatEnv(t *testing.T) (*env, ad.User) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	u := e.addUser(true, time.Hour, nil) // pwdLastSet = runNow-1h
	e.flagged(u, runNow.Add(-48*time.Hour), state.StatusFlagged)
	return e, u
}

func assertOneRepeat(t *testing.T, e *env, u ad.User) {
	t.Helper()
	if n := len(e.bus.byID(events.EvRepeatOffence)); n != 1 {
		t.Fatalf("%d 1106 events, want 1", n)
	}
	f := e.flagOf(u.GUID)
	want := fromFileTime(u.PwdLastSet)
	if f.Offences != 1 || !f.FlaggedAt.Equal(want) || !f.ExpiresAt.Equal(want.Add(14*24*time.Hour)) || f.OrigPwdLastSet != 1 {
		t.Fatalf("flag after repeat = %+v", f)
	}
}

func TestRunRepeatCountedOnceAcrossNightlies(t *testing.T) {
	e, u := repeatEnv(t)
	e.mustRun(Nightly)
	e.clock.now = runNow.Add(24 * time.Hour)
	e.mustRun(Nightly)
	assertOneRepeat(t, e, u)
}

func TestRunRepeatCountedOnceNightlyThenRecheck(t *testing.T) {
	e, u := repeatEnv(t)
	e.mustRun(Nightly)
	e.clock.now = runNow.Add(30 * time.Minute)
	e.mustRun(Recheck)
	assertOneRepeat(t, e, u)
	if len(e.repl.calls) != 1 {
		t.Fatalf("recheck replicated the rebased flag again: %d calls", len(e.repl.calls))
	}
}

func TestRunAutoStableBacklogSwitches(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeAuto, 0)
	e.deps.Dom.Enforcement.MaxNewPerRun = 2
	for i := 0; i < 10; i++ { // backlog of 10, well over the limit, but stable
		e.addUser(true, 90*24*time.Hour, nil)
	}
	for i := 1; i <= 7; i++ {
		e.clock.now = runNow.Add(time.Duration(i-1) * 24 * time.Hour)
		if s := e.mustRun(Nightly); !s.Clean || s.BreakerTripped {
			t.Fatalf("run %d: %+v", i, s)
		}
	}
	if m, _, _ := e.ledger.Mode(); m != state.ModeEnforced {
		t.Fatalf("stable backlog did not switch: mode %s", m)
	}
	if n := len(e.bus.byID(events.EvCircuitBreaker)); n != 0 {
		t.Fatalf("%d 1200 events", n)
	}
}

func TestRunAutoHypotheticalBreaker(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeAuto, 0)
	e.deps.Dom.Enforcement.MaxNewPerRun = 2
	e.addUser(true, 90*24*time.Hour, nil)
	if s := e.mustRun(Nightly); !s.Clean { // first run: stores 1, never trips
		t.Fatalf("first run: %+v", s)
	}
	if n, ok, _ := e.ledger.LastBreachedCount(); !ok || n != 1 {
		t.Fatalf("stored count %d %v", n, ok)
	}
	for i := 0; i < 3; i++ { // +3 > limit 2
		e.addUser(true, 90*24*time.Hour, nil)
	}
	e.clock.now = runNow.Add(24 * time.Hour)
	s := e.mustRun(Nightly)
	if s.Clean || !s.BreakerTripped {
		t.Fatalf("summary = %+v", s)
	}
	ev := e.bus.byID(events.EvCircuitBreaker)
	if len(ev) != 1 || ev[0].Fields["mode"] != "report-only" || ev[0].Fields["new_flags"] != "3" {
		t.Fatalf("1200 = %+v", ev)
	}
	if m, n, _ := e.ledger.Mode(); m != state.ModeAuto || n != 0 {
		t.Fatalf("mode %s counter %d, want auto 0", m, n)
	}
	if len(e.dir.Calls) != 0 {
		t.Fatalf("writes: %v", e.dir.Calls)
	}
}

func TestRunPartialKeepsBreachedCount(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeAuto, 0)
	e.addUser(true, 90*24*time.Hour, nil)
	e.mustRun(Nightly)
	e.addUser(true, 90*24*time.Hour, nil)
	bad := e.addUser(false, 90*24*time.Hour, nil)
	e.repl.fail[bad.GUID] = true
	e.mustRun(Nightly)
	if n, _, _ := e.ledger.LastBreachedCount(); n != 1 {
		t.Fatalf("partial run updated the stored count to %d", n)
	}
}

// (a) backlog_done marks the backlog run; clean_runs means clean runs again.
func TestRunBacklogDone(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 0)
	bad := e.addUser(true, 90*24*time.Hour, nil)
	e.repl.fail[bad.GUID] = true
	e.mustRun(Nightly) // partial backlog run: the backlog is still one-shot
	if done, _ := e.ledger.BacklogDone(); !done {
		t.Fatal("partial backlog run did not mark the backlog done")
	}
	delete(e.repl.fail, bad.GUID)
	if s := e.mustRun(Nightly); !s.Clean {
		t.Fatalf("summary = %+v", s)
	}
	if _, n, _ := e.ledger.Mode(); n != 1 {
		t.Fatalf("clean_runs = %d, want 1", n)
	}
	// Pausing and resuming enforcement is not a new backlog run.
	e.setMode(state.ModeReportOnly, 0)
	e.setMode(state.ModeEnforced, 0)
	e.deps.Dom.Enforcement.MaxNewPerRun = 1
	e.addUser(true, 90*24*time.Hour, nil)
	e.addUser(true, 90*24*time.Hour, nil)
	s := e.mustRun(Nightly)
	if !s.BreakerTripped || s.Flagged != 0 || s.Clean {
		t.Fatalf("resumed enforcement treated as a backlog run: %+v", s)
	}
	if _, n, _ := e.ledger.Mode(); n != 0 {
		t.Fatalf("clean_runs = %d after an unclean run, want 0", n)
	}
}

// (b) without AllowTestStore a narrow store with no previous is refused.
func TestRunTestStoreNeedsOptIn(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.addUser(true, 90*24*time.Hour, nil)
	e.deps.AllowTestStore = false
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "no_baseline")
}

// (c) privileged accounts skip the waves but count towards the breaker.
func TestRunPrivilegedBypassesWaves(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 0)
	e.deps.Dom.Enforcement.Backlog.PerDay = 1
	e.deps.Dom.Enforcement.MaxNewPerRun = 0 // the backlog run is breaker-exempt, privileged included
	old := e.addUser(true, 400*24*time.Hour, nil)
	e.addUser(true, 300*24*time.Hour, nil)
	p := e.addUser(true, 10*24*time.Hour, nil) // youngest password
	e.dir.AddMember("CN=Domain Admins,CN=Users,"+testDomainDN, p.GUID)
	s := e.mustRun(Nightly)
	if s.Flagged != 2 || s.Queued != 1 {
		t.Fatalf("summary = %+v", s)
	}
	for _, g := range []ad.GUID{old.GUID, p.GUID} {
		if f := e.flagOf(g); f == nil || f.Status != state.StatusFlagged {
			t.Fatalf("not flagged: %x %+v", g, f)
		}
	}
}

func TestRunPrivilegedCountsTowardBreaker(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	e.deps.Dom.Enforcement.MaxNewPerRun = 1
	e.addUser(true, 90*24*time.Hour, nil)
	p := e.addUser(true, 90*24*time.Hour, nil)
	e.dir.AddMember("CN=Domain Admins,CN=Users,"+testDomainDN, p.GUID)
	s := e.mustRun(Nightly)
	if !s.BreakerTripped || s.Flagged != 0 || len(e.dir.Calls) != 0 {
		t.Fatalf("summary = %+v calls %v", s, e.dir.Calls)
	}
}

// (h1) a manifest finished in the future is refused.
func TestRunFutureStore(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.addUser(true, 90*24*time.Hour, nil)
	e.clock.now = runNow.Add(-90*time.Minute - 6*time.Minute) // store finished 6 min "later"
	e.deps.Window = schedule.Window{Start: "00:00", End: "23:59", Loc: time.UTC}
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "future")
}

func TestRunNearFutureStoreAccepted(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.clock.now = runNow.Add(-90*time.Minute - 4*time.Minute)
	if _, err := e.run(Nightly); err != nil {
		t.Fatalf("4 min skew refused: %v", err)
	}
}

// (h2) a deleted ledger account is closed only on a complete run.
func TestRunPartialDefersDeletedClose(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	bad := e.addUser(false, 90*24*time.Hour, nil)
	e.repl.fail[bad.GUID] = true
	gone := ad.GUID{0x02, 0x99}
	if err := e.ledger.Flag(state.Flag{GUID: gone, SAM: "gone", FlaggedAt: runNow.Add(-72 * time.Hour), Status: state.StatusFlagged}); err != nil {
		t.Fatal(err)
	}
	if s := e.mustRun(Nightly); !s.Partial {
		t.Fatalf("summary = %+v", s)
	}
	if f := e.flagOf(gone); f.Status != state.StatusFlagged || callIndex(e.dir.Calls, "remove:") >= 0 {
		t.Fatalf("partial run closed a deleted account: %+v %v", f, e.dir.Calls)
	}
	delete(e.repl.fail, bad.GUID)
	e.mustRun(Nightly)
	if f := e.flagOf(gone); f.Status != state.StatusClosed || f.CloseReason != "deleted" {
		t.Fatalf("complete run: %+v", f)
	}
}

// (h3) an unresolvable privileged group makes the run partial.
// newEnvNoBackupOperators is newEnv with the Backup Operators group missing,
// so every privileged lookup fails.
func newEnvNoBackupOperators(t *testing.T) *env {
	e := newEnv(t)
	e.dir = ad.NewFake()
	for _, g := range privilegedGroupDNs(testDomainDN) {
		if !strings.Contains(g.dn, "Backup Operators") {
			e.dir.AddGroup(g.dn)
		}
	}
	e.dir.AddGroup(scopeDN)
	e.dir.AddGroup(rotateDN)
	e.deps.Dir = e.dir
	return e
}

// A privileged group moved out of CN=Users is still found by its RID, so its
// members stay privileged and the lookup does not fail.
func TestRunPrivilegedGroupMovedIsFound(t *testing.T) {
	e := newEnv(t)
	e.dir = ad.NewFake()
	for _, g := range privilegedGroupDNs(testDomainDN) {
		if g.rid == 512 && !g.builtin {
			e.dir.AddGroupRID("CN=Domain Admins,OU=Tier0,"+testDomainDN, false, 512)
			continue
		}
		e.dir.AddGroup(g.dn)
	}
	e.dir.AddGroup(scopeDN)
	e.dir.AddGroup(rotateDN)
	e.deps.Dir = e.dir
	e.setMode(state.ModeEnforced, 1)
	s := e.mustRun(Nightly)
	if s.Partial || s.Errors != 0 {
		t.Fatalf("a moved group must not fail the lookup: %+v", s)
	}
}

// A mandatory privileged group that does not exist is a failed lookup (1303
// and a partial run), not "no members": here the group was deleted.
func TestRunPrivilegedGroupMissingIsFailedLookup(t *testing.T) {
	e := newEnvNoBackupOperators(t)
	e.setMode(state.ModeEnforced, 1)
	s := e.mustRun(Nightly)
	if !s.Partial || s.Errors == 0 {
		t.Fatalf("summary = %+v", s)
	}
}

// laxDir mimics real LDAP: an in-chain search for a DN that does not exist
// returns no entries instead of an error. Embedding the interface hides the
// SID lookup, so the DN fallback must verify the group itself.
type laxDir struct{ ad.Directory }

func (l laxDir) InChainUsers(ctx context.Context, dn string) ([]ad.User, error) {
	us, err := l.Directory.InChainUsers(ctx, dn)
	if errors.Is(err, ad.ErrNotFound) {
		return nil, nil
	}
	return us, err
}

func TestRunPrivilegedGroupMissingNotNoMembers(t *testing.T) {
	e := newEnvNoBackupOperators(t)
	e.deps.Dir = laxDir{e.dir}
	e.setMode(state.ModeEnforced, 1)
	s := e.mustRun(Nightly)
	if !s.Partial || s.Errors == 0 {
		t.Fatalf("a missing group was read as no members: %+v", s)
	}
}

func TestRunPrivilegedLookupFailureIsPartial(t *testing.T) {
	e := newEnvNoBackupOperators(t)
	e.setMode(state.ModeEnforced, 1)
	old := e.addUser(false, time.Hour, nil)
	e.flagged(old, runNow.Add(-48*time.Hour), state.StatusFlagged)
	s := e.mustRun(Nightly)
	if !s.Partial || s.Clean || s.Cleared != 0 {
		t.Fatalf("summary = %+v", s)
	}
	if f := e.flagOf(old.GUID); f.Status != state.StatusFlagged {
		t.Fatalf("cleared on a partial run: %+v", f)
	}
}

// (i) the backlog is one-shot even when every run is partial.
func TestRunBacklogOneShotWhenAlwaysPartial(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 0)
	e.deps.Dom.Enforcement.Backlog.Mode = "all"
	e.deps.Dom.Enforcement.MaxNewPerRun = 1
	bad := e.addUser(false, 90*24*time.Hour, nil)
	e.repl.fail[bad.GUID] = true // persistent replication failure
	for i := 0; i < 3; i++ {
		e.addUser(true, 90*24*time.Hour, nil)
	}
	s := e.mustRun(Nightly)
	if !s.Partial || s.Flagged != 3 || s.BreakerTripped {
		t.Fatalf("backlog run: %+v", s)
	}
	if done, _ := e.ledger.BacklogDone(); !done {
		t.Fatal("partial backlog run did not use up the backlog")
	}
	for i := 0; i < 2; i++ {
		e.addUser(true, 90*24*time.Hour, nil)
	}
	e.clock.now = runNow.Add(24 * time.Hour)
	s = e.mustRun(Nightly)
	if !s.Partial || !s.BreakerTripped || s.Flagged != 0 {
		t.Fatalf("second partial run not breaker-limited: %+v", s)
	}
}

// (j) a failed privileged lookup suppresses all new enforcement, and such a
// run does not use up the backlog.
func TestRunPrivilegedFailureSuppressesEnforcement(t *testing.T) {
	e := newEnvNoBackupOperators(t)
	e.setMode(state.ModeEnforced, 0)
	nw := e.addUser(true, 90*24*time.Hour, nil)
	retry := e.addUser(true, 90*24*time.Hour, nil)
	e.flagged(retry, runNow.Add(-24*time.Hour), state.StatusEnforceFailed)
	adopt := e.addUser(true, 90*24*time.Hour, nil)
	e.dir.AddMember(rotateDN, adopt.GUID)

	s := e.mustRun(Nightly)
	if !s.Partial || s.Flagged != 0 || len(e.dir.Calls) != 0 {
		t.Fatalf("enforced with unknown privilege: %+v %v", s, e.dir.Calls)
	}
	if f := e.flagOf(nw.GUID); f != nil {
		t.Fatalf("new flag recorded: %+v", f)
	}
	if f := e.flagOf(adopt.GUID); f != nil {
		t.Fatalf("adoption recorded: %+v", f)
	}
	if f := e.flagOf(retry.GUID); f.Status != state.StatusEnforceFailed {
		t.Fatalf("retry applied: %+v", f)
	}
	for _, id := range []int{events.EvFlagged, events.EvEnforceFailed} {
		ev := e.bus.byID(id)
		if len(ev) == 0 {
			t.Fatalf("no %d events", id)
		}
		for _, x := range ev {
			if x.Fields["mode"] != "report-only" {
				t.Fatalf("%d without mode=report-only: %+v", id, x)
			}
		}
	}
	if done, _ := e.ledger.BacklogDone(); done {
		t.Fatal("a suppressed run used up the backlog")
	}

	// Once the lookup works, the next run is the backlog run.
	e.dir.AddGroup("CN=Backup Operators,CN=Builtin," + testDomainDN)
	e.deps.Dom.Enforcement.MaxNewPerRun = 0
	s = e.mustRun(Nightly)
	if s.Partial || s.BreakerTripped || s.Flagged != 3 {
		t.Fatalf("backlog run after recovery: %+v", s)
	}
	if done, _ := e.ledger.BacklogDone(); !done {
		t.Fatal("backlog not marked done")
	}
}

// --- accounts with no unicodePwd fail closed (C2) ---

func (e *env) noPassword(u ad.User) { delete(e.repl.hashes, u.GUID) }

func TestRunAllNoPasswordNeverClears(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	var flagged []ad.User
	for i := 0; i < 3; i++ {
		u := e.addUser(false, time.Hour, nil) // changed since the flag below
		e.flagged(u, runNow.Add(-48*time.Hour), state.StatusFlagged)
		flagged = append(flagged, u)
		e.noPassword(u)
	}
	adopted := e.addUser(false, time.Hour, nil)
	e.dir.AddMember(rotateDN, adopted.GUID) // in the group with no ledger row
	e.noPassword(adopted)
	plain := e.addUser(false, time.Hour, nil)
	e.noPassword(plain)

	s := e.mustRun(Nightly)
	if s.Cleared != 0 || s.Clean || !s.Partial {
		t.Fatalf("summary = %+v", s)
	}
	for _, u := range flagged {
		if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusFlagged || !e.members()[u.GUID] {
			t.Fatalf("%s cleared: %+v", u.SAM, f)
		}
	}
	if !e.members()[adopted.GUID] || callIndex(e.dir.Calls, "remove:") >= 0 {
		t.Fatalf("group removal on a no-password run: %v", e.dir.Calls)
	}
	ev := e.bus.byID(events.EvStoreInvalid)
	if len(ev) != 1 || ev[0].Fields["detail"] != "secrets_missing" || ev[0].Severity < 7 {
		t.Fatalf("1300 = %+v", ev)
	}
	if _, n, _ := e.ledger.Mode(); n != 0 {
		t.Fatalf("clean-run counter %d after a secrets_missing run", n)
	}
}

func TestRunFlaggedNoPasswordStaysFlagged(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	// 120 accounts with passwords: one without stays under the 1% limit,
	// so the run is complete and only the per-account rule protects it.
	for i := 0; i < 120; i++ {
		e.addUser(false, 90*24*time.Hour, nil)
	}
	u := e.addUser(false, time.Hour, nil)
	e.flagged(u, runNow.Add(-48*time.Hour), state.StatusFlagged)
	e.noPassword(u)

	s := e.mustRun(Nightly)
	if s.Partial || !s.Clean || s.Cleared != 0 {
		t.Fatalf("summary = %+v", s)
	}
	if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusFlagged || !e.members()[u.GUID] {
		t.Fatalf("no-password account cleared: %+v", f)
	}
	if ev := e.bus.byID(events.EvStoreInvalid); len(ev) != 0 {
		t.Fatalf("secrets_missing under the limit: %+v", ev)
	}
}

func TestRunNoPasswordLimit(t *testing.T) {
	cases := []struct {
		name         string
		withPw, noPw int
		wantMissing  bool
	}{
		{"1 of 121 is under 1%", 120, 1, false},
		{"2 of 150 is over 1%", 148, 2, true},
		{"11 of 2000 is over 10", 1989, 11, true},
		{"10 of 2000 is under both", 1990, 10, false},
		{"1 of 1 (all)", 0, 1, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := secretsMissing(c.noPw, c.withPw+c.noPw); got != c.wantMissing {
				t.Fatalf("secretsMissing(%d, %d) = %v", c.noPw, c.withPw+c.noPw, got)
			}
		})
	}
	if secretsMissing(0, 0) {
		t.Fatal("an empty run reported missing secrets")
	}
}

// --- rotate-group members outside the scope (I1) ---

// outsider adds an enabled user that is in the rotate group, with no ledger
// row, and not in any scope group.
func (e *env) outsider(breached bool) ad.User {
	i := e.nUsers
	e.nUsers++
	u := ad.User{GUID: guidN(i), SAM: fmt.Sprintf("out%03d", i), DN: fmt.Sprintf("CN=out%03d,OU=Elsewhere,%s", i, testDomainDN),
		Enabled: true, PwdLastSet: FileTime(runNow.Add(-90 * 24 * time.Hour))}
	e.dir.AddUser(u)
	e.dir.AddMember(rotateDN, u.GUID)
	if breached {
		e.repl.hashes[u.GUID] = breachedHash(i)
	} else {
		e.repl.hashes[u.GUID] = cleanHash(i)
	}
	return u
}

func TestRunRotateMembersOutsideScopeAreDecided(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.addUser(false, 90*24*time.Hour, nil)
	bad := e.outsider(true)
	good := e.outsider(false)

	s := e.mustRun(Nightly)
	if s.Partial || !s.Clean {
		t.Fatalf("summary = %+v", s)
	}
	if f := e.flagOf(bad.GUID); f == nil || f.Status != state.StatusFlagged || !e.members()[bad.GUID] {
		t.Fatalf("breached outsider not adopted: %+v", f)
	}
	if e.members()[good.GUID] || s.Cleared != 1 {
		t.Fatalf("clean outsider not cleared: members %v summary %+v", e.members(), s)
	}
}

func TestRunNestedGroupInRotateGroupIsLeftAlone(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.addUser(false, 90*24*time.Hour, nil)
	nested := e.dir.AddGroup("CN=Legacy-Rotate,OU=Groups," + testDomainDN)
	e.dir.AddMember(rotateDN, nested)

	s := e.mustRun(Nightly)
	if s.Partial || !s.Clean || s.Errors != 0 {
		t.Fatalf("summary = %+v", s)
	}
	if !e.members()[nested] || callIndex(e.dir.Calls, "remove:") >= 0 {
		t.Fatalf("nested group touched: %v", e.dir.Calls)
	}
	if f := e.flagOf(nested); f != nil {
		t.Fatalf("ledger row for a group: %+v", f)
	}
	if ev := e.bus.byID(events.EvCleared); len(ev) != 0 {
		t.Fatalf("1101 for a group: %+v", ev)
	}
}

// --- report-only scope on fresh installs (item 8) ---

const staffOU = "OU=Staff," + testDomainDN

// shadowStaff configures a shadow rule for the scope group over OU=Staff,
// adds the OU, and returns an enabled breached user in it that is not a
// member of the (empty) scope group.
func (e *env) shadowStaff() ad.User {
	e.dir.AddOU(staffOU)
	e.deps.Dom.Shadow = []config.Shadow{{Group: "PSO-Baseline", Include: []config.OURef{{OU: staffOU}}}}
	i := e.nUsers
	e.nUsers++
	u := ad.User{GUID: guidN(i), SAM: fmt.Sprintf("new%03d", i), DN: fmt.Sprintf("CN=new%03d,%s", i, staffOU),
		Enabled: true, PwdLastSet: FileTime(runNow.Add(-90 * 24 * time.Hour))}
	e.dir.AddUser(u)
	e.repl.hashes[u.GUID] = breachedHash(i)
	return u
}

func TestRunReportOnlyAuditsWouldBeScope(t *testing.T) {
	e := newEnv(t)
	u := e.shadowStaff() // the sync is dry in report-only: the scope group is empty
	s := e.mustRun(Nightly)
	if s.Scanned != 1 || s.Breached != 1 || s.Partial || !s.Clean {
		t.Fatalf("summary = %+v", s)
	}
	ev := e.bus.byID(events.EvFlagged)
	if len(ev) != 1 || ev[0].Account != u.SAM || ev[0].Fields["mode"] != "report-only" {
		t.Fatalf("1100 = %+v", ev)
	}
	if len(e.dir.Calls) != 0 {
		t.Fatalf("report-only run wrote: %v", e.dir.Calls)
	}
}

func TestRunEnforcedUsesOnlyActualScope(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	u := e.shadowStaff()
	s := e.mustRun(Nightly)
	if s.Scanned != 0 || s.Flagged != 0 {
		t.Fatalf("summary = %+v", s)
	}
	if f := e.flagOf(u.GUID); f != nil {
		t.Fatalf("enforced run flagged a non-member: %+v", f)
	}
}

func TestRunReportOnlyWouldBeScopeFailsClosed(t *testing.T) {
	e := newEnv(t)
	e.deps.Dom.Shadow = []config.Shadow{{Group: "PSO-Baseline", Include: []config.OURef{{OU: "OU=Gone," + testDomainDN}}}}
	s := e.mustRun(Nightly)
	if !s.Partial || s.Clean || s.Errors == 0 {
		t.Fatalf("summary = %+v", s)
	}
}

// --- already-expired passwords (I-3) ---

func TestRunExpiredPasswordGroupAddOnly(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	u := e.addUser(true, 400*24*time.Hour, func(u *ad.User) { u.PwdExpiry = FileTime(runNow.Add(-24 * time.Hour)) })
	e.mustRun(Nightly)
	if callIndex(e.dir.Calls, "pwdlastset") >= 0 {
		t.Fatalf("-1 written over an expired password: %v", e.dir.Calls)
	}
	if !e.members()[u.GUID] {
		t.Fatal("not added to the rotate group")
	}
	f := e.flagOf(u.GUID)
	if f == nil || f.Status != state.StatusFlagged || !f.ExpiresAt.Equal(f.FlaggedAt) || !f.FlaggedAt.Equal(runNow) {
		t.Fatalf("flag = %+v", f)
	}
	ev := e.bus.byID(events.EvFlagged)
	if len(ev) != 1 || ev[0].Fields["reason"] != "already_expired" {
		t.Fatalf("1100 = %+v", ev)
	}
}

func TestRunExpiryUnreadableGroupAddOnly(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	u := e.addUser(true, 90*24*time.Hour, func(u *ad.User) { u.PwdExpiryUnknown = true })
	e.mustRun(Nightly)
	if callIndex(e.dir.Calls, "pwdlastset") >= 0 {
		t.Fatalf("-1 written with an unreadable expiry: %v", e.dir.Calls)
	}
	if !e.members()[u.GUID] {
		t.Fatal("not added to the rotate group")
	}
}

func TestRunNotExpiredStillResets(t *testing.T) {
	for _, exp := range []int64{FileTime(runNow.Add(24 * time.Hour)), 0, 0x7FFFFFFFFFFFFFFF} {
		e := newEnv(t)
		e.setMode(state.ModeEnforced, 1)
		e.markBacklogDone()
		u := e.addUser(true, 90*24*time.Hour, func(u *ad.User) { u.PwdExpiry = exp })
		e.mustRun(Nightly)
		if callIndex(e.dir.Calls, "pwdlastset") < 0 || !e.members()[u.GUID] {
			t.Fatalf("expiry %d: calls %v, want -1 then group add", exp, e.dir.Calls)
		}
	}
}

func TestRunEnforceRetryExpiredNoReset(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 400*24*time.Hour, func(u *ad.User) { u.PwdExpiry = FileTime(runNow.Add(-time.Hour)) })
	e.flagged(u, runNow.Add(-24*time.Hour), state.StatusEnforceFailed)
	e.mustRun(Nightly)
	if callIndex(e.dir.Calls, "pwdlastset") >= 0 || !e.members()[u.GUID] {
		t.Fatalf("retry over an expired password: calls %v", e.dir.Calls)
	}
}

// --- reconnect before writes (I-7) ---

// staleDir is a connection the DC dropped while it sat idle through the
// scan: reads still work through the embedded fake, every write fails.
type staleDir struct {
	*ad.Fake
	stale  bool
	closed bool
}

var errConnClosed = errors.New("ldap: connection closed")

func (d *staleDir) AddMembers(ctx context.Context, dn string, g []ad.GUID) error {
	if d.stale {
		return errConnClosed
	}
	return d.Fake.AddMembers(ctx, dn, g)
}

func (d *staleDir) RemoveMembers(ctx context.Context, dn string, g []ad.GUID) error {
	if d.stale {
		return errConnClosed
	}
	return d.Fake.RemoveMembers(ctx, dn, g)
}

func (d *staleDir) SetPwdLastSetNow(ctx context.Context, g ad.GUID) error {
	if d.stale {
		return errConnClosed
	}
	return d.Fake.SetPwdLastSetNow(ctx, g)
}

func (d *staleDir) ExpirePasswordNow(ctx context.Context, g ad.GUID) error {
	if d.stale {
		return errConnClosed
	}
	return d.Fake.ExpirePasswordNow(ctx, g)
}

func (d *staleDir) Close() error { d.closed = true; return nil }

func TestRunWritesOnFreshConnection(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	u := e.addUser(true, 90*24*time.Hour, nil)
	old := e.addUser(false, time.Hour, nil)
	e.flagged(old, runNow.Add(-48*time.Hour), state.StatusFlagged)

	scanConn := &staleDir{Fake: e.dir, stale: true}
	e.deps.Dir = scanConn
	var fresh *staleDir
	e.deps.Reconnect = func(context.Context) (ad.Directory, error) {
		if fresh != nil {
			t.Fatal("reconnected twice")
		}
		fresh = &staleDir{Fake: e.dir}
		return fresh, nil
	}
	s := e.mustRun(Nightly)
	if fresh == nil {
		t.Fatal("no reconnect before the write phase")
	}
	if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusFlagged || !e.members()[u.GUID] {
		t.Fatalf("flag not applied on the fresh connection: %+v", f)
	}
	if f := e.flagOf(old.GUID); f == nil || f.Status != state.StatusClosed || s.Cleared != 1 || s.Errors != 0 {
		t.Fatalf("clear not applied on the fresh connection: %+v %+v", f, s)
	}
}

func TestRunReconnectFailureWritesNothing(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.deps.Reconnect = func(context.Context) (ad.Directory, error) { return nil, errors.New("dial failed") }
	s, err := e.run(Nightly)
	if err == nil || s.Clean {
		t.Fatalf("err = %v, summary %+v: want a failed run", err, s)
	}
	if len(e.dir.Calls) != 0 || e.flagOf(u.GUID) != nil {
		t.Fatalf("wrote after a failed reconnect: %v", e.dir.Calls)
	}
	if done, _ := e.ledger.BacklogDone(); done {
		t.Fatal("backlog used up by a run that wrote nothing")
	}
}

// --- store baseline kept by the audit (M-3) ---

func TestRunRecordsStoreBaseline(t *testing.T) {
	e := newEnv(t)
	e.mustRun(Nightly)
	b, ok, err := e.ledger.StoreBaseline()
	cur := e.store.Manifest()
	if err != nil || !ok || b.Version != cur.Version || b.Count != cur.Count || b.PrefixBits != cur.PrefixBits {
		t.Fatalf("baseline %+v %v %v, want the accepted store", b, ok, err)
	}
	e.mustRun(Nightly) // the same store again is accepted
}

func TestRunStoreBaselineNotRecordedOnRefusal(t *testing.T) {
	e := newEnv(t)
	e.clock.now = runNow.Add(8 * 24 * time.Hour) // stale
	if _, err := e.run(Nightly); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("err = %v", err)
	}
	if _, ok, _ := e.ledger.StoreBaseline(); ok {
		t.Fatal("baseline recorded for a refused store")
	}
}

// A sync identity that points hashes\previous at a small manifest cannot
// lower the shrink baseline: the audit compares with its own record.
func TestRunShrinkCheckedAgainstAuditBaseline(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 3)
	old := e.addUser(false, time.Hour, nil)
	e.flagged(old, runNow.Add(-48*time.Hour), state.StatusFlagged)
	cur := e.store.Manifest()
	if err := e.ledger.SetStoreBaseline(state.StoreBaseline{Version: "20261202T001500Z",
		Count: cur.Count * 10, PrefixBits: cur.PrefixBits, At: runNow.Add(-24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	small := cur
	small.Count = cur.Count / 2
	small.Version = "20261202T001500Z"
	e.deps.PrevManifest = &small // passes the hashes\previous check
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "invalid")
	if f := e.flagOf(old.GUID); f == nil || f.Status != state.StatusFlagged {
		t.Fatalf("flag cleared with a shrunk store: %+v", f)
	}
}

func TestRunStoreOlderThanAuditBaseline(t *testing.T) {
	e := newEnv(t)
	cur := e.store.Manifest()
	if err := e.ledger.SetStoreBaseline(state.StoreBaseline{Version: "20261204T001500Z",
		Count: cur.Count, PrefixBits: cur.PrefixBits, At: runNow}); err != nil {
		t.Fatal(err)
	}
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "rollback")
}

// --- fix round 2 ---

// afterScanDir is a scan connection the DC drops once the scan has begun:
// ReadUser fails after the first DRSR call (N-1).
type afterScanDir struct {
	*ad.Fake
	repl *testRepl
}

func (d *afterScanDir) ReadUser(ctx context.Context, g ad.GUID) (ad.User, error) {
	d.repl.mu.Lock()
	n := len(d.repl.calls)
	d.repl.mu.Unlock()
	if n > 0 {
		return ad.User{}, errConnClosed
	}
	return d.Fake.ReadUser(ctx, g)
}

func TestRunOutOfScopeReadsBeforeScan(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	e.addUser(false, 90*24*time.Hour, nil) // in scope: the first DRSR call
	moved := ad.User{GUID: ad.GUID{0x03, 1}, SAM: "moved", DN: "CN=moved,OU=Elsewhere," + testDomainDN, Enabled: true,
		PwdLastSet: FileTime(runNow.Add(-time.Hour))}
	e.dir.AddUser(moved)
	e.repl.hashes[moved.GUID] = cleanHash(500)
	e.flagged(moved, runNow.Add(-48*time.Hour), state.StatusFlagged)
	gone := ad.GUID{0x02, 0x99}
	if err := e.ledger.Flag(state.Flag{GUID: gone, SAM: "gone", FlaggedAt: runNow.Add(-72 * time.Hour), Status: state.StatusFlagged}); err != nil {
		t.Fatal(err)
	}
	e.deps.Dir = &afterScanDir{Fake: e.dir, repl: e.repl}
	e.deps.Reconnect = func(context.Context) (ad.Directory, error) { return e.dir, nil }
	s := e.mustRun(Nightly)
	if s.Partial || s.Errors != 0 || s.Cleared != 1 {
		t.Fatalf("summary = %+v: out-of-scope reads used the stale scan connection", s)
	}
	if f := e.flagOf(moved.GUID); f.Status != state.StatusClosed || e.members()[moved.GUID] {
		t.Fatalf("out-of-scope flag not cleared: %+v", f)
	}
	if f := e.flagOf(gone); f.Status != state.StatusClosed || f.CloseReason != "deleted" {
		t.Fatalf("deleted account not closed: %+v", f)
	}
}

// N-2: outside enforced mode a partial run defers Close as well.
func TestRunReportOnlyPartialDefersDisabledClose(t *testing.T) {
	e := newEnv(t)
	bad := e.addUser(false, 90*24*time.Hour, nil)
	e.repl.fail[bad.GUID] = true
	off := e.addUser(true, 90*24*time.Hour, func(u *ad.User) { u.Enabled = false })
	e.flagged(off, runNow.Add(-48*time.Hour), state.StatusFlagged)
	s := e.mustRun(Nightly)
	if !s.Partial || len(e.dir.Calls) != 0 {
		t.Fatalf("partial report-only run wrote: %v (%+v)", e.dir.Calls, s)
	}
	if f := e.flagOf(off.GUID); f == nil || f.Status != state.StatusFlagged || !e.members()[off.GUID] {
		t.Fatalf("partial report-only run closed a disabled account: %+v", f)
	}
}

// privDenied sets up a privileged, breached account whose pwdLastSet write
// is denied, and runs one enforced nightly (group_only flag).
func privDenied(t *testing.T) (*env, ad.User, time.Time) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 3*24*time.Hour, nil)
	e.dir.AddMember("CN=Domain Admins,CN=Users,"+testDomainDN, u.GUID)
	e.dir.DenyPwdLastSet(u.GUID)
	e.mustRun(Nightly)
	f := e.flagOf(u.GUID)
	if f == nil || !f.GroupOnly {
		t.Fatalf("flag = %+v, want group_only", f)
	}
	e.bus = &recBus{}
	e.deps.Bus = e.bus
	return e, u, f.ExpiresAt
}

// N-3: a denied retry keeps the first denial's expiry and is not counted
// as a new flag; its 1102 still alerts.
func TestRunGroupOnlyRetryDenied(t *testing.T) {
	e, u, exp := privDenied(t)
	e.clock.now = runNow.Add(20 * 24 * time.Hour) // past the true expiry
	e.deps.MaxStoreAge = 60 * 24 * time.Hour
	s := e.mustRun(Nightly)
	if s.Flagged != 0 {
		t.Fatalf("denied retry counted as flagged: %+v", s)
	}
	if f := e.flagOf(u.GUID); f == nil || !f.GroupOnly || !f.ExpiresAt.Equal(exp) {
		t.Fatalf("flag = %+v, want expires_at kept at %v", f, exp)
	}
	ev := e.bus.byID(events.EvPrivilegedFlag)
	if len(ev) != 1 || ev[0].Severity != 9 || ev[0].Fields["outcome"] != "group_only" ||
		ev[0].Fields["detail"] != "expire_denied" || ev[0].Fields["expires_at"] != exp.Format(time.RFC3339) {
		t.Fatalf("1102 = %+v", ev)
	}
}

func TestRunGroupOnlyDryRunEvent(t *testing.T) {
	e, _, _ := privDenied(t)
	e.setMode(state.ModeReportOnly, 0)
	e.dir.Calls = nil
	e.clock.now = runNow.Add(24 * time.Hour)
	e.mustRun(Nightly)
	if len(e.dir.Calls) != 0 {
		t.Fatalf("report-only wrote: %v", e.dir.Calls)
	}
	ev := e.bus.byID(events.EvPrivilegedFlag)
	if len(ev) != 1 || ev[0].Severity != 9 || ev[0].Fields["mode"] != "report-only" ||
		ev[0].Fields["outcome"] != "group_only" || ev[0].Fields["detail"] != "expire_denied" {
		t.Fatalf("dry 1102 = %+v", ev)
	}
}

// N-4: a store whose version name lies in the future is refused and does
// not become the audit's baseline.
func TestRunFutureVersionRefused(t *testing.T) {
	e := newEnv(t)
	var hs [][16]byte
	for i := 0; i < 1000; i++ {
		hs = append(hs, breachedHash(i))
	}
	buildTestStore(t, e.root, "20991231T235959Z", hs, runNow.Add(-90*time.Minute))
	st, err := hashstore.Open(e.root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e.deps.Store = st
	s, err := e.run(Nightly)
	assertStoreRefused(t, e, s, err, "future")
	if _, ok, _ := e.ledger.StoreBaseline(); ok {
		t.Fatal("future version recorded as the baseline")
	}
}

// N-5: a privileged account that changes to another breached password is
// expired again at once, keeping the original pwdLastSet.
func TestRunPrivilegedRepeatNoGrace(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.dir.AddMember("CN=Domain Admins,CN=Users,"+testDomainDN, u.GUID)
	e.mustRun(Nightly) // forced expiry
	changed := u
	changed.PwdLastSet = FileTime(runNow.Add(12 * time.Hour))
	e.dir.AddUser(changed)
	e.repl.hashes[u.GUID] = breachedHash(7) // another breached password
	e.dir.Calls = nil
	e.bus = &recBus{}
	e.deps.Bus = e.bus
	e.clock.now = runNow.Add(24 * time.Hour)
	e.mustRun(Nightly)
	if callIndex(e.dir.Calls, "expirepwd") < 0 {
		t.Fatalf("privileged repeat not expired: %v", e.dir.Calls)
	}
	f := e.flagOf(u.GUID)
	if f == nil || f.Status != state.StatusFlagged || f.OrigPwdLastSet != u.PwdLastSet || f.Offences != 1 || !f.ExpiresAt.Equal(e.clock.now) {
		t.Fatalf("flag = %+v", f)
	}
	ev := e.bus.byID(events.EvPrivilegedFlag)
	if len(ev) != 1 || ev[0].Severity != 9 {
		t.Fatalf("1102 = %+v", ev)
	}
	// Expired now: the next night does nothing.
	e.dir.Calls = nil
	e.clock.now = runNow.Add(48 * time.Hour)
	e.mustRun(Nightly)
	if len(e.dir.Calls) != 0 {
		t.Fatalf("writes after the repeat was expired: %v", e.dir.Calls)
	}
}

// A flag restarts the password clock with two writes, pwdLastSet = 0 then
// -1 (AD ignores -1 on a password that is not expired). If the second write
// is refused, the account is left at 0, must change at next sign-in: it is
// still flagged and put in the rotate group, the flag records an immediate
// expiry, and 1107 unexpire_failed is raised at alert severity.
func TestRunUnexpireRefusedLeavesMustChange(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.dir.DenyUnexpire(u.GUID)
	e.mustRun(Nightly)
	if !e.members()[u.GUID] {
		t.Fatalf("not added to the rotate group: calls %v", e.dir.Calls)
	}
	f := e.flagOf(u.GUID)
	if f == nil || f.Status != state.StatusFlagged || !f.ExpiresAt.Equal(f.FlaggedAt) {
		t.Fatalf("flag %+v, want flagged with immediate expiry", f)
	}
	var alerted bool
	for _, ev := range e.bus.byID(events.EvEnforceFailed) {
		if ev.Fields["reason"] == "unexpire_failed" && ev.Severity >= 7 {
			alerted = true
		}
	}
	if !alerted {
		t.Fatalf("no 1107 unexpire_failed alert")
	}
}

// M-12: an account name with 32 or more hex characters (a service account
// named after a GUID) keeps its events and its report line.
func TestRunHexAccountNameKeepsEventsAndReport(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	name := "svc-" + strings.Repeat("0123456789abcdef", 2)
	u := e.addUser(true, 90*24*time.Hour, func(u *ad.User) { u.SAM = name })
	s := e.mustRun(Nightly)
	if s.Errors != 0 {
		t.Fatalf("errors = %d, want 0 (%+v)", s.Errors, s)
	}
	ev := e.bus.byID(events.EvFlagged)
	if len(ev) != 1 || ev[0].Account != name || ev[0].Fields["objectGUID"] != guidHex(u.GUID) {
		t.Fatalf("1100 = %+v", ev)
	}
	files, _ := filepath.Glob(filepath.Join(e.deps.ReportDir, "*.jsonl"))
	if len(files) != 1 {
		t.Fatalf("reports: %v", files)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"user":"`+name+`"`) || strings.Contains(string(b), `"dropped_lines"`) {
		t.Fatalf("report:\n%s", b)
	}
}

// blindDir fails reading the scope group's members, the rotate group's
// members, or both.
type blindDir struct {
	*ad.Fake
	scope, rotate bool
}

func (d *blindDir) InChainUsers(ctx context.Context, dn string) ([]ad.User, error) {
	if d.scope && strings.EqualFold(dn, scopeDN) {
		return nil, errors.New("injected time limit exceeded")
	}
	return d.Fake.InChainUsers(ctx, dn)
}

func (d *blindDir) DirectMembers(ctx context.Context, dn string) ([]ad.GUID, error) {
	if d.rotate && strings.EqualFold(dn, rotateDN) {
		return nil, errors.New("injected time limit exceeded")
	}
	return d.Fake.DirectMembers(ctx, dn)
}

// I-1: a nightly that cannot read its scope group or the rotate group
// clears nothing, raises 1300 at alert severity and reports itself blind,
// so the service does not record it as a completed nightly.
func TestRunBlindReadsAlertAndClearNothing(t *testing.T) {
	for _, tc := range []struct {
		name          string
		scope, rotate bool
		detail        string
	}{
		{"scope", true, false, "scope_unreadable"},
		{"rotate", false, true, "rotate_group_unreadable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.setMode(state.ModeEnforced, 1)
			e.markBacklogDone()
			// A flagged account that changed to a clean password: a
			// complete run would clear it.
			fixed := e.addUser(false, time.Hour, nil)
			e.flagged(fixed, runNow.Add(-48*time.Hour), state.StatusFlagged)
			e.deps.Dir = &blindDir{Fake: e.dir, scope: tc.scope, rotate: tc.rotate}
			var logged []string
			e.deps.Logf = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
			s := e.mustRun(Nightly)
			if !s.Blind || s.Clean || !s.Partial || s.Cleared != 0 {
				t.Fatalf("summary = %+v", s)
			}
			if f := e.flagOf(fixed.GUID); f == nil || f.Status != state.StatusFlagged || !e.members()[fixed.GUID] {
				t.Fatalf("cleared on a blind run: %+v", f)
			}
			if callIndex(e.dir.Calls, "remove:") >= 0 {
				t.Fatalf("removal on a blind run: %v", e.dir.Calls)
			}
			var alert bool
			for _, ev := range e.bus.byID(events.EvStoreInvalid) {
				if ev.Fields["detail"] == tc.detail && ev.Severity >= 7 {
					alert = true
				}
			}
			if !alert {
				t.Fatalf("no 1300 %s alert: %+v", tc.detail, e.bus.byID(events.EvStoreInvalid))
			}
			if !strings.Contains(strings.Join(logged, "\n"), "injected time limit exceeded") {
				t.Fatalf("directory error not logged: %q", logged)
			}
		})
	}
}

// A run that reads both groups is not blind.
func TestRunNotBlind(t *testing.T) {
	e := newEnv(t)
	e.addUser(false, time.Hour, nil)
	if s := e.mustRun(Nightly); s.Blind {
		t.Fatalf("summary = %+v", s)
	}
}

// I-2 (a): after the first unexpire_failed in a run, no further 0-then-(-1)
// write is made. The remaining would-be flags are recorded as
// enforce_failed (retried next run) and one 1200 unexpire_failed alert
// gives their count. An account already at 0 is still flagged.
func TestRunUnexpireBrake(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	first := e.addUser(true, 90*24*time.Hour, nil)
	held1 := e.addUser(true, 90*24*time.Hour, nil)
	held2 := e.addUser(true, 90*24*time.Hour, nil)
	atZero := e.addUser(true, 90*24*time.Hour, func(u *ad.User) { u.PwdLastSet = 0 })
	e.dir.DenyUnexpire(first.GUID)
	s := e.mustRun(Nightly)

	if n := strings.Count(strings.Join(e.dir.Calls, " "), "pwdlastset"); n != 1 {
		t.Fatalf("%d pwdLastSet writes after the brake, want 1: %v", n, e.dir.Calls)
	}
	m := e.members()
	if !m[first.GUID] || !m[atZero.GUID] || m[held1.GUID] || m[held2.GUID] {
		t.Fatalf("rotate group %v", m)
	}
	for _, u := range []ad.User{held1, held2} {
		f := e.flagOf(u.GUID)
		if f == nil || f.Status != state.StatusEnforceFailed || f.OrigPwdLastSet != u.PwdLastSet {
			t.Fatalf("%s flag %+v, want enforce_failed", u.SAM, f)
		}
		cur, err := e.dir.ReadUser(context.Background(), u.GUID)
		if err != nil || cur.PwdLastSet != u.PwdLastSet {
			t.Fatalf("%s pwdLastSet changed: %d", u.SAM, cur.PwdLastSet)
		}
	}
	if f := e.flagOf(atZero.GUID); f == nil || f.Status != state.StatusFlagged {
		t.Fatalf("account at 0 not flagged: %+v", f)
	}
	brake := e.bus.byID(events.EvCircuitBreaker)
	if len(brake) != 1 || brake[0].Fields["detail"] != "unexpire_failed" || brake[0].Fields["held"] != "2" || brake[0].Severity < 7 {
		t.Fatalf("1200 = %+v", brake)
	}
	if s.Clean || s.Errors == 0 || s.Flagged != 2 {
		t.Fatalf("summary = %+v", s)
	}
	heldEv := 0
	for _, ev := range e.bus.byID(events.EvFlagged) {
		if ev.Fields["detail"] == "unexpire_brake" {
			if ev.Fields["outcome"] != "deferred" || ev.Fields["mode"] != "report-only" || ev.Severity >= 7 {
				t.Fatalf("held 1100 = %+v", ev)
			}
			heldEv++
		}
	}
	if heldEv != 2 {
		t.Fatalf("%d held 1100 events, want 2", heldEv)
	}
	// Next run the held accounts are retried and flagged.
	e.bus = &recBus{}
	e.deps.Bus = e.bus
	e.clock.now = runNow.Add(24 * time.Hour)
	e.mustRun(Nightly)
	for _, u := range []ad.User{held1, held2} {
		if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusFlagged || !e.members()[u.GUID] {
			t.Fatalf("%s not flagged on the retry: %+v", u.SAM, f)
		}
	}
	if n := len(e.bus.byID(events.EvCircuitBreaker)); n != 0 {
		t.Fatalf("%d 1200 on the retry run", n)
	}
}

// I-2 (c): unexpire_failed is raised even when the following group add
// fails; the account is recorded as enforce_failed.
func TestRunUnexpireFailedAlertsWhenGroupAddFails(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.markBacklogDone()
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.dir.DenyUnexpire(u.GUID)
	e.deps.Dir = &failAddDir{e.dir}
	s := e.mustRun(Nightly)
	reasons := map[string]int{}
	for _, ev := range e.bus.byID(events.EvEnforceFailed) {
		if ev.Fields["reason"] == "unexpire_failed" && ev.Severity < 7 {
			t.Fatalf("unexpire_failed below alert severity: %+v", ev)
		}
		reasons[ev.Fields["reason"]]++
	}
	if reasons["unexpire_failed"] != 1 || reasons["group_add_failed"] != 1 {
		t.Fatalf("1107 reasons %v", reasons)
	}
	if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusEnforceFailed {
		t.Fatalf("flag %+v", f)
	}
	if s.Clean {
		t.Fatalf("summary = %+v", s)
	}
}

// --- pause (spec 7.1) ---

// pause stores a pause row from an hour before runNow until `until`.
func (e *env) pause(until time.Time) {
	e.t.Helper()
	since := until.Add(-2 * time.Hour)
	if err := e.ledger.SetPause(state.PauseState{Since: since, Until: until, By: "alice", Reason: "change freeze"}); err != nil {
		e.t.Fatal(err)
	}
}

// decisionEvents returns every per-account decision event (1100-1107).
func (e *env) decisionEvents() []events.Event {
	var out []events.Event
	for id := events.EvFlagged; id <= events.EvEnforceFailed; id++ {
		out = append(out, e.bus.byID(id)...)
	}
	return out
}

func (e *env) flagRows() []state.Flag {
	e.t.Helper()
	f, err := e.ledger.Flags()
	if err != nil {
		e.t.Fatal(err)
	}
	return f
}

// pausedEnv is an enforced domain (backlog not done, one queued account)
// with a decision of every writing kind: a new breach, a flagged account
// that changed to a clean password (clear), an enforce_failed retry, a
// deleted ledger account (close), a breached rotate-group member with no
// ledger row (adopt), a privileged breach (no grace), plus a report-only
// account (password never expires).
func pausedEnv(t *testing.T) (*env, map[string]ad.User) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 2)
	us := map[string]ad.User{}
	us["new"] = e.addUser(true, 90*24*time.Hour, nil)
	us["clear"] = e.addUser(false, time.Hour, nil)
	e.flagged(us["clear"], runNow.Add(-48*time.Hour), state.StatusFlagged)
	us["retry"] = e.addUser(true, 90*24*time.Hour, nil)
	e.flagged(us["retry"], runNow.Add(-24*time.Hour), state.StatusEnforceFailed)
	gone := ad.GUID{0x02, 0x99}
	if err := e.ledger.Flag(state.Flag{GUID: gone, SAM: "gone", FlaggedAt: runNow.Add(-72 * time.Hour), Status: state.StatusFlagged}); err != nil {
		t.Fatal(err)
	}
	us["adopt"] = e.addUser(true, 90*24*time.Hour, nil)
	e.dir.AddMember(rotateDN, us["adopt"].GUID)
	us["priv"] = e.addUser(true, 90*24*time.Hour, nil)
	e.dir.AddMember("CN=Domain Admins,CN=Users,"+testDomainDN, us["priv"].GUID)
	us["noexp"] = e.addUser(true, 90*24*time.Hour, func(u *ad.User) { u.PwdNeverExpires = true })
	if err := e.ledger.Enqueue(guidN(900), 42); err != nil {
		t.Fatal(err)
	}
	// The first write would trip the unexpire brake.
	e.dir.DenyUnexpire(us["new"].GUID)
	return e, us
}

func TestAuditPausedWritesNothing(t *testing.T) {
	e, us := pausedEnv(t)
	e.pause(runNow.Add(6 * time.Hour))
	before := e.flagRows()
	_, n0, _ := e.ledger.Mode()

	s := e.mustRun(Nightly)
	if len(e.dir.Calls) != 0 {
		t.Fatalf("paused run wrote to the directory: %v", e.dir.Calls)
	}
	if after := e.flagRows(); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatalf("paused run changed the ledger:\nbefore %+v\nafter  %+v", before, after)
	}
	if q, err := e.ledger.Dequeue(drainAll); err != nil || len(q) != 1 || q[0].GUID != guidN(900) {
		t.Fatalf("queue after a paused run: %+v %v", q, err)
	}
	if done, _ := e.ledger.BacklogDone(); done {
		t.Fatal("paused run used up the backlog run")
	}
	if m, n, _ := e.ledger.Mode(); m != state.ModeEnforced || n != n0 {
		t.Fatalf("mode %s clean_runs %d, want enforced %d", m, n, n0)
	}
	if s.Flagged != 0 || s.Cleared != 0 || s.Queued != 0 || s.BreakerTripped {
		t.Fatalf("summary = %+v", s)
	}
	if ev := e.bus.byID(events.EvCircuitBreaker); len(ev) != 0 {
		t.Fatalf("1200 on a paused run: %+v", ev)
	}
	got := map[string]events.Event{}
	for _, ev := range e.decisionEvents() {
		got[ev.Account] = ev
		if ev.ID == events.EvReportNoExpire || ev.ID == events.EvReportSPN || ev.ID == events.EvReportException {
			continue
		}
		if ev.Fields["outcome"] != "paused" || ev.Fields["mode"] != "report-only" {
			t.Errorf("event %d for %s: outcome %q mode %q, want paused report-only", ev.ID, ev.Account, ev.Fields["outcome"], ev.Fields["mode"])
		}
	}
	for _, k := range []string{"new", "clear", "retry", "adopt", "priv"} {
		if _, ok := got[us[k].SAM]; !ok {
			t.Errorf("no decision event for the %s account", k)
		}
	}
	if _, ok := got["gone"]; !ok {
		t.Error("no decision event for the deleted account")
	}
	if ev, ok := got[us["noexp"].SAM]; !ok || ev.ID != events.EvReportNoExpire || ev.Fields["outcome"] == "paused" {
		t.Errorf("report-only account: %+v (present %v)", ev, ok)
	}
}

func TestAuditPausedKeepsCountersAndNightly(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeAuto, e.deps.Dom.Enforcement.ReportOnlyRuns-1)
	e.addUser(true, 90*24*time.Hour, nil)
	e.pause(runNow.Add(6 * time.Hour))
	_, n0, _ := e.ledger.Mode()
	_, bcOK0, _ := e.ledger.LastBreachedCount()

	s, err := e.run(Nightly)
	// The service records last_nightly for a nightly that returns no error
	// and was not blind: a paused nightly still ran (controller ruling R2).
	if err != nil || s.Blind {
		t.Fatalf("paused nightly would not be recorded as a nightly: err %v summary %+v", err, s)
	}
	if m, n, _ := e.ledger.Mode(); m != state.ModeAuto || n != n0 {
		t.Fatalf("mode %s clean_runs %d, want auto %d", m, n, n0)
	}
	if done, _ := e.ledger.BacklogDone(); done {
		t.Fatal("paused run marked the backlog done")
	}
	if _, ok, _ := e.ledger.LastBreachedCount(); ok != bcOK0 {
		t.Fatal("paused run stored a breached count")
	}
	if ev := e.bus.byID(events.EvEnforceMode); len(ev) != 0 {
		t.Fatalf("1910 on a paused run: %+v", ev)
	}
	if len(e.dir.Calls) != 0 {
		t.Fatalf("directory writes: %v", e.dir.Calls)
	}
}

func TestAuditPausedStoreRefusedKeepsCounter(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeAuto, 5)
	e.pause(runNow.Add(8*24*time.Hour + 6*time.Hour))
	e.clock.now = runNow.Add(8 * 24 * time.Hour) // store is stale
	if _, err := e.run(Nightly); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("err = %v", err)
	}
	if _, n, _ := e.ledger.Mode(); n != 5 {
		t.Fatalf("clean_runs %d after a paused refused run, want 5", n)
	}
}

func TestAuditPauseReadOnceAtStart(t *testing.T) {
	e, _ := pausedEnv(t)
	e.pause(runNow.Add(10 * time.Minute))
	// Only the run's start sees runNow: from the next clock read on (the
	// replication), the pause has lapsed.
	e.clock.after, e.clock.then = 1, runNow.Add(time.Hour)

	e.mustRun(Nightly)
	if len(e.dir.Calls) != 0 {
		t.Fatalf("run paused at its start wrote to the directory: %v", e.dir.Calls)
	}
	evs := e.decisionEvents()
	if len(evs) == 0 {
		t.Fatal("no decision events")
	}
	for _, ev := range evs {
		if ev.ID == events.EvReportNoExpire {
			continue
		}
		if ev.Fields["outcome"] != "paused" {
			t.Errorf("event %d for %s: outcome %q, want paused", ev.ID, ev.Account, ev.Fields["outcome"])
		}
	}
	if ev := e.bus.byID(events.EvResumed); len(ev) != 0 {
		t.Fatalf("pause cleared mid-run: %+v", ev)
	}
	if p, _ := e.ledger.PauseRow(); p == nil {
		t.Fatal("pause row removed by a run that started paused")
	}
}

func TestAuditClearsExpiredPause(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.pause(runNow.Add(-time.Minute))

	e.mustRun(Nightly)
	if p, err := e.ledger.PauseRow(); err != nil || p != nil {
		t.Fatalf("pause row after an expired pause: %+v %v", p, err)
	}
	ev := e.bus.byID(events.EvResumed)
	if len(ev) != 1 || ev[0].Fields["detail"] != "expired" {
		t.Fatalf("1921 = %+v", ev)
	}
	h, err := e.ledger.PauseHistory()
	if err != nil || len(h) != 2 || h[1].Action != "expired" || h[1].By != "adhibp-audit" {
		t.Fatalf("pause history %+v %v", h, err)
	}
	if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusFlagged || !e.members()[u.GUID] {
		t.Fatalf("breach not enforced after the pause expired: %+v", f)
	}
}

func TestAuditAfterResumeApplies(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	u := e.addUser(true, 90*24*time.Hour, nil)
	e.pause(runNow.Add(6 * time.Hour))

	e.mustRun(Nightly)
	if f := e.flagOf(u.GUID); f != nil || len(e.dir.Calls) != 0 {
		t.Fatalf("paused run flagged: %+v %v", f, e.dir.Calls)
	}
	if err := e.ledger.ClearPause("resume", "alice", "freeze over", runNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.clock.now = runNow.Add(24 * time.Hour)
	e.mustRun(Nightly)
	if f := e.flagOf(u.GUID); f == nil || f.Status != state.StatusFlagged || !e.members()[u.GUID] {
		t.Fatalf("breach not flagged after resume: %+v", f)
	}
}

// A partial paused run defers clears and closes silently, as an unpaused
// partial run does: only decisions that would write are reported as paused.
func TestAuditPausedPartialDefersClose(t *testing.T) {
	e := newEnv(t)
	e.setMode(state.ModeEnforced, 1)
	e.addUser(true, 90*24*time.Hour, nil)
	gone := ad.GUID{0x02, 0x99}
	if err := e.ledger.Flag(state.Flag{GUID: gone, SAM: "gone", FlaggedAt: runNow.Add(-72 * time.Hour), Status: state.StatusFlagged}); err != nil {
		t.Fatal(err)
	}
	e.deps.ScopeGroupDNs = nil // scope unreadable: partial
	e.pause(runNow.Add(6 * time.Hour))

	s := e.mustRun(Nightly)
	if !s.Partial {
		t.Fatalf("run not partial: %+v", s)
	}
	if len(e.dir.Calls) != 0 {
		t.Fatalf("directory writes: %v", e.dir.Calls)
	}
	for _, ev := range e.decisionEvents() {
		if ev.Account == "gone" {
			t.Fatalf("decision event for a deferred close on a partial run: %+v", ev)
		}
	}
	if f := e.flagOf(gone); f == nil || f.Status != state.StatusFlagged {
		t.Fatalf("deleted account's flag changed: %+v", f)
	}
}

// A paused run says so on its start and end events (1000, 1001), as the
// sync's 1600 does; an unpaused run's carry no paused field. The 1921 of an
// expired pause follows the 1000.
func TestAuditPausedMarksStartAndEnd(t *testing.T) {
	e, _ := pausedEnv(t)
	e.pause(runNow.Add(time.Hour))
	e.mustRun(Nightly)
	for _, id := range []int{events.EvJobStart, events.EvJobEnd} {
		ev := e.bus.byID(id)
		if len(ev) != 1 || ev[0].Fields["paused"] != "true" {
			t.Fatalf("paused run: %d = %+v", id, ev)
		}
	}

	e2 := newEnv(t)
	e2.setMode(state.ModeEnforced, 1)
	e2.pause(runNow.Add(-time.Minute))
	e2.mustRun(Nightly)
	for _, id := range []int{events.EvJobStart, events.EvJobEnd} {
		ev := e2.bus.byID(id)
		if len(ev) != 1 {
			t.Fatalf("%d = %+v", id, ev)
		}
		if _, ok := ev[0].Fields["paused"]; ok {
			t.Fatalf("unpaused run: %d has paused: %+v", id, ev[0])
		}
	}
	var order []int
	for _, ev := range e2.bus.ev {
		if ev.ID == events.EvJobStart || ev.ID == events.EvResumed {
			order = append(order, ev.ID)
		}
	}
	if len(order) != 2 || order[0] != events.EvJobStart || order[1] != events.EvResumed {
		t.Fatalf("order %v, want 1000 then 1921", order)
	}
}

// A pause taken while the run scans (an operator pausing for an incident
// during the nightly) stops the run's writes: the pause is read again just
// before the write phase (Fable R3 review I1).
func TestAuditPauseTakenMidRunStopsWrites(t *testing.T) {
	e, _ := pausedEnv(t)
	before := e.flagRows()
	e.deps.Reconnect = func(context.Context) (ad.Directory, error) {
		e.pause(runNow.Add(6 * time.Hour))
		return e.dir, nil
	}
	s := e.mustRun(Nightly)
	if len(e.dir.Calls) != 0 {
		t.Fatalf("run paused mid-way wrote to the directory: %v", e.dir.Calls)
	}
	if after := e.flagRows(); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatalf("run paused mid-way changed the ledger:\nbefore %+v\nafter  %+v", before, after)
	}
	if s.Flagged != 0 || s.Cleared != 0 {
		t.Fatalf("summary = %+v", s)
	}
	end := e.bus.byID(events.EvJobEnd)
	if len(end) != 1 || end[0].Fields["paused"] != "true" {
		t.Fatalf("1001 = %+v, want paused=true", end)
	}
	for _, ev := range e.decisionEvents() {
		if ev.ID == events.EvReportNoExpire {
			continue
		}
		if ev.Fields["outcome"] != "paused" {
			t.Errorf("event %d for %s: outcome %q, want paused", ev.ID, ev.Account, ev.Fields["outcome"])
		}
	}
}

// Resuming mid-run does not unpause a run that started paused.
func TestAuditResumeMidRunStaysPaused(t *testing.T) {
	e, _ := pausedEnv(t)
	e.pause(runNow.Add(6 * time.Hour))
	e.deps.Reconnect = func(context.Context) (ad.Directory, error) {
		if err := e.ledger.ClearPause("resume", "alice", "done", runNow); err != nil {
			t.Fatal(err)
		}
		return e.dir, nil
	}
	e.mustRun(Nightly)
	if len(e.dir.Calls) != 0 {
		t.Fatalf("run that started paused wrote after a mid-run resume: %v", e.dir.Calls)
	}
}
