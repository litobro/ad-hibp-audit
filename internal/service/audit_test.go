package service

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/audit"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drsr"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/gmsa"
	"github.com/litobro/ad-hibp-audit/internal/hashstore"
	"github.com/litobro/ad-hibp-audit/internal/schedule"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/syncer"
)

const (
	testRealm    = "corp.contoso.com"
	testDomainDN = "DC=corp,DC=contoso,DC=com"
	rotateDN     = "CN=PSO-Rotate,OU=Groups," + testDomainDN
	baselineDN   = "CN=PSO-Baseline,OU=Groups," + testDomainDN
)

func testConfig() *config.Config {
	return &config.Config{
		Version: 2,
		Domains: []config.Domain{{
			Name:       testRealm,
			DC:         config.DC{Prefer: "pdc", Fallbacks: []string{"dc02.corp.contoso.com"}},
			Identities: config.Identities{Sync: config.Identity{GMSA: "gmsa-hibp-sync"}, Audit: config.Identity{GMSA: "gmsa-hibp-aud"}},
			Policies:   config.Policies{Baseline: config.PSO{Group: "PSO-Baseline"}, Rotate: config.Rotate{Group: "PSO-Rotate"}},
			Audit:      config.Audit{Scope: []string{"PSO-Baseline"}, GraceDays: 14, Window: "01:00-05:00"},
		}},
		Schedule: config.Schedule{Timezone: "UTC", Sync: "hourly", Hashes: "00:15", Audit: "01:30"},
		Hashes:   config.Hashes{Mode: "full", MaxAge: config.Duration(7 * 24 * time.Hour), Concurrency: 32},
	}
}

func TestDecideKind(t *testing.T) {
	w := schedule.Window{Start: "01:00", End: "05:00", Loc: time.UTC}
	night := schedule.Window{Start: "23:00", End: "03:00", Loc: time.UTC}
	at3 := schedule.Daily("03:00", time.UTC)
	at2305 := schedule.Daily("23:05", time.UTC)
	day := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, time.UTC) }
	cases := []struct {
		name      string
		w         schedule.Window
		spec      schedule.Spec
		now, last time.Time
		ok        bool
		kind      audit.RunKind
	}{
		{"early re-check before the audit time", w, at3, day(4, 1, 30), time.Time{}, true, audit.Recheck},
		{"after the audit time, first ever", w, at3, day(4, 3, 5), time.Time{}, true, audit.Nightly},
		{"after the audit time, done last night", w, at3, day(4, 3, 5), day(3, 3, 1), true, audit.Nightly},
		{"after the audit time, done tonight", w, at3, day(4, 4, 0), day(4, 3, 1), true, audit.Recheck},
		{"outside window", w, at3, day(4, 6, 0), time.Time{}, false, 0},
		{"invalid audit time: never nightly", w, schedule.Daily("bad", time.UTC), day(4, 3, 5), time.Time{}, true, audit.Recheck},
		{"crossing: after midnight, ran before midnight", night, at2305, day(4, 1, 0), day(3, 23, 30), true, audit.Recheck},
		{"crossing: after midnight, ran previous night", night, at2305, day(4, 1, 0), day(2, 23, 30), true, audit.Nightly},
		{"crossing: before the audit time", night, at2305, day(4, 23, 1), day(3, 23, 30), true, audit.Recheck},
		{"crossing: after the audit time", night, at2305, day(4, 23, 10), day(3, 23, 30), true, audit.Nightly},
	}
	for _, c := range cases {
		kind, ok := decideKind(c.w, c.spec, c.now, c.last)
		if ok != c.ok || (ok && kind != c.kind) {
			t.Errorf("%s: got %v %v, want %v %v", c.name, kind, ok, c.kind, c.ok)
		}
	}
}

func TestDecideKindDST(t *testing.T) {
	for _, zone := range []string{"America/Toronto", "Europe/London"} {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Skip(err)
		}
		// Spring forward: window start 02:15 and audit time 02:45 are both in the gap.
		w := schedule.Window{Start: "02:15", End: "05:00", Loc: loc}
		auditAt := schedule.Daily("02:45", loc)
		day := time.Date(2027, 3, 14, 0, 0, 0, 0, loc)
		if zone == "Europe/London" {
			day = time.Date(2027, 3, 28, 0, 0, 0, 0, loc)
			w.Start, auditAt = "01:15", schedule.Daily("01:45", loc)
		}
		fire := auditAt.Next(day) // first valid instant after the gap
		if h := fire.In(loc).Hour(); h != 3 && !(zone == "Europe/London" && h == 2) {
			t.Fatalf("%s: audit fires at %v", zone, fire.In(loc))
		}
		last := day.AddDate(0, 0, -1).Add(3 * time.Hour)
		if kind, ok := decideKind(w, auditAt, fire, last); !ok || kind != audit.Nightly {
			t.Errorf("%s spring: got %v %v at %v, want Nightly", zone, kind, ok, fire.In(loc))
		}
	}
	// Fall back (2027-11-07 in America/Toronto): the repeated 01:30 runs once.
	loc, _ := time.LoadLocation("America/Toronto")
	w := schedule.Window{Start: "01:00", End: "05:00", Loc: loc}
	auditAt := schedule.Daily("01:30", loc)
	first := time.Date(2027, 11, 7, 5, 31, 0, 0, time.UTC) // 01:31 EDT
	second := first.Add(time.Hour)                         // 01:31 EST
	prev := first.Add(-24 * time.Hour)
	if kind, ok := decideKind(w, auditAt, first, prev); !ok || kind != audit.Nightly {
		t.Errorf("fall first pass: %v %v", kind, ok)
	}
	if kind, ok := decideKind(w, auditAt, second, first); !ok || kind != audit.Recheck {
		t.Errorf("fall repeated hour after a nightly: %v %v, want Recheck", kind, ok)
	}
}

// auditEnv is an AuditService wired to fakes: a fake directory with the
// rotate and scope groups registered in a real state.db, a real audit.db,
// and a recording audit.Run.
type auditEnv struct {
	svc   *AuditService
	dir   *ad.Fake
	bus   *recEmitter
	now   time.Time
	kinds []audit.RunKind
	deps  []audit.Deps
	sum   audit.Summary
	err   error
	picks int
}

func newAuditEnv(t *testing.T) *auditEnv {
	t.Helper()
	root := t.TempDir()
	p := Paths{Root: root}
	mkdirs(t, root)
	dir := ad.NewFake()
	dir.AddGroup(rotateDN)
	dir.AddGroup(baselineDN)

	e := &auditEnv{dir: dir, bus: &recEmitter{}, now: at(1, 35)}
	s := NewAuditService(testConfig(), p, e.bus, time.UTC, t.Logf)
	s.Now = func() time.Time { return e.now }
	s.PickDC = func(context.Context, string, string, []string) (string, error) {
		e.picks++
		return "dc1.corp.contoso.com", nil
	}
	s.OpenDir = func(context.Context, string, string) (ad.Directory, error) { return dir, nil }
	s.OpenStore = func(string) (*hashstore.Store, error) { return nil, errors.New("no store") }
	s.PrevManifest = func(string) (*hashstore.Manifest, error) { return nil, nil }
	s.OpenRepl = func(context.Context, string, string, string, [32]byte) (drsr.Replicator, error) {
		t.Fatal("replicator opened without a store")
		return nil, nil
	}
	s.Run = func(_ context.Context, d audit.Deps, k audit.RunKind) (audit.Summary, error) {
		e.kinds = append(e.kinds, k)
		e.deps = append(e.deps, d)
		return e.sum, e.err
	}
	e.svc = s
	return e
}

func TestAuditRunOnceNightlyThenRecheck(t *testing.T) {
	e := newAuditEnv(t)
	ctx := context.Background()
	if err := e.svc.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	e.now = at(2, 30)
	if err := e.svc.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(e.kinds) != 2 || e.kinds[0] != audit.Nightly || e.kinds[1] != audit.Recheck {
		t.Fatalf("kinds %v, want [nightly recheck]", e.kinds)
	}
	d := e.deps[0]
	if d.RotateGroupDN != rotateDN || len(d.ScopeGroupDNs) != 1 || d.ScopeGroupDNs[0] != baselineDN {
		t.Fatalf("groups: %q %q", d.RotateGroupDN, d.ScopeGroupDNs)
	}
	if d.AllowTestStore || d.MaxStoreAge != 7*24*time.Hour || d.Store != nil || d.Repl != nil {
		t.Fatalf("deps: %+v", d)
	}
	if d.ReportDir != filepath.Join(e.svc.Paths.Root, "reports") {
		t.Fatalf("report dir %q", d.ReportDir)
	}
	if e.picks != 2 {
		t.Fatalf("PickDC called %d times for 2 runs", e.picks)
	}
	adb, err := state.OpenAudit(e.svc.Paths.AuditDB(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer adb.Close()
	if last, err := adb.LastNightly(); err != nil || !last.Equal(at(1, 35)) {
		t.Fatalf("last nightly %v %v", last, err)
	}
	// Every run publishes the snapshot the sync service reads instead.
	snap, err := state.ReadSnapshot(e.svc.Paths.Snapshot(), e.svc.Now())
	if err != nil || !snap.LastNightly.Equal(at(1, 35)) || snap.Mode != state.ModeReportOnly {
		t.Fatalf("snapshot %+v %v", snap, err)
	}
}

func TestAuditFailedNightlyIsRetried(t *testing.T) {
	e := newAuditEnv(t)
	e.err = audit.ErrStoreInvalid
	if err := e.svc.RunOnce(context.Background()); !errors.Is(err, audit.ErrStoreInvalid) {
		t.Fatalf("err %v", err)
	}
	e.err, e.now = nil, at(2, 30)
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.kinds[1] != audit.Nightly {
		t.Fatalf("second run %v, want nightly retry", e.kinds[1])
	}
}

// I-1: a nightly that could not read its scope or rotate group is not a
// completed nightly: the nightly watch keeps firing and the next run in the
// window retries it.
func TestAuditBlindNightlyNotRecorded(t *testing.T) {
	e := newAuditEnv(t)
	e.sum = audit.Summary{Partial: true, Blind: true, Errors: 1}
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	adb, err := state.OpenAudit(e.svc.Paths.AuditDB(), true)
	if err != nil {
		t.Fatal(err)
	}
	last, err := adb.LastNightly()
	adb.Close()
	if err != nil || !last.IsZero() {
		t.Fatalf("blind nightly recorded: %v %v", last, err)
	}
	e.sum, e.now = audit.Summary{}, at(2, 30)
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.kinds[1] != audit.Nightly {
		t.Fatalf("second run %v, want nightly retry", e.kinds[1])
	}
}

// A paused nightly still ran: it is recorded as the last nightly, so the
// sync raises no missed-window alert and the next run is not a nightly
// retry. (audit.Run itself writes nothing while paused.)
func TestAuditPausedNightlyRecorded(t *testing.T) {
	e := newAuditEnv(t)
	adb, err := state.OpenAudit(e.svc.Paths.AuditDB(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := adb.SetPause(state.PauseState{Since: e.now.Add(-time.Hour), Until: e.now.Add(6 * time.Hour), By: "alice", Reason: "change freeze"}); err != nil {
		t.Fatal(err)
	}
	adb.Close()
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	adb, err = state.OpenAudit(e.svc.Paths.AuditDB(), true)
	if err != nil {
		t.Fatal(err)
	}
	last, err := adb.LastNightly()
	adb.Close()
	if err != nil || !last.Equal(at(1, 35)) {
		t.Fatalf("paused nightly not recorded: %v %v", last, err)
	}
	snap, err := state.ReadSnapshot(e.svc.Paths.Snapshot(), e.svc.Now())
	if err != nil || snap.Pause == nil {
		t.Fatalf("snapshot after a paused run: %+v %v", snap, err)
	}
}

func TestAuditOutsideWindow(t *testing.T) {
	e := newAuditEnv(t)
	e.now = at(12, 0)
	if err := e.svc.RunOnce(context.Background()); !errors.Is(err, ErrOutsideWindow) {
		t.Fatalf("err %v", err)
	}
	if len(e.kinds) != 0 || e.picks != 0 {
		t.Fatal("ran outside the window")
	}
	if ev := e.bus.byID(events.EvRunMissedWindow); len(ev) != 1 || ev[0].Fields["job"] != "audit" {
		t.Fatalf("1302: %+v", ev)
	}
}

func TestAuditPrivilegedLookupFailureAlertsEveryRun(t *testing.T) {
	e := newAuditEnv(t)
	e.sum = audit.Summary{Partial: true, PrivilegedLookupFailed: true, Errors: 2}
	for i := 0; i < 2; i++ {
		if err := e.svc.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	ev := e.bus.byID(events.EvPrivLookupFail)
	if len(ev) != 2 || ev[0].Severity != 7 || ev[0].Fields["errors"] != "2" {
		t.Fatalf("1303: %+v", ev)
	}
	// Cleared: no more alerts.
	e.sum = audit.Summary{Clean: true}
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(e.bus.byID(events.EvPrivLookupFail)); n != 2 {
		t.Fatalf("%d 1303 events after the lookup recovered", n)
	}
	// The event survives hashed/none account-name modes.
	if got := events.ApplyNames(ev[0], "none", nil); got.Fields["errors"] != "2" {
		t.Fatalf("errors field dropped: %v", got.Fields)
	}
}

func TestAuditIgnoresRegistryForGroups(t *testing.T) {
	e := newAuditEnv(t)
	// state.db (writable by the sync identity) points the scope name at
	// another group: the audit must not follow it.
	other := e.dir.AddGroup("CN=Domain Users,CN=Users," + testDomainDN)
	st, err := state.OpenState(e.svc.Paths.StateDB())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Register(syncer.KindGroup, "PSO-Baseline", other, false); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := e.deps[0]; d.RotateGroupDN != rotateDN || len(d.ScopeGroupDNs) != 1 || d.ScopeGroupDNs[0] != baselineDN {
		t.Fatalf("groups: %q %q", d.RotateGroupDN, d.ScopeGroupDNs)
	}
}

func TestAuditAmbiguousGroupRefused(t *testing.T) {
	e := newAuditEnv(t)
	e.dir.AddGroup("CN=PSO-Baseline,OU=Elsewhere," + testDomainDN)
	if err := e.svc.RunOnce(context.Background()); !errors.Is(err, ad.ErrAmbiguous) {
		t.Fatalf("err %v", err)
	}
	if len(e.kinds) != 0 {
		t.Fatal("audit ran with an ambiguous scope group")
	}
	if ev := e.bus.byID(events.EvStoreInvalid); len(ev) != 1 || ev[0].Fields["detail"] != "group_not_found" {
		t.Fatalf("1300: %+v", ev)
	}
}

func TestAuditMissingGroupFails(t *testing.T) {
	e := newAuditEnv(t)
	e.svc.Cfg.Domains[0].Audit.Scope = []string{"PSO-Missing"}
	if err := e.svc.RunOnce(context.Background()); !errors.Is(err, ad.ErrNotFound) {
		t.Fatalf("ran with a missing scope group: %v", err)
	}
	if ev := e.bus.byID(events.EvStoreInvalid); len(ev) != 1 || ev[0].Fields["detail"] != "group_not_found" {
		t.Fatalf("1300: %+v", ev)
	}
	if len(e.kinds) != 0 {
		t.Fatal("audit.Run called")
	}
	if ev := e.bus.byID(events.EvJobEnd); len(ev) != 1 || ev[0].Fields["reason"] != "setup_groups" {
		t.Fatalf("1001: %+v", ev)
	}
}

// mkdirs creates the state layout that apply would create.
func mkdirs(t *testing.T, root string) {
	t.Helper()
	for _, d := range []string{filepath.Join("state", "sync"), filepath.Join("state", "audit"), "reports"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// managedBlob builds an MSDS-MANAGEDPASSWORD_BLOB holding pw as the current password.
func managedBlob(pw []byte) []byte {
	cur := 16
	query := cur + len(pw) + 2
	blob := make([]byte, query+16)
	binary.LittleEndian.PutUint16(blob[0:], 1)
	binary.LittleEndian.PutUint32(blob[4:], uint32(len(blob)))
	binary.LittleEndian.PutUint16(blob[8:], uint16(cur))
	binary.LittleEndian.PutUint16(blob[12:], uint16(query))
	copy(blob[cur:], pw)
	return blob
}

func TestOpenReplicatorUsesOwnGMSAKey(t *testing.T) {
	e := newAuditEnv(t)
	pw := make([]byte, 256)
	for i := range pw {
		pw[i] = byte(i*7 + 3)
	}
	e.dir.SetManagedPassword("gmsa-hibp-aud$", managedBlob(pw))
	want, err := gmsa.DeriveKeys(pw, "gmsa-hibp-aud", testRealm)
	if err != nil {
		t.Fatal(err)
	}
	var gotPrincipal, gotServer string
	var gotKey [32]byte
	e.svc.OpenRepl = func(_ context.Context, server, realm, principal string, key [32]byte) (drsr.Replicator, error) {
		gotServer, gotPrincipal, gotKey = server, principal, key
		return drsr.NewFake(nil), nil
	}
	r, err := e.svc.openReplicator(context.Background(), e.dir, "dc1.corp.contoso.com", e.svc.Cfg.Domain(), 1)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	if gotServer != "dc1.corp.contoso.com" || gotPrincipal != "gmsa-hibp-aud$@CORP.CONTOSO.COM" || gotKey != want.AES256 {
		t.Fatalf("server %q principal %q key match %v", gotServer, gotPrincipal, gotKey == want.AES256)
	}

	// An unusable blob fails closed.
	e.dir.SetManagedPassword("gmsa-hibp-aud$", nil)
	if _, err := e.svc.openReplicator(context.Background(), e.dir, "dc1", e.svc.Cfg.Domain(), 1); err == nil {
		t.Fatal("opened with an unreadable blob")
	}
}

// TestAuditSetupFailuresAlert: every setup failure is an alert (severity 7
// or more) the sync service relays by email, not only a 1001.
func TestAuditSetupFailuresAlert(t *testing.T) {
	cases := []struct {
		name   string
		break_ func(e *auditEnv)
		detail string
	}{
		{"ledger", func(e *auditEnv) {
			e.svc.OpenLedger = func(string) (*state.AuditDB, error) { return nil, errors.New("locked") }
		}, "setup_ledger"},
		{"dc", func(e *auditEnv) {
			e.svc.PickDC = func(context.Context, string, string, []string) (string, error) { return "", errors.New("no DC") }
		}, "setup_dc"},
		{"ldap", func(e *auditEnv) {
			e.svc.OpenDir = func(context.Context, string, string) (ad.Directory, error) { return nil, errors.New("bind failed") }
		}, "setup_ldap"},
		{"groups", func(e *auditEnv) { e.svc.Cfg.Domains[0].Audit.Scope = []string{"PSO-Missing"} }, "group_not_found"},
		{"traceback", func(e *auditEnv) {
			e.svc.Getenv = func(k string) string {
				if k == "GOTRACEBACK" {
					return "crash"
				}
				return ""
			}
		}, "traceback_unsafe"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newAuditEnv(t)
			c.break_(e)
			if err := e.svc.RunOnce(context.Background()); err == nil {
				t.Fatal("RunOnce succeeded")
			}
			if len(e.kinds) != 0 {
				t.Fatal("audit.Run called")
			}
			ev := e.bus.byID(events.EvStoreInvalid)
			if len(ev) != 1 || ev[0].Fields["detail"] != c.detail || ev[0].Severity < 7 {
				t.Fatalf("1300: %+v", ev)
			}
		})
	}
}

func TestTracebackUnsafe(t *testing.T) {
	for v, want := range map[string]bool{
		"": false, "none": false, "single": false, "all": false, "system": false, "2": false,
		"crash": true, "wer": true, "CRASH": true, " wer ": true,
	} {
		if got := tracebackUnsafe(v); got != want {
			t.Errorf("tracebackUnsafe(%q) = %v, want %v", v, got, want)
		}
	}
}

// connDir counts Close calls on one connection to the fake directory.
type connDir struct {
	*ad.Fake
	id     int
	closed int
}

func (c *connDir) Close() error { c.closed++; return nil }

// The audit gets a fresh LDAP connection for its write phase (I-7): the
// scan connection may have been dropped by the DC while idle.
func TestAuditReconnectsForWrites(t *testing.T) {
	e := newAuditEnv(t)
	var conns []*connDir
	e.svc.OpenDir = func(context.Context, string, string) (ad.Directory, error) {
		c := &connDir{Fake: e.dir, id: len(conns) + 1}
		conns = append(conns, c)
		return c, nil
	}
	var scanConn, writeConn ad.Directory
	e.svc.Run = func(ctx context.Context, d audit.Deps, k audit.RunKind) (audit.Summary, error) {
		scanConn = d.Dir
		if d.Reconnect == nil {
			t.Fatal("audit.Deps.Reconnect not set")
		}
		nd, err := d.Reconnect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		writeConn = nd
		if conns[0].closed != 1 {
			t.Fatalf("scan connection closed %d times at reconnect, want 1", conns[0].closed)
		}
		return audit.Summary{}, nil
	}
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(conns) != 2 || scanConn != ad.Directory(conns[0]) || writeConn != ad.Directory(conns[1]) {
		t.Fatalf("connections: %d opened, scan %v write %v", len(conns), scanConn, writeConn)
	}
	if conns[0].closed != 1 || conns[1].closed != 1 {
		t.Fatalf("close counts: scan %d write %d, want 1 each", conns[0].closed, conns[1].closed)
	}
}
