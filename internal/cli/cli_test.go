package cli

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

const (
	testDomainDN = "DC=corp,DC=contoso,DC=com"
	staffOU      = "OU=Staff," + testDomainDN
)

// harness is a CLI environment made of fakes: nothing here reaches a real
// directory, host or service.
type harness struct {
	t          *testing.T
	e          *env
	out, err   bytes.Buffer
	root       string
	adm        *ad.FakeAdmin
	host       *plan.FakeHost
	events     []events.Event
	now        time.Time
	started    int
	secret     string
	pipe       *service.Handler
	pipeDown   int // dial failures left before the pipe answers
	syncStarts int
	// syncStopped makes the fake adhibp-sync stopped: restartSync then
	// restarts nothing. syncRestarts counts restarts of the running
	// service; restartErr is what they return.
	syncStopped  bool
	syncRestarts int
	restartErr   error
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, root: t.TempDir(), now: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	h.adm = ad.NewFakeAdmin(testDomainDN)
	h.adm.AddPrincipal("PWAUDIT01$")
	h.adm.AddOU(staffOU)
	h.adm.SetKDSKeys(ad.KDSKey{Created: h.now.Add(-30 * 24 * time.Hour), UseStart: h.now.Add(-30 * 24 * time.Hour)})
	h.host = plan.NewFakeHost()
	h.host.RootDir = h.root // keeps the registry file inside the test directory
	h.e = &env{
		out: &h.out, errOut: &h.err, in: strings.NewReader(""),
		now:    func() time.Time { return h.now },
		caller: func() string { return `CORP\tester` },
		emit:   func(ev events.Event) { h.events = append(h.events, ev) },
		pickDC: func(context.Context, string, string, []string) (string, error) { return "dc1.corp.contoso.com", nil },
		replDC: func(context.Context, string, string, string) (string, error) { return "dc7.corp.contoso.com", nil },
		openAdmin: func(context.Context, string, string) (ad.Admin, error) {
			return h.adm, nil
		},
		newHost: func(string) (plan.Host, error) { return psoDiskHost{h.host, h.paths().PSODir()}, nil },
		readDesired: func(path string) (drift.Desired, error) {
			fp, ok := h.host.Paths[path]
			if !ok {
				return drift.Desired{}, os.ErrNotExist
			}
			var d drift.Desired
			if err := json.Unmarshal(fp.Data, &d); err != nil {
				return d, err
			}
			if d.Format != drift.FormatVersion {
				return d, errors.New("other format")
			}
			return d, nil
		},
		checkLDAPS: func(context.Context, string) error { return nil },
		joined:     func() (string, error) { return "corp.contoso.com", nil },
		readSecret: func(string) (string, error) { return "s3cret-pass", nil },
		startAudit: func(context.Context) error { h.started++; return nil },
		isTTY:      func() bool { return false },
		startSync:  func(context.Context) error { h.syncStarts++; h.pipeDown = 0; return nil },
		sleep:      func(time.Duration) {},
		restartSync: func(context.Context) (bool, error) {
			if h.syncStopped {
				return false, nil
			}
			h.syncRestarts++
			return h.restartErr == nil, h.restartErr
		},
		dialPipe: func() (io.ReadWriteCloser, error) {
			if h.pipe == nil || h.pipeDown > 0 {
				return nil, os.ErrNotExist
			}
			c, s := net.Pipe()
			go func() {
				defer s.Close()
				_ = h.pipe.Serve(context.Background(), s, service.Caller{Name: `CORP\tester`, Admin: true})
			}()
			return c, nil
		},
	}
	return h
}

// run executes fn with fresh output buffers.
// psoDiskHost is the fake host that also writes the files of state\pso to
// disk when that folder exists there: the CLI and adhibp-pso read them from
// disk.
type psoDiskHost struct {
	*plan.FakeHost
	dir string
}

func (h psoDiskHost) WriteFileAtomic(path, sddl string, b []byte) error {
	if err := h.FakeHost.WriteFileAtomic(path, sddl, b); err != nil {
		return err
	}
	if filepath.Dir(path) != h.dir {
		return nil
	}
	if _, err := os.Stat(h.dir); err != nil {
		return nil
	}
	return os.WriteFile(path, b, 0o600)
}

func (h *harness) reset() { h.out.Reset(); h.err.Reset(); h.events = nil }

func (h *harness) ids() []int {
	var ids []int
	for _, ev := range h.events {
		ids = append(ids, ev.ID)
	}
	return ids
}

func (h *harness) event(id int) *events.Event {
	for i := range h.events {
		if h.events[i].ID == id {
			return &h.events[i]
		}
	}
	return nil
}

func (h *harness) paths() service.Paths { return service.Paths{Root: h.root} }

// writeConfig writes a valid config for the harness domain, built by the same
// code `init` uses.
func (h *harness) writeConfig(mut func(*initOptions)) {
	h.t.Helper()
	o := defaultInitOptions()
	o.Domain, o.Timezone, o.Host = "corp.contoso.com", "UTC", "PWAUDIT01$"
	o.IncludeOUs = []string{staffOU}
	if mut != nil {
		mut(&o)
	}
	cfg, err := buildConfig(&o)
	if err != nil {
		h.t.Fatal(err)
	}
	b, err := marshalConfig(cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := writeNew(h.paths().Config(), b, true); err != nil {
		h.t.Fatal(err)
	}
}

// newLedger creates audit.db as apply would.
func (h *harness) newLedger() *state.AuditDB {
	h.t.Helper()
	p := h.paths().AuditDB()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	db, err := state.OpenAudit(p, false)
	if err != nil {
		h.t.Fatal(err)
	}
	return db
}

func (h *harness) addUser(sam string, n byte) ad.User {
	u := ad.User{GUID: ad.GUID{0xC0, n}, SAM: sam, DN: "CN=" + sam + "," + staffOU, Enabled: true}
	h.adm.AddUser(u)
	return u
}

func (h *harness) args(a ...string) []string { return append([]string{"--root", h.root}, a...) }

// sargs is args for commands that take a subcommand first.
func (h *harness) sargs(sub string, a ...string) []string {
	return append([]string{sub, "--root", h.root}, a...)
}

func TestExceptionRequiresFields(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	h.addUser("alice", 1)
	cases := map[string][]string{
		"--owner":   {"add", "alice", "--reason", "legacy app", "--expires", "30d"},
		"--reason":  {"add", "alice", "--owner", "ops", "--expires", "30d"},
		"--expires": {"add", "alice", "--owner", "ops", "--reason", "legacy app"},
	}
	for missing, a := range cases {
		h.reset()
		if code := runException(h.sargs(a[0], a[1:]...), h.e); code != 2 {
			t.Errorf("without %s: exit %d, want 2", missing, code)
		}
		if !strings.Contains(h.err.String(), missing) {
			t.Errorf("without %s: stderr %q does not name it", missing, h.err.String())
		}
		if len(h.events) != 0 {
			t.Errorf("without %s: events emitted %v", missing, h.ids())
		}
	}
	h.reset()
	if code := runException(h.sargs("add", "alice", "--owner", "ops", "--reason", "legacy app", "--expires", "90d"), h.e); code != 0 {
		t.Fatalf("valid exception: exit %d: %s", code, h.err.String())
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["caller"] != `CORP\tester` || ev.Fields["reason"] != "legacy app" ||
		ev.Fields["action"] != "exception_add" || ev.Account != "alice" {
		t.Fatalf("1900 = %+v", ev)
	}
	db, _ := state.OpenAudit(h.paths().AuditDB(), true)
	defer db.Close()
	xs, _ := db.Exceptions(h.now)
	if len(xs) != 1 || xs[0].Owner != "ops" {
		t.Fatalf("exceptions = %+v", xs)
	}
}

func TestExceptionRejectsOver365(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	h.addUser("alice", 1)
	for _, exp := range []string{"366d", "400d", "2028-01-01"} {
		h.reset()
		code := runException(h.sargs("add", "alice", "--owner", "ops", "--reason", "r", "--expires", exp), h.e)
		if code == 0 || !strings.Contains(h.err.String(), "365 days") {
			t.Errorf("--expires %s: exit %d, stderr %q", exp, code, h.err.String())
		}
		if len(h.events) != 0 {
			t.Errorf("--expires %s emitted %v", exp, h.ids())
		}
	}
	for _, exp := range []string{"365d", "2027-12-04", "2026-12-31"} {
		h.reset()
		if code := runException(h.sargs("add", "alice", "--owner", "ops", "--reason", "r", "--expires", exp), h.e); code != 0 {
			t.Errorf("--expires %s: exit %d: %s", exp, code, h.err.String())
		}
	}
	if _, err := parseExpiry("yesterday", h.now); err == nil {
		t.Error("garbage expiry accepted")
	}
	if _, err := parseExpiry("2026-12-03", h.now); err == nil {
		t.Error("past date accepted")
	}
}

func TestRunAuditOutsideWindowRequiresReason(t *testing.T) {
	h := newHarness(t) // 12:00 UTC; the window is 01:00-05:00
	h.writeConfig(nil)
	h.newLedger().Close() // apply creates state\audit

	for name, a := range map[string][]string{
		"in window flag missing":   {"audit", "-m", "why"},
		"flag without a reason":    {"audit", "--outside-window"},
		"no reason, no flag":       {"audit"},
		"flag with a blank reason": {"audit", "--outside-window", "-m", "  "},
	} {
		h.reset()
		if code := runRun(h.sargs(a[0], a[1:]...), h.e); code != 2 {
			t.Errorf("%s: exit %d, want 2 (%s)", name, code, h.err.String())
		}
		if msg := h.err.String(); !strings.Contains(msg, "-m") && !strings.Contains(msg, "window") {
			t.Errorf("%s: stderr %q names neither the window nor -m", name, msg)
		}
		if _, err := os.Stat(h.paths().Override()); err == nil {
			t.Errorf("%s: an override was written", name)
		}
	}
	if h.started != 0 {
		t.Fatalf("service started %d times without authorisation", h.started)
	}
	h.reset()
	var seen service.Override
	h.e.startAudit = func(context.Context) error {
		h.started++
		// The override must be on disk before the service starts.
		b, err := os.ReadFile(h.paths().Override())
		if err != nil {
			t.Fatalf("no override when the service started: %v", err)
		}
		return json.Unmarshal(b, &seen)
	}
	if code := runRun(h.sargs("audit", "--outside-window", "-m", "month-end recheck"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if seen.Reason != "month-end recheck" || seen.Caller != `CORP\tester` || seen.Expires.Sub(seen.Created) > time.Hour || seen.Nonce == "" {
		t.Fatalf("override = %+v", seen)
	}
	ev := h.event(events.EvAdminAction)
	if h.started != 1 || ev == nil || ev.Fields["detail"] != "outside_window" || ev.Fields["reason"] != "month-end recheck" {
		t.Fatalf("started=%d 1900=%+v", h.started, ev)
	}
	// If the service cannot be started the override is withdrawn.
	h.e.startAudit = func(context.Context) error { return os.ErrPermission }
	h.reset()
	if code := runRun(h.sargs("audit", "--outside-window", "-m", "again"), h.e); code == 0 {
		t.Fatal("start failure reported as success")
	}
	if _, err := os.Stat(h.paths().Override()); err == nil {
		t.Fatal("an override was left behind after a failed start")
	}
	h.e.startAudit = func(context.Context) error { h.started++; return nil }
	// Inside the window the flag is not needed.
	h.now = time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC)
	h.reset()
	if code := runRun(h.sargs("audit", "-m", "nightly catch-up"), h.e); code != 0 || h.started != 2 {
		t.Fatalf("in window: exit %d started %d: %s", code, h.started, h.err.String())
	}
}

func TestEnforceOnEmits1910And1900(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	if code := runEnforce(h.sargs("on"), h.e); code != 2 || len(h.events) != 0 {
		t.Fatalf("without -m: exit %d events %v", code, h.ids())
	}
	if code := runEnforce(h.sargs("on", "-m", "cutover approved"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	e1910, e1900 := h.event(events.EvEnforceMode), h.event(events.EvAdminAction)
	if e1910 == nil || e1900 == nil {
		t.Fatalf("events = %v", h.ids())
	}
	if f := e1910.Fields; f["from"] != "report-only" || f["to"] != "enforced" || f["caller"] != `CORP\tester` {
		t.Fatalf("1910 fields = %v", f)
	}
	if f := e1900.Fields; f["caller"] != `CORP\tester` || f["reason"] != "cutover approved" || f["action"] != "enforce_on" {
		t.Fatalf("1900 fields = %v", f)
	}
	db, _ := state.OpenAudit(h.paths().AuditDB(), true)
	defer db.Close()
	if m, _, _ := db.Mode(); m != state.ModeEnforced {
		t.Fatalf("mode = %s", m)
	}
	h.reset()
	if code := runEnforce(h.sargs("off", "-m", "rollback"), h.e); code != 0 {
		t.Fatal(h.err.String())
	}
	if f := h.event(events.EvEnforceMode).Fields; f["from"] != "enforced" || f["to"] != "report-only" {
		t.Fatalf("1910 fields = %v", f)
	}
}

func TestEnforceAutoSetsTheLedgerAndSnapshot(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	if code := runEnforce(h.sargs("auto"), h.e); code != 2 || len(h.events) != 0 {
		t.Fatalf("without -m: exit %d events %v", code, h.ids())
	}
	if code := runEnforce(h.sargs("auto", "-m", "start the clean-run count"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	e1910, e1900 := h.event(events.EvEnforceMode), h.event(events.EvAdminAction)
	if e1910 == nil || e1900 == nil {
		t.Fatalf("events = %v", h.ids())
	}
	if f := e1910.Fields; f["from"] != "report-only" || f["to"] != "auto" || f["caller"] != `CORP\tester` {
		t.Fatalf("1910 fields = %v", f)
	}
	if f := e1900.Fields; f["action"] != "enforce_auto" || f["reason"] != "start the clean-run count" {
		t.Fatalf("1900 fields = %v", f)
	}
	db, err := state.OpenAudit(h.paths().AuditDB(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if m, _, _ := db.Mode(); m != state.ModeAuto {
		t.Fatalf("ledger mode = %s", m)
	}
	// The sync learns the mode from snapshot.json: it is refreshed at once,
	// so the sync leaves dry-run without waiting for the next audit.
	snap, err := state.ReadSnapshot(h.paths().Snapshot(), h.now)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Mode != state.ModeAuto {
		t.Fatalf("snapshot mode = %s", snap.Mode)
	}
}

// enforce off must not leave the sync service writing groups: when
// snapshot.json cannot be rewritten, the command removes it (a missing
// snapshot means a dry sync) and exits 0 only if that worked.
func TestEnforceOffRemovesSnapshotWhenRefreshFails(t *testing.T) {
	h := newHarness(t)
	h.newLedger().Close() // no config: the refresh cannot resolve the sync gMSA
	writeEnforcedSnapshot(t, h)
	if code := runEnforce(h.sargs("off", "-m", "rollback"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if _, err := os.Stat(h.paths().Snapshot()); !os.IsNotExist(err) {
		t.Fatalf("snapshot.json still present (stat err %v)", err)
	}
	if !strings.Contains(h.err.String(), "removed") {
		t.Fatalf("stderr does not say the snapshot was removed: %s", h.err.String())
	}
}

func TestEnforceOffFailsLoudlyWhenSnapshotCannotBeRemoved(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	// A non-empty directory at the snapshot path: neither the atomic rename
	// nor the removal can replace it.
	if err := os.MkdirAll(filepath.Join(h.paths().Snapshot(), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	code := runEnforce(h.sargs("off", "-m", "rollback"), h.e)
	if code != 1 {
		t.Fatalf("exit %d, want 1: %s", code, h.err.String())
	}
	if !strings.Contains(h.err.String(), service.SyncServiceName) {
		t.Fatalf("stderr does not tell the admin to stop the sync service: %s", h.err.String())
	}
	// The ledger change stands and is still reported.
	if h.event(events.EvEnforceMode) == nil {
		t.Fatalf("events = %v", h.ids())
	}
}

func TestEnforceOnExitsNonZeroWhenRefreshFails(t *testing.T) {
	h := newHarness(t)
	h.newLedger().Close() // no config
	code := runEnforce(h.sargs("on", "-m", "cutover"), h.e)
	if code != 1 {
		t.Fatalf("exit %d, want 1: %s", code, h.err.String())
	}
	if !strings.Contains(h.err.String(), "dry") {
		t.Fatalf("stderr does not say the sync stays dry: %s", h.err.String())
	}
}

func writeEnforcedSnapshot(t *testing.T, h *harness) {
	t.Helper()
	db, err := state.OpenAudit(h.paths().AuditDB(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetMode(state.ModeEnforced, "test", "setup"); err != nil {
		t.Fatal(err)
	}
	snap, err := db.Snapshot(h.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(h.paths().Snapshot()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := state.WriteSnapshot(h.paths().Snapshot(), snap, nil); err != nil {
		t.Fatal(err)
	}
}

func TestUnflagEmits1101(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	rotate := h.adm.AddGroupNamed("PSO-Rotate", testDomainDN)
	_ = rotate
	u := h.addUser("alice", 1)
	rotateDN := "CN=PSO-Rotate," + testDomainDN
	h.adm.AddMember(rotateDN, u.GUID)
	db := h.newLedger()
	if err := db.Flag(state.Flag{GUID: u.GUID, SAM: "alice", FlaggedAt: h.now.Add(-24 * time.Hour), OrigPwdLastSet: 132000000000000000,
		ExpiresAt: h.now.Add(13 * 24 * time.Hour), Status: state.StatusFlagged}); err != nil {
		t.Fatal(err)
	}
	db.Close()

	if code := runUnflag(h.args("alice"), h.e); code != 2 {
		t.Fatalf("without -m: exit %d", code)
	}
	h.reset()
	if code := runUnflag(h.args("alice", "-m", "false positive, ticket 123"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	ev := h.event(events.EvCleared)
	if ev == nil || ev.Account != "alice" || ev.Fields["pwdLastSet_original"] != "132000000000000000" || ev.Fields["reason"] != "admin_unflag" {
		t.Fatalf("1101 = %+v", ev)
	}
	if a := h.event(events.EvAdminAction); a == nil || a.Fields["reason"] != "false positive, ticket 123" || a.Fields["action"] != "unflag" || a.Account != "alice" {
		t.Fatalf("1900 = %+v", a)
	}
	members, _ := h.adm.DirectMembers(context.Background(), rotateDN)
	if len(members) != 0 {
		t.Fatalf("alice is still in the rotate group: %v", members)
	}
	db, _ = state.OpenAudit(h.paths().AuditDB(), true)
	defer db.Close()
	if fl, _ := db.FlagOf(u.GUID); fl == nil || fl.Status != state.StatusClosed || fl.CloseReason != "admin_unflag" {
		t.Fatalf("flag = %+v", fl)
	}
	// A second unflag finds nothing to do.
	h.reset()
	if code := runUnflag(h.args("alice", "-m", "again"), h.e); code == 0 || len(h.events) != 0 {
		t.Fatalf("second unflag: exit %d events %v", code, h.ids())
	}
}

// M-11: unflag says when the password stays expired (pwdLastSet = 0, for
// example after unexpire_failed): removing the flag does not restore it.
func TestUnflagShowsPasswordLeftExpired(t *testing.T) {
	for _, c := range []struct {
		name string
		pls  int64
		note bool
	}{{"at zero", 0, true}, {"normal", 132000000000000000, false}} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.writeConfig(nil)
			h.adm.AddGroupNamed("PSO-Rotate", testDomainDN)
			u := ad.User{GUID: ad.GUID{0xC0, 1}, SAM: "alice", DN: "CN=alice," + staffOU, Enabled: true, PwdLastSet: c.pls}
			h.adm.AddUser(u)
			h.adm.AddMember("CN=PSO-Rotate,"+testDomainDN, u.GUID)
			db := h.newLedger()
			if err := db.Flag(state.Flag{GUID: u.GUID, SAM: "alice", FlaggedAt: h.now, OrigPwdLastSet: 132000000000000000,
				ExpiresAt: h.now, Status: state.StatusFlagged}); err != nil {
				t.Fatal(err)
			}
			db.Close()
			if code := runUnflag(h.args("alice", "-m", "false positive"), h.e); code != 0 {
				t.Fatalf("exit %d: %s", code, h.err.String())
			}
			got := strings.Contains(h.out.String(), "must change it at next sign-in")
			if got != c.note {
				t.Fatalf("note=%v, want %v:\n%s", got, c.note, h.out.String())
			}
		})
	}
}

// M-11: status <user> shows a password left expired (pwdLastSet = 0).
func TestStatusUserShowsMustChange(t *testing.T) {
	h := newHarness(t)
	h.pipe = &service.Handler{
		User: func(_ context.Context, sam string) (service.UserStatus, error) {
			return service.UserStatus{User: sam, Flagged: true, Status: "flagged", FlaggedAt: h.now, Deadline: h.now, MustChange: true}, nil
		},
	}
	if code := runStatus(h.args("alice"), h.e); code != 0 || !strings.Contains(h.out.String(), "password expired: must change at next sign-in") {
		t.Fatalf("exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
	h.pipe.User = func(_ context.Context, sam string) (service.UserStatus, error) {
		return service.UserStatus{User: sam, MustChange: true}, nil
	}
	h.reset()
	if code := runStatus(h.args("bob"), h.e); code != 0 || !strings.Contains(h.out.String(), "bob: not flagged; password expired: must change at next sign-in") {
		t.Fatalf("exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
}

func initArgs(h *harness, extra ...string) []string {
	return h.args(append([]string{"--domain", "corp.contoso.com", "--timezone", "America/Vancouver",
		"--include-ou", staffOU, "--host", "PWAUDIT01$", "-m", "initial setup"}, extra...)...)
}

func TestInitUnattendedWritesReportOnly(t *testing.T) {
	h := newHarness(t)
	h.addUser("alice", 1)
	if code := runInit(initArgs(h), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	cfg, err := config.Load(h.paths().Config())
	if err != nil {
		t.Fatalf("written config does not load: %v", err)
	}
	d := cfg.Domain()
	if d.Enforcement.Mode != "report-only" || cfg.Hashes.Mode != "full" || d.Audit.GraceDays != 14 {
		t.Fatalf("mode=%q hashes=%q grace=%d", d.Enforcement.Mode, cfg.Hashes.Mode, d.Audit.GraceDays)
	}
	if b := d.Policies.Baseline; b.MinLength != 15 || b.Complexity || b.MaxAge != 0 {
		t.Fatalf("NIST preset = %+v", b)
	}
	// init writes the replication keys explicitly (test-run fix items 1, 2).
	raw, _ := os.ReadFile(h.paths().Config())
	if !strings.Contains(string(raw), "replicate: nearest") || !strings.Contains(string(raw), "replication_concurrency: 4") {
		t.Fatalf("init did not write dc.replicate / audit.replication_concurrency:\n%s", raw)
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["action"] != "init" {
		t.Fatalf("1900 = %+v", ev)
	}
	if !strings.Contains(h.out.String(), "1 of 1 enabled users are in scope") {
		t.Errorf("coverage line missing:\n%s", h.out.String())
	}
	// Never replace an existing config by accident.
	h.reset()
	if code := runInit(initArgs(h), h.e); code == 0 || !strings.Contains(h.err.String(), "already exists") {
		t.Fatalf("second init: exit %d %q", code, h.err.String())
	}
}

func TestInitRefusesWithoutReasonOrBadAnswers(t *testing.T) {
	h := newHarness(t)
	if code := runInit(h.args("--domain", "corp.contoso.com", "--timezone", "UTC", "--include-ou", staffOU), h.e); code != 2 {
		t.Fatalf("no -m: exit %d", code)
	}
	h.reset()
	if code := runInit(initArgs(h, "--baseline-group", "CN=PSO-Baseline,DC=corp"), h.e); code == 0 || !strings.Contains(h.err.String(), "sAMAccountName") {
		t.Fatalf("DN as group: exit %d %q", code, h.err.String())
	}
	h.reset()
	if code := runInit(initArgs(h, "--include-ou", "OU=Gone,"+testDomainDN), h.e); code == 0 || !strings.Contains(h.err.String(), "OU=Gone") {
		t.Fatalf("missing OU: exit %d %q", code, h.err.String())
	}
	if _, err := os.Stat(h.paths().Config()); err == nil {
		t.Fatal("a config was written despite the errors")
	}
}

func TestInitWarnsKDSYoung(t *testing.T) {
	h := newHarness(t)
	h.adm.SetKDSKeys(ad.KDSKey{Created: h.now.Add(-2 * time.Hour), UseStart: h.now.Add(8 * time.Hour)})
	if code := runInit(initArgs(h), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if out := h.out.String(); !strings.Contains(out, "WARN: the KDS root key is too new") || !strings.Contains(out, "10 hours") {
		t.Fatalf("no KDS warning:\n%s", out)
	}
	h2 := newHarness(t)
	h2.adm.SetKDSKeys()
	if code := runInit(initArgs(h2), h2.e); code != 0 || !strings.Contains(h2.out.String(), "no KDS root key") {
		t.Fatalf("missing key: exit %d\n%s", code, h2.out.String())
	}
}

func TestInitWarnsEntraConnect(t *testing.T) {
	for _, sam := range []string{"MSOL_a1b2c3d4e5f6", "Sync_DC01_1234abcd"} {
		h := newHarness(t)
		h.addUser(sam, 9)
		if code := runInit(initArgs(h), h.e); code != 0 {
			t.Fatalf("%s: exit %d: %s", sam, code, h.err.String())
		}
		out := h.out.String()
		if !strings.Contains(out, "WARN: Entra Connect appears to be installed (account "+sam+")") {
			t.Fatalf("%s: no warning:\n%s", sam, out)
		}
	}
	h := newHarness(t)
	h.addUser("alice", 1)
	runInit(initArgs(h), h.e)
	if strings.Contains(h.out.String(), "Entra Connect appears") {
		t.Fatalf("false Entra warning:\n%s", h.out.String())
	}
}

func TestInitWarnsLDAPSAndJoin(t *testing.T) {
	h := newHarness(t)
	h.e.checkLDAPS = func(context.Context, string) error { return os.ErrDeadlineExceeded }
	h.e.joined = func() (string, error) { return "", os.ErrNotExist }
	if code := runInit(initArgs(h), h.e); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if out := h.out.String(); !strings.Contains(out, "WARN: domain join") || !strings.Contains(out, "WARN: ") {
		t.Fatalf("no warnings:\n%s", out)
	}
}

func TestInitWizardFillsTheSameOptions(t *testing.T) {
	h := newHarness(t)
	h.e.isTTY = func() bool { return true }
	h.e.wizard = func(o *initOptions, _ io.Reader, _ io.Writer) error {
		o.Domain, o.Timezone, o.Host, o.Reason = "corp.contoso.com", "UTC", "PWAUDIT01$", "wizard run"
		o.IncludeOUs = []string{staffOU}
		return nil
	}
	if code := runInit(h.args("--wizard"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if _, err := config.Load(h.paths().Config()); err != nil {
		t.Fatal(err)
	}
	// The wizard's fields round-trip through the options.
	o := defaultInitOptions()
	f := o.fields()
	for i := range f {
		if f[i].Key == "grace" {
			f[i].Value = "21"
		}
	}
	o.setFields(f)
	if o.GraceDays != 21 {
		t.Fatalf("grace = %d", o.GraceDays)
	}
}

func TestStatusViaPipeAndSnapshotFallback(t *testing.T) {
	h := newHarness(t)
	one := 1
	h.pipe = &service.Handler{
		Status: func(context.Context) service.Status {
			return service.Status{Version: "test", Now: h.now, Mode: "report-only", Flagged: &one}
		},
		User: func(_ context.Context, sam string) (service.UserStatus, error) {
			return service.UserStatus{User: sam, Flagged: true, Status: "flagged", FlaggedAt: h.now, Deadline: h.now.Add(14 * 24 * time.Hour)}, nil
		},
	}
	if code := runStatus(h.args(), h.e); code != 0 || !strings.Contains(h.out.String(), "flagged accounts: 1") {
		t.Fatalf("exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
	h.reset()
	if code := runStatus(h.args("alice"), h.e); code != 0 || !strings.Contains(h.out.String(), "alice: flagged") {
		t.Fatalf("user: exit %d\n%s", code, h.out.String())
	}

	// Pipe down: fall back to the snapshot.
	h.pipe = nil
	db := h.newLedger()
	g := ad.GUID{0xC0, 1}
	db.Flag(state.Flag{GUID: g, SAM: "alice", FlaggedAt: h.now, OrigPwdLastSet: 1, ExpiresAt: h.now.Add(time.Hour), Status: state.StatusFlagged})
	snap, err := db.Snapshot(h.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := state.WriteSnapshot(h.paths().Snapshot(), snap, nil); err != nil {
		t.Fatal(err)
	}
	h.reset()
	if code := runStatus(h.args("alice"), h.e); code != 0 || !strings.Contains(h.out.String(), "alice: flagged") {
		t.Fatalf("snapshot user: exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
	h.reset()
	if code := runStatus(h.args("bob"), h.e); code != 0 || !strings.Contains(h.out.String(), "bob: not flagged") {
		t.Fatalf("snapshot other user: exit %d\n%s", code, h.out.String())
	}
	h.reset()
	if code := runStatus(h.args(), h.e); code != 0 || !strings.Contains(h.out.String(), "flagged accounts: 1") {
		t.Fatalf("snapshot status: exit %d\n%s", code, h.out.String())
	}
}

func TestSecretsSetSendsOverPipeNeverArgv(t *testing.T) {
	h := newHarness(t)
	var got service.Request
	h.pipe = &service.Handler{SetSecret: func(c service.Caller, name, value, reason string) error {
		got = service.Request{Name: name, Secret: value, Reason: reason}
		return nil
	}}
	if code := runSecrets([]string{"set", "smtp"}, h.e); code != 2 {
		t.Fatalf("without -m: exit %d", code)
	}
	if code := runSecrets([]string{"set", "smtp", "-m", "rotate relay password"}, h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if got.Name != "smtp" || got.Secret != "s3cret-pass" || got.Reason != "rotate relay password" {
		t.Fatalf("request = %+v", got)
	}
	if strings.Contains(h.out.String()+h.err.String(), "s3cret-pass") {
		t.Fatal("the password was printed")
	}
	if len(h.events) != 0 {
		t.Fatalf("the CLI emitted %v; the service emits 1900 for secret-set", h.ids())
	}
	// A rejected secret is an error.
	h.pipe = &service.Handler{}
	h.reset()
	if code := runSecrets([]string{"set", "smtp", "-m", "x"}, h.e); code == 0 {
		t.Fatal("rejection reported as success")
	}
}

func TestRunJobsGoThroughTheSyncService(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	var got []service.Request
	h.pipe = &service.Handler{RunJob: func(c service.Caller, job string, allow bool, reason string) error {
		got = append(got, service.Request{Job: job, AllowUnreadableCurrent: allow, Reason: reason, Name: c.Name})
		return nil
	}}
	if code := runRun(h.sargs("hashes", "--allow-unreadable-current"), h.e); code != 2 {
		t.Fatalf("exit %d", code)
	}
	if code := runRun(h.sargs("hashes", "--allow-unreadable-current", "-m", "store restored from backup"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if len(got) != 1 || got[0].Job != "hashes" || !got[0].AllowUnreadableCurrent || got[0].Reason != "store restored from backup" {
		t.Fatalf("pipe request = %+v", got)
	}
	if len(h.events) != 0 {
		t.Fatalf("the CLI emitted %v: the service records the caller and emits 1900", h.ids())
	}
	h.reset()
	if code := runRun(h.sargs("sync", "-m", "after OU move"), h.e); code != 0 || got[1].Job != "sync" {
		t.Fatalf("sync: exit %d %v", code, got)
	}
	// hashes update is the same job.
	h.reset()
	if code := runHashesCmd(h.sargs("update", "-m", "manual refresh"), h.e); code != 0 || got[2].Job != "hashes" || got[2].AllowUnreadableCurrent {
		t.Fatalf("hashes update: exit %d %v", code, got)
	}
}

func TestRunJobStartsTheServiceThenRetries(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.pipe = &service.Handler{RunJob: func(service.Caller, string, bool, string) error { return nil }}
	h.pipeDown = 1
	if code := runRun(h.sargs("sync", "-m", "x"), h.e); code != 0 || h.syncStarts != 1 {
		t.Fatalf("exit %d starts %d: %s", code, h.syncStarts, h.err.String())
	}
	// The service never comes up: a clear message, not a hang.
	h.reset()
	h.pipeDown = 1000
	h.e.startSync = func(context.Context) error { h.syncStarts++; return nil }
	if code := runRun(h.sargs("sync", "-m", "x"), h.e); code == 0 || !strings.Contains(h.err.String(), "adhibp-sync") {
		t.Fatalf("exit %d %q", code, h.err.String())
	}
}

func TestSyncReregisterOURefusesWithoutStateDB(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	if code := runSync(h.sargs("reregister-ou", staffOU, "-m", "x"), h.e); code == 0 || !strings.Contains(h.err.String(), "has apply been run") {
		t.Fatalf("exit %d %q", code, h.err.String())
	}
	if _, err := os.Stat(h.paths().StateDB()); err == nil {
		t.Fatal("the CLI created state.db")
	}
}

func TestSyncReregisterOU(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	if err := os.MkdirAll(h.paths().SyncDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if sdb, err := state.OpenState(h.paths().StateDB()); err != nil { // apply creates it
		t.Fatal(err)
	} else {
		sdb.Close()
	}
	if code := runSync(h.sargs("reregister-ou", "OU=Other,"+testDomainDN, "-m", "x"), h.e); code == 0 {
		t.Fatal("an OU that is not in the config was registered")
	}
	h.reset()
	if code := runSync(h.sargs("reregister-ou", strings.ToLower(staffOU), "-m", "OU recreated after restore"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	db, err := state.OpenState(h.paths().StateDB())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	objs, _ := db.Registry()
	if len(objs) != 1 || objs[0].Name != staffOU {
		t.Fatalf("registry = %+v", objs)
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["reason"] != "OU recreated after restore" {
		t.Fatalf("1900 = %+v", ev)
	}
}

func TestPlanApplyUninstallWithFakes(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddPrincipal("PWAUDIT01$")
	h.adm.AddOU("CN=Users," + testDomainDN)
	planFile := filepath.Join(t.TempDir(), "plan.json")
	if code := runPlan(h.args("-out", planFile), h.e); code != 0 {
		t.Fatalf("plan: exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.out.String(), "plan saved") {
		t.Fatalf("plan output:\n%s", h.out.String())
	}
	if len(h.events) != 0 {
		t.Fatalf("plan emitted events %v", h.ids())
	}
	h.reset()
	if code := runApply(h.args(planFile), h.e); code != 2 {
		t.Fatalf("apply without -m: exit %d", code)
	}
	h.reset()
	ps1 := filepath.Join(t.TempDir(), "plan.ps1")
	if code := runApply(h.args(planFile, "--emit-ps1", ps1), h.e); code != 0 {
		t.Fatalf("emit-ps1: exit %d: %s", code, h.err.String())
	}
	if b, err := os.ReadFile(ps1); err != nil || len(b) == 0 {
		t.Fatalf("script: %v", err)
	}
	if len(h.events) != 0 {
		t.Fatalf("--emit-ps1 emitted %v", h.ids())
	}

	// A directory change after the plan was made: apply refuses and says why.
	h.reset()
	h.adm.AddGroupNamed("PSO-Baseline", testDomainDN)
	if code := runApply(h.args(planFile, "-m", "first install"), h.e); code == 0 {
		t.Fatal("a stale plan was applied")
	}
	if !strings.Contains(h.err.String(), "run plan again") || len(h.events) != 0 {
		t.Fatalf("stderr %q events %v", h.err.String(), h.ids())
	}

	// A fresh apply goes through and records the admin action.
	h.reset()
	if code := runApply(h.args("-m", "first install"), h.e); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["action"] != "apply" || ev.Fields["reason"] != "first install" {
		t.Fatalf("1900 = %+v", ev)
	}
	if _, err := h.adm.FindGMSA(context.Background(), "gmsa-hibp-sync$"); err != nil {
		t.Fatalf("apply did not create the gMSA: %v", err)
	}
}

func TestPlanWarnsWhenConfigAndLedgerModesDiffer(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil) // enforcement.mode: report-only
	h.adm.AddOU("CN=Users," + testDomainDN)
	if code := runPlan(h.args(), h.e); code != 0 {
		t.Fatalf("plan: exit %d: %s", code, h.err.String())
	}
	if strings.Contains(h.out.String(), "enforcement.mode") {
		t.Fatalf("warned with no ledger:\n%s", h.out.String())
	}
	db := h.newLedger()
	if err := db.SetMode(state.ModeEnforced, "test", "test"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	h.reset()
	if code := runPlan(h.args(), h.e); code != 0 {
		t.Fatalf("plan: exit %d: %s", code, h.err.String())
	}
	out := h.out.String()
	if !strings.Contains(out, "enforcement.mode is report-only") || !strings.Contains(out, "audit ledger's mode is enforced") {
		t.Fatalf("no mode warning:\n%s", out)
	}
}

func TestUninstallPlanOnly(t *testing.T) {
	h := newHarness(t)
	if code := runUninstall(h.args(), h.e); code != 2 {
		t.Fatalf("exit %d", code)
	}
	h.reset()
	if code := runUninstall(h.args("--plan"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if len(h.events) != 0 {
		t.Fatal("uninstall --plan changes nothing and must not emit")
	}
}

func TestImportV1WiresResolversAndDedupes(t *testing.T) {
	h := newHarness(t)
	realmDN := testDomainDN
	// OU=Staff itself is created by newHarness.
	for _, d := range []string{"Sales", "Finance", "Field Ops"} {
		h.adm.AddOU("OU=users,OU=" + d + ",OU=Staff," + realmDN)
	}
	grp := h.adm.AddGroupNamed("breach-watch", realmDN)
	h.adm.AddGroupNamed("breach-watch-rotate", realmDN)
	_ = grp
	h.adm.AddPSO("PSO-Base-v1", ad.PSOSettings{Precedence: 25, MinLength: 17, History: 12, Complexity: true, MaxAge: 0,
		LockoutThreshold: 5, LockoutDuration: 30 * time.Minute, LockoutWindow: 30 * time.Minute}, "CN=breach-watch,"+realmDN)
	h.adm.AddPSO("PSO-Rot-v1", ad.PSOSettings{Precedence: 5, MinLength: 17, MaxAge: 14 * 24 * time.Hour}, "CN=breach-watch-rotate,"+realmDN)

	task := filepath.Join("..", "importv1", "testdata", "tasks.xml")
	if code := runImportV1(h.args("--host", "PWAUDIT01$", "-m", "migrating from v1", task), h.e); code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, h.err.String(), h.out.String())
	}
	cfg, err := config.Load(h.paths().Config())
	if err != nil {
		t.Fatal(err)
	}
	b := cfg.Domain().Policies.Baseline
	if b.MinLength != 17 || b.History != 12 || !b.Complexity || b.Lockout.Threshold != 5 || b.Precedence != 25 {
		t.Fatalf("baseline was not read from the adopted PSO: %+v", b)
	}
	if cfg.Domain().Enforcement.Mode != "report-only" {
		t.Fatal("not report-only")
	}
	out := h.out.String()
	if !strings.Contains(out, "apply will adopt") || !strings.Contains(out, "adopt group breach-watch") || !strings.Contains(out, "adopt pso PSO-Base-v1") {
		t.Fatalf("adoptions not listed:\n%s", out)
	}
	if !strings.Contains(out, "disable these v1 scheduled tasks") {
		t.Fatalf("tasks to disable not listed:\n%s", out)
	}
	if strings.Contains(out, "placeholders: set them from the adopted PSO") {
		t.Fatalf("placeholder note left after reading the PSO:\n%s", out)
	}
	// import-v1 writes the config only: apply.db is not touched, and no
	// side file of adoptions is left for apply to trust.
	if _, err := os.Stat(plan.ApplyDBPath(h.host.Root())); err == nil {
		t.Fatal("import-v1 created apply.db")
	}
	if es, _ := os.ReadDir(h.root); len(es) != 1 || es[0].Name() != "adhibp.yaml" {
		t.Fatalf("import-v1 left more than the config in %s: %v", h.root, es)
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["action"] != "import_v1" {
		t.Fatalf("1900 = %+v", ev)
	}
}

func TestTestCommandNeedsOutputConfigured(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	if code := runTest([]string{"email", "--root", h.root}, h.e); code == 0 || !strings.Contains(h.err.String(), "not configured") {
		t.Fatalf("exit %d %q", code, h.err.String())
	}
	if code := runTest([]string{"bogus"}, h.e); code != 2 {
		t.Fatalf("exit %d", code)
	}
}

func TestEventBuildFailureNeverCrashes(t *testing.T) {
	h := newHarness(t)
	// A reason that looks like hash material is refused by events.New: the
	// command logs a plain error and carries on.
	h.e.adminAction("x", strings.Repeat("a", 40))
	if len(h.events) != 0 || !strings.Contains(h.err.String(), "could not record event 1900") {
		t.Fatalf("events=%v stderr=%q", h.ids(), h.err.String())
	}
}

func TestDoctorLDAPS(t *testing.T) {
	var out, errOut bytes.Buffer
	ok := func(context.Context, string) error { return nil }
	bad := func(context.Context, string) error { return os.ErrPermission }
	pick := func(context.Context, string, string, []string) (string, error) { return "dc1.corp.contoso.com", nil }
	if code := runDoctorLDAPS([]string{"--realm", "corp.contoso.com"}, &out, &errOut, ok, pick); code != 0 || !strings.Contains(out.String(), "ldaps: ok") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	out.Reset()
	if code := runDoctorLDAPS([]string{"--server", "dc1"}, &out, &errOut, bad, pick); code != 1 || !strings.Contains(out.String(), "FAILED") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}

func TestAdminActionsUseFixedCodesAndHideNames(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	rotateDN := "CN=PSO-Rotate," + testDomainDN
	h.adm.AddGroupNamed("PSO-Rotate", testDomainDN)
	u := h.addUser("jsmith-admin", 1)
	h.adm.AddMember(rotateDN, u.GUID)
	db := h.newLedger()
	db.Flag(state.Flag{GUID: u.GUID, SAM: u.SAM, FlaggedAt: h.now, OrigPwdLastSet: 5, ExpiresAt: h.now.Add(time.Hour), Status: state.StatusFlagged})
	db.Close()
	steps := [][]string{
		{"exception", "add", u.SAM, "--owner", "ops", "--reason", "legacy", "--expires", "30d"},
		{"exception", "remove", u.SAM, "-m", "no longer needed"},
		{"unflag", u.SAM, "-m", "false positive"},
	}
	for _, a := range steps {
		h.reset()
		var code int
		switch a[0] {
		case "exception":
			code = runException(h.sargs(a[1], a[2:]...), h.e)
		case "unflag":
			code = runUnflag(h.args(a[1:]...), h.e)
		}
		if code != 0 {
			t.Fatalf("%v: exit %d: %s", a, code, h.err.String())
		}
		ev := h.event(events.EvAdminAction)
		if ev == nil || strings.ContainsAny(ev.Fields["action"], " ") || strings.Contains(strings.ToLower(ev.Fields["action"]), "jsmith") || ev.Account != u.SAM {
			t.Fatalf("%v: 1900 = %+v", a, ev)
		}
		// With names hidden the account must not appear anywhere.
		for _, mode := range []string{"hashed", "none"} {
			for _, e := range h.events {
				hidden := events.ApplyNames(e, mode, []byte("0123456789abcdef"))
				for k, v := range hidden.Fields {
					if strings.Contains(strings.ToLower(k+v), "jsmith") {
						t.Fatalf("%v (%s): %s=%q leaks the account", a, mode, k, v)
					}
				}
				if strings.Contains(strings.ToLower(hidden.Account), "jsmith") {
					t.Fatalf("%v (%s): account leaks", a, mode)
				}
			}
		}
		if a[0] == "exception" && a[1] == "add" {
			if ex := h.event(events.EvAdminAction).Fields["reason"]; ex != "legacy" {
				t.Fatalf("reason = %q", ex)
			}
		}
	}
}

func TestReasonIsValidatedBeforeAnyChange(t *testing.T) {
	h := newHarness(t)
	h.newLedger().Close()
	bad := strings.Repeat("ab", 20) // looks like hash material: events.New refuses it
	if code := runEnforce(h.sargs("on", "-m", bad), h.e); code != 2 {
		t.Fatalf("exit %d", code)
	}
	db, _ := state.OpenAudit(h.paths().AuditDB(), true)
	defer db.Close()
	if m, _, _ := db.Mode(); m != state.ModeReportOnly {
		t.Fatalf("mode changed to %s although the reason was refused", m)
	}
	if len(h.events) != 0 {
		t.Fatalf("events %v", h.ids())
	}
}

func TestUnflagPartialEmits1900WithOutcome(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddGroupNamed("PSO-Rotate", testDomainDN)
	u := h.addUser("alice", 1)
	h.adm.AddMember("CN=PSO-Rotate,"+testDomainDN, u.GUID)
	db := h.newLedger()
	db.Flag(state.Flag{GUID: u.GUID, SAM: "alice", FlaggedAt: h.now, OrigPwdLastSet: 5, ExpiresAt: h.now.Add(time.Hour), Status: state.StatusFlagged})
	db.Close()
	// Make the ledger update fail after the group change succeeded.
	raw, err := sql.Open("sqlite", h.paths().AuditDB())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TRIGGER no_close BEFORE UPDATE ON flags BEGIN SELECT RAISE(ABORT, 'locked'); END`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	if code := runUnflag(h.args("alice", "-m", "false positive"), h.e); code == 0 {
		t.Fatal("a half-done unflag reported success")
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["outcome"] != "partial" || ev.Fields["action"] != "unflag" {
		t.Fatalf("1900 = %+v (events %v)", ev, h.ids())
	}
	if h.event(events.EvCleared) != nil {
		t.Fatal("1101 emitted although the ledger was not updated")
	}
}

func TestApplyFailurePartialEmits1900WithOutcome(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	h.adm.FailOn("CreatePSO", os.ErrPermission)
	if code := runApply(h.args("-m", "first install"), h.e); code == 0 {
		t.Fatal("apply with a failing step reported success")
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["action"] != "apply" || ev.Fields["outcome"] != "partial" {
		t.Fatalf("1900 = %+v", ev)
	}
}

func TestInitWarnsFunctionalLevelAndLocalAdmins(t *testing.T) {
	h := newHarness(t)
	h.adm.SetDomainFunctionality(4) // Windows Server 2008 R2
	h.host.Admins = []string{`CORP\Domain Admins`, `CORP\Administrator`, `CORP\bob-helpdesk`}
	if code := runInit(initArgs(h), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	out := h.out.String()
	if !strings.Contains(out, "WARN: domain functional level") || !strings.Contains(out, "2016") {
		t.Fatalf("no functional level warning:\n%s", out)
	}
	if !strings.Contains(out, "WARN: the local Administrators group has extra members") || !strings.Contains(out, `CORP\bob-helpdesk`) || strings.Contains(out, `Domain Admins`) {
		t.Fatalf("local admin warning wrong:\n%s", out)
	}
	h2 := newHarness(t)
	h2.adm.SetDomainFunctionality(7)
	h2.host.Admins = []string{`CORP\Domain Admins`}
	runInit(initArgs(h2), h2.e)
	if strings.Contains(h2.out.String(), "WARN: domain functional") || strings.Contains(h2.out.String(), "extra members") {
		t.Fatalf("false warnings:\n%s", h2.out.String())
	}
}

func TestCoverageMatchesOUsOnABoundary(t *testing.T) {
	h := newHarness(t)
	h.addUser("alice", 1)
	// A DN that merely ends with the same characters is not under the OU.
	h.adm.AddUser(ad.User{GUID: ad.GUID{0xC0, 2}, SAM: "mallory", DN: "CN=mallory,XOU=Staff," + testDomainDN, Enabled: true})
	if code := runInit(initArgs(h), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.out.String(), "1 of 2 enabled users are in scope; 1 are not covered") {
		t.Fatalf("coverage:\n%s", h.out.String())
	}
}

func TestWizardBadGraceIsAnError(t *testing.T) {
	o := defaultInitOptions()
	f := o.fields()
	for i := range f {
		if f[i].Key == "grace" {
			f[i].Value = "two weeks"
		}
	}
	if err := o.setFields(f); err == nil || !strings.Contains(err.Error(), "grace") {
		t.Fatalf("err = %v", err)
	}
}

func TestPipeServerTrust(t *testing.T) {
	const gmsa = "S-1-5-21-1-2-3-1105"
	allowed := []string{gmsa, sidSystem}
	for sid, ok := range map[string]bool{
		gmsa: true, sidSystem: true,
		"S-1-5-21-1-2-3-1106": false, // another account that created the pipe first
		"S-1-5-32-544":        false,
		"":                    false,
	} {
		err := checkPipeServer(sid, allowed)
		if (err == nil) != ok {
			t.Errorf("server %q: err %v, want ok=%v", sid, err, ok)
		}
		if err != nil && !errors.Is(err, errPipeRefused) {
			t.Errorf("server %q: refusal is not errPipeRefused: %v", sid, err)
		}
	}
	if err := checkPipeServer(gmsa, nil); err == nil {
		t.Error("an empty allow list trusted a server")
	}
}

func TestSquatterIsRefusedNotRetried(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	dials := 0
	h.e.dialPipe = func() (io.ReadWriteCloser, error) {
		dials++
		return nil, checkPipeServer("S-1-5-21-1-2-3-1999", []string{sidSystem})
	}
	for name, run := range map[string]func() int{
		"run sync":    func() int { return runRun(h.sargs("sync", "-m", "x"), h.e) },
		"secrets set": func() int { return runSecrets([]string{"set", "smtp", "-m", "x", "--root", h.root}, h.e) },
	} {
		h.reset()
		dials, h.syncStarts = 0, 0
		if code := run(); code == 0 {
			t.Fatalf("%s: a squatted pipe was accepted", name)
		}
		if h.syncStarts != 0 || dials != 1 {
			t.Fatalf("%s: started the service %d times and dialled %d times; a refusal is final", name, h.syncStarts, dials)
		}
		if !strings.Contains(h.err.String(), "possible squatter") {
			t.Fatalf("%s: stderr %q", name, h.err.String())
		}
	}
}

// status and doctor replication-dc say which DC the audit would replicate
// from (test-run fix item 1).
func TestStatusAndDoctorShowReplicationDC(t *testing.T) {
	h := newHarness(t)
	h.addUser("alice", 1)
	if code := runInit(initArgs(h), h.e); code != 0 {
		t.Fatalf("init exit %d: %s", code, h.err.String())
	}
	one := 1
	h.pipe = &service.Handler{Status: func(context.Context) service.Status {
		return service.Status{Version: "test", Now: h.now, Mode: "report-only", Flagged: &one}
	}}
	h.reset()
	if code := runStatus(h.args(), h.e); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(h.out.String(), "replication DC: dc7.corp.contoso.com (dc.replicate nearest; LDAP on dc1.corp.contoso.com)") {
		t.Fatalf("status:\n%s", h.out.String())
	}
	h.reset()
	if code := runDoctorReplDC(h.args(), h.e); code != 0 || !strings.Contains(h.out.String(), "replication-dc: ok, dc7.corp.contoso.com") {
		t.Fatalf("doctor exit %d:\n%s%s", code, h.out.String(), h.err.String())
	}
	// Locator failure: falls back to the write DC, and doctor says so.
	h.e.replDC = func(_ context.Context, _, _, w string) (string, error) { return w, errors.New("no site") }
	h.reset()
	if code := runDoctorReplDC(h.args(), h.e); code != 1 || !strings.Contains(h.out.String(), "dc1.corp.contoso.com") || !strings.Contains(h.out.String(), "no site") {
		t.Fatalf("doctor fallback exit %d:\n%s", code, h.out.String())
	}
}

func TestAdminActionCarriesVersion(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	if code := runEnforce(h.sargs("on", "-m", "cutover approved"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	e1900 := h.event(events.EvAdminAction)
	if e1900 == nil {
		t.Fatalf("events = %v", h.ids())
	}
	if got := e1900.Fields["version"]; got != version.Version {
		t.Fatalf("1900 version = %q, want %q", got, version.Version)
	}
}

func TestStatusFirstLineIsCLIVersion(t *testing.T) {
	h := newHarness(t)
	h.pipe = &service.Handler{Status: func(context.Context) service.Status {
		return service.Status{Version: "test", Now: h.now}
	}}
	if code := runStatus(h.args(), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	first := strings.SplitN(h.out.String(), "\n", 2)[0]
	if want := "cli: " + version.String(); first != want {
		t.Fatalf("first line = %q, want %q", first, want)
	}
}

func TestStatusShowsPause(t *testing.T) {
	until := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)
	check := func(t *testing.T, h *harness) {
		t.Helper()
		first := strings.SplitN(h.out.String(), "\n", 2)[0]
		if !strings.HasPrefix(first, "PAUSED until "+until.Format(time.RFC3339)) || !strings.Contains(first, "patching") || !strings.Contains(first, `CORP\admin`) {
			t.Fatalf("first line = %q\n%s", first, h.out.String())
		}
	}
	t.Run("pipe", func(t *testing.T) {
		h := newHarness(t)
		h.pipe = &service.Handler{Status: func(context.Context) service.Status {
			return service.Status{Version: "test", Now: h.now, Pause: &service.PauseInfo{Since: h.now.Add(-time.Hour), Until: until, By: `CORP\admin`, Reason: "patching"}}
		}}
		if code := runStatus(h.args(), h.e); code != 0 {
			t.Fatalf("exit %d: %s", code, h.err.String())
		}
		check(t, h)
	})
	t.Run("snapshot", func(t *testing.T) {
		h := newHarness(t)
		h.pipe = nil
		snap := state.Snapshot{Version: state.SnapshotVersion, WrittenAt: h.now, Mode: state.ModeEnforced, OpenFlags: []state.SnapshotFlag{},
			Pause: &state.SnapshotPause{Since: h.now.Add(-time.Hour), Until: until, By: `CORP\admin`, Reason: "patching"}}
		if err := os.MkdirAll(filepath.Dir(h.paths().Snapshot()), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := state.WriteSnapshot(h.paths().Snapshot(), snap, nil); err != nil {
			t.Fatal(err)
		}
		if code := runStatus(h.args(), h.e); code != 0 {
			t.Fatalf("exit %d: %s", code, h.err.String())
		}
		check(t, h)
	})
}

func TestExceptionExtend(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	h.addUser("alice", 1)
	h.addUser("bob", 2)
	if code := runException(h.sargs("add", "alice", "--owner", "o", "--reason", "r", "--expires", "10d"), h.e); code != 0 {
		t.Fatalf("add: exit %d: %s", code, h.err.String())
	}
	h.now = h.now.Add(48 * time.Hour)
	h.reset()
	if code := runException(h.sargs("extend", "alice", "--expires", "30d", "-m", "still needed"), h.e); code != 0 {
		t.Fatalf("extend: exit %d: %s", code, h.err.String())
	}
	db, _ := state.OpenAudit(h.paths().AuditDB(), true)
	xs, _ := db.Exceptions(h.now)
	db.Close()
	if len(xs) != 1 || xs[0].Owner != "o" || xs[0].Reason != "r" || !xs[0].Expires.Equal(h.now.Add(30*24*time.Hour)) || !xs[0].Created.Equal(h.now) {
		t.Fatalf("exceptions = %+v", xs)
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["action"] != "exception_extend" || ev.Fields["reason"] != "still needed" || ev.Account != "alice" {
		t.Fatalf("1900 = %+v", ev)
	}

	h.reset()
	if code := runException(h.sargs("extend", "bob", "--expires", "30d", "-m", "x"), h.e); code != 1 || !strings.Contains(h.err.String(), "no exception for bob") {
		t.Fatalf("no exception: exit %d: %s", code, h.err.String())
	}
	if len(h.events) != 0 {
		t.Fatalf("events %v", h.ids())
	}

	for _, a := range [][]string{
		{"extend", "alice", "--expires", "400d", "-m", "x"},
		{"extend", "alice", "--expires", "30d"},
		{"extend", "alice", "-m", "x"},
		{"extend", "--expires", "30d", "-m", "x"},
	} {
		h.reset()
		if code := runException(h.sargs(a[0], a[1:]...), h.e); code == 0 || len(h.events) != 0 {
			t.Errorf("%v: exit %d events %v", a, code, h.ids())
		}
	}
	db, _ = state.OpenAudit(h.paths().AuditDB(), true)
	defer db.Close()
	if xs, _ := db.Exceptions(h.now); len(xs) != 1 || !xs[0].Expires.Equal(h.now.Add(30*24*time.Hour)) {
		t.Fatalf("a refused extend changed the exception: %+v", xs)
	}
}
