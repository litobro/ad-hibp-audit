package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// fakeSvc is a service manager over two fake services. It records every
// call as "<op> <name>".
type fakeSvc struct {
	u      *upHarness
	states map[string]string
	calls  []string
	// auditRunning is how many State(audit) calls still report running.
	auditRunning int
	// startErrs are returned by successive Start(sync) calls (nil = ok).
	startErrs []error
	stopErr   map[string]error
	binErr    error
	// onStart runs when sync starts, before any start error is returned.
	onStart func()
}

func (f *fakeSvc) State(name string) (string, error) {
	f.calls = append(f.calls, "state "+name)
	if name == service.AuditServiceName && f.auditRunning > 0 {
		f.auditRunning--
		if f.auditRunning == 0 {
			f.states[name] = "stopped"
		}
		return "running", nil
	}
	st, ok := f.states[name]
	if !ok {
		return "", errNoService
	}
	return st, nil
}

func (f *fakeSvc) Stop(_ context.Context, name string) error {
	f.calls = append(f.calls, "stop "+name)
	if err := f.stopErr[name]; err != nil {
		return err
	}
	f.states[name] = "stopped"
	return nil
}

func (f *fakeSvc) Start(_ context.Context, name string) error {
	f.calls = append(f.calls, "start "+name)
	if name == service.SyncServiceName && f.onStart != nil {
		f.onStart()
	}
	if name == service.SyncServiceName && len(f.startErrs) > 0 {
		err := f.startErrs[0]
		f.startErrs = f.startErrs[1:]
		if err != nil {
			return err
		}
	}
	f.states[name] = "running"
	return nil
}

func (f *fakeSvc) BinaryPath(name string) (string, error) {
	f.calls = append(f.calls, "binary "+name)
	return f.u.installed, f.binErr
}

func (f *fakeSvc) index(call string) int {
	for i, c := range f.calls {
		if c == call {
			return i
		}
	}
	return -1
}

func (f *fakeSvc) count(call string) int {
	n := 0
	for _, c := range f.calls {
		if c == call {
			n++
		}
	}
	return n
}

// upHarness is a harness with an install directory holding the old exe, a
// new exe elsewhere and the state files upgrade snapshots. An exe is a file
// holding "exe:<version>"; the fake runExe and the fake status pipe read it.
type upHarness struct {
	*harness
	svc               *fakeSvc
	installed, newExe string
	oldV, newV        string
	pipeVersion       string // when set, the pipe always answers this version
	silentNew         bool   // the new build never answers the pipe
	planOut           string
	planErr           error
	planStderr        string
	planCalls         []string // "<exe> <args>" for each plan run
	sleeps            []time.Duration
	asks              int
	ctx               context.Context
}

func newUpgrade(t *testing.T, oldV, newV string) *upHarness {
	t.Helper()
	u := &upHarness{harness: newHarness(t), oldV: oldV, newV: newV, ctx: context.Background()}
	dir := t.TempDir()
	u.installed = filepath.Join(dir, "adhibp.exe")
	u.newExe = filepath.Join(t.TempDir(), "adhibp-new.exe")
	u.write(u.installed, "exe:"+oldV)
	u.write(u.newExe, "exe:"+newV)
	p := u.paths()
	u.write(p.ApplyDB(), "apply-old")
	u.write(p.StateDB(), "state-old")
	u.write(p.StateDB()+"-wal", "state-wal-old")
	u.write(p.AuditDB(), "audit-old")
	u.write(p.Config(), "config-old")
	u.planOut = "No changes.\n"
	u.svc = &fakeSvc{u: u, states: map[string]string{service.SyncServiceName: "running", service.AuditServiceName: "stopped"}}
	e := u.e
	e.newHost = nil // the fake apply.db is not a database: no admin-action row
	e.svc = u.svc
	e.renameFile = os.Rename
	e.copyFile = copyFileSync
	e.keepSecurity = copySecurity
	e.sleep = func(d time.Duration) { u.sleeps = append(u.sleeps, d) }
	e.runExe = func(_ context.Context, path string, args ...string) (string, string, error) {
		if len(args) > 0 && args[0] == "plan" {
			u.planCalls = append(u.planCalls, path+" "+strings.Join(args, " "))
			return u.planOut, u.planStderr, u.planErr
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", "", err
		}
		v := strings.TrimPrefix(string(b), "exe:")
		return fmt.Sprintf("adhibp %s (abc1234, 2026-12-01)\n", v), "", nil
	}
	u.pipe = &service.Handler{Status: func(context.Context) service.Status {
		return service.Status{Version: u.runningVersion(), Now: u.now}
	}}
	dial := e.dialPipe
	e.dialPipe = func() (io.ReadWriteCloser, error) {
		u.asks++
		if u.svc.states[service.SyncServiceName] != "running" {
			return nil, os.ErrNotExist
		}
		if u.silentNew && u.runningVersion() == u.newV {
			return nil, os.ErrNotExist
		}
		return dial()
	}
	return u
}

// runningVersion is the version the running sync service reports: the
// installed exe's, unless pipeVersion overrides it.
func (u *upHarness) runningVersion() string {
	if u.pipeVersion != "" {
		return u.pipeVersion
	}
	b, _ := os.ReadFile(u.installed)
	return strings.TrimPrefix(string(b), "exe:")
}

func (u *upHarness) write(path, s string) {
	u.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		u.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		u.t.Fatal(err)
	}
}

func (u *upHarness) read(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

func (u *upHarness) run(extra ...string) int {
	args := append(u.args(u.newExe, "-m", "release 1.3"), extra...)
	return runUpgradeCtx(u.ctx, args, u.e)
}

func (u *upHarness) snapDir() string {
	return filepath.Join(u.paths().AdminDir(), "upgrade-"+u.oldV)
}

func (u *upHarness) dump() string {
	return fmt.Sprintf("out:\n%s\nerr:\n%s\ncalls: %v\nevents: %v", u.out.String(), u.err.String(), u.svc.calls, u.ids())
}

func TestUpgradeSuccess(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.planOut = "Changes (3; [DA] needs Domain Admin):\n  1. add x y\n"
	if code := u.run("--yes"); code != 0 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if got := u.read(u.installed); got != "exe:v1.3.0" {
		t.Fatalf("installed = %q", got)
	}
	if got := u.read(u.installed + ".prev"); got != "exe:v1.2.0" {
		t.Fatalf(".prev = %q", got)
	}
	if _, err := os.Stat(u.installed + ".new"); !os.IsNotExist(err) {
		t.Fatalf(".new left: %v", err)
	}
	snap := u.snapDir()
	for name, want := range map[string]string{"apply.db": "apply-old", "state.db": "state-old", "state.db-wal": "state-wal-old", "audit.db": "audit-old", "adhibp.yaml": "config-old"} {
		if got := u.read(filepath.Join(snap, name)); got != want {
			t.Fatalf("snapshot %s = %q, want %q", name, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(snap, "audit.db-wal")); !os.IsNotExist(err) {
		t.Fatalf("snapshot has a -wal that did not exist: %v", err)
	}
	e1930 := u.event(events.EvUpgraded)
	if e1930 == nil || e1930.Fields["from"] != "v1.2.0" || e1930.Fields["to"] != "v1.3.0" || len(e1930.Fields["sha256"]) != 64 || e1930.Fields["reason"] != "release 1.3" {
		t.Fatalf("1930 = %+v\n%s", e1930, u.dump())
	}
	e1900 := u.event(events.EvAdminAction)
	if e1900 == nil || e1900.Fields["action"] != "upgrade" || e1900.Fields["from"] != "v1.2.0" || e1900.Fields["to"] != "v1.3.0" || e1900.Fields["sha256"] != e1930.Fields["sha256"] || e1900.Fields["outcome"] != "" {
		t.Fatalf("1900 = %+v", e1900)
	}
	if u.event(events.EvUpgradeRolledBack) != nil {
		t.Fatal("1931 on success")
	}
	stopSync, stopAudit, startSync := u.svc.index("stop adhibp-sync"), u.svc.index("stop adhibp-audit"), u.svc.index("start adhibp-sync")
	if stopSync < 0 || stopAudit < 0 || startSync < stopSync || startSync < stopAudit || u.svc.count("start adhibp-sync") != 1 || u.svc.index("start adhibp-audit") >= 0 {
		t.Fatalf("calls %v", u.svc.calls)
	}
	out := u.out.String()
	for _, want := range []string{"installed: v1.2.0", "new: v1.3.0", "sha256: " + e1930.Fields["sha256"], "upgraded v1.2.0 → v1.3.0", "plan: 3 changes pending, run adhibp plan"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q\n%s", want, u.dump())
		}
	}
}

func TestUpgradeAsksForConfirmation(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.e.in = strings.NewReader("n\n")
	if code := u.run(); code == 0 {
		t.Fatalf("declined upgrade exit 0\n%s", u.dump())
	}
	if !strings.Contains(u.out.String(), "upgrade? [y/N]") || u.read(u.installed) != "exe:v1.2.0" || len(u.events) != 0 || u.svc.index("stop adhibp-sync") >= 0 {
		t.Fatalf("declined upgrade changed something\n%s", u.dump())
	}
	u.reset()
	u.e.in = strings.NewReader("yes\n")
	if code := u.run(); code != 0 || u.read(u.installed) != "exe:v1.3.0" {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
}

func TestUpgradeRequiresReason(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	if code := runUpgradeCtx(u.ctx, u.args(u.newExe, "--yes"), u.e); code != 2 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if len(u.svc.calls) != 0 {
		t.Fatalf("calls %v", u.svc.calls)
	}
}

func TestUpgradeRefusesDev(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "dev")
	if code := u.run("--yes"); code == 0 || !strings.Contains(u.err.String(), "--allow-dev") {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:v1.2.0" || u.svc.index("stop adhibp-sync") >= 0 || len(u.events) != 0 {
		t.Fatalf("refusal changed something\n%s", u.dump())
	}
}

func TestUpgradeAllowDev(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "dev")
	if code := u.run("--yes", "--allow-dev"); code != 0 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:dev" || u.event(events.EvUpgraded) == nil {
		t.Fatalf("not upgraded\n%s", u.dump())
	}
}

func TestUpgradeRefusesDowngrade(t *testing.T) {
	u := newUpgrade(t, "v1.3.0", "v1.2.0")
	if code := u.run("--yes"); code == 0 || !strings.Contains(u.err.String(), "--allow-downgrade") {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:v1.3.0" || u.svc.index("stop adhibp-sync") >= 0 || len(u.events) != 0 {
		t.Fatalf("refusal changed something\n%s", u.dump())
	}
	u.reset()
	if code := u.run("--yes", "--allow-downgrade"); code != 0 || u.read(u.installed) != "exe:v1.2.0" {
		t.Fatalf("allowed downgrade: exit %d\n%s", code, u.dump())
	}
}

func TestUpgradeRefusesBrokenNewExe(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.write(u.newExe, "exe:not a version")
	if code := u.run("--yes"); code == 0 {
		t.Fatalf("exit 0\n%s", u.dump())
	}
	if u.read(u.installed) != "exe:v1.2.0" || u.svc.index("stop adhibp-sync") >= 0 {
		t.Fatalf("refusal changed something\n%s", u.dump())
	}
}

// assertRolledBack checks the state after an automatic rollback.
func (u *upHarness) assertRolledBack(code int) {
	u.t.Helper()
	if code != 1 {
		u.t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if got := u.read(u.installed); got != "exe:v1.2.0" {
		u.t.Fatalf("installed = %q\n%s", got, u.dump())
	}
	if _, err := os.Stat(u.installed + ".prev"); !os.IsNotExist(err) {
		u.t.Fatalf(".prev still there: %v", err)
	}
	p := u.paths()
	if got := u.read(p.ApplyDB()); got != "apply-old" {
		u.t.Fatalf("apply.db = %q, want the snapshot", got)
	}
	if _, err := os.Stat(p.AuditDB() + "-wal"); !os.IsNotExist(err) {
		u.t.Fatalf("a -wal the new build created survived the restore: %v", err)
	}
	if got := u.read(p.StateDB() + "-wal"); got != "state-wal-old" {
		u.t.Fatalf("state.db-wal = %q", got)
	}
	// 1931: from the build installed before (new), to the one after (old),
	// with the hash of the one now installed.
	oldSHA, _ := fileSHA256(u.installed)
	e := u.event(events.EvUpgradeRolledBack)
	if e == nil || e.Fields["from"] != "v1.3.0" || e.Fields["to"] != "v1.2.0" || e.Fields["detail"] == "" || e.Fields["sha256"] != oldSHA {
		u.t.Fatalf("1931 = %+v\n%s", e, u.dump())
	}
	if strings.Contains(e.Fields["detail"], "restore_failed") {
		u.t.Fatalf("detail %q", e.Fields["detail"])
	}
	a := u.event(events.EvAdminAction)
	if a == nil || a.Fields["action"] != "upgrade" || a.Fields["outcome"] != "failed" {
		u.t.Fatalf("1900 = %+v", a)
	}
	if u.event(events.EvUpgraded) != nil {
		u.t.Fatal("1930 after a rollback")
	}
	if u.svc.states[service.SyncServiceName] != "running" || !strings.Contains(u.out.String()+u.err.String(), "v1.2.0 answers") {
		u.t.Fatalf("old version not confirmed running\n%s", u.dump())
	}
}

// migrateOnStart makes the new build change apply.db and create a -wal the
// snapshot does not have, as a migrating build would.
func (u *upHarness) migrateOnStart() {
	first := true
	u.svc.onStart = func() {
		if first {
			first = false
			u.write(u.paths().ApplyDB(), "apply-migrated")
			u.write(u.paths().AuditDB()+"-wal", "audit-wal-new")
		}
	}
}

func TestUpgradeStartFailureRollsBack(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.migrateOnStart()
	u.svc.startErrs = []error{errors.New("service did not start")}
	u.assertRolledBack(u.run("--yes"))
	// Events carry the cause code; the error text is on stderr only.
	if d := u.event(events.EvUpgradeRolledBack).Fields["detail"]; d != "start_failed" {
		t.Fatalf("detail %q", d)
	}
	if d := u.event(events.EvAdminAction).Fields["detail"]; d != "start_failed" {
		t.Fatalf("1900 detail %q", d)
	}
	if !strings.Contains(u.err.String(), "service did not start") {
		t.Fatalf("stderr lacks the cause\n%s", u.dump())
	}
	if _, err := os.Stat(u.installed + ".new"); !os.IsNotExist(err) {
		t.Fatalf(".new left after rollback: %v", err)
	}
}

func TestUpgradeWrongVersionRollsBack(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.migrateOnStart()
	u.pipeVersion = "v1.2.0" // the new exe starts but answers with the old version
	u.assertRolledBack(u.run("--yes"))
	if d := u.event(events.EvUpgradeRolledBack).Fields["detail"]; d != "wrong_version" {
		t.Fatalf("detail %q", d)
	}
	waits := 0
	for _, d := range u.sleeps {
		if d == 2*time.Second {
			waits++
		}
	}
	if waits != 30 {
		t.Fatalf("pipe polled with %d waits of 2 s before the first rollback, want 30 (60 s)", waits)
	}
}

func TestUpgradeSilentNewBuildRollsBack(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.migrateOnStart()
	u.silentNew = true // the new build never answers the pipe
	u.assertRolledBack(u.run("--yes"))
	if d := u.event(events.EvUpgradeRolledBack).Fields["detail"]; d != "no_answer" {
		t.Fatalf("detail %q", d)
	}
}

func TestUpgradeWaitsForAudit(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.svc.states[service.AuditServiceName] = "running"
	u.svc.auditRunning = 3 // running for the first check and two polls, then stopped
	if code := u.run("--yes"); code != 0 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if n := strings.Count(u.out.String(), "waiting for the running audit to finish"); n != 1 {
		t.Fatalf("wait line printed %d times\n%s", n, u.dump())
	}
	polls := 0
	for _, d := range u.sleeps {
		if d == 30*time.Second {
			polls++
		}
	}
	if polls != 3 {
		t.Fatalf("%d waits of 30 s, want 3\n%s", polls, u.dump())
	}
	// The audit was never told to stop while it ran: before the stop, State
	// was asked four times (three running answers, then stopped).
	stop := u.svc.index("stop adhibp-audit")
	checks := 0
	for _, c := range u.svc.calls[:max(stop, 0)] {
		if c == "state adhibp-audit" {
			checks++
		}
	}
	if stop < 0 || checks < 4 {
		t.Fatalf("stop at %d after %d state checks; calls %v", stop, checks, u.svc.calls)
	}

	// --now stops it at once.
	n := newUpgrade(t, "v1.2.0", "v1.3.0")
	n.svc.states[service.AuditServiceName] = "running"
	n.svc.auditRunning = 100
	if code := n.run("--yes", "--now"); code != 0 {
		t.Fatalf("--now: exit %d\n%s", code, n.dump())
	}
	if strings.Contains(n.out.String(), "waiting for the running audit") || n.svc.index("stop adhibp-audit") < 0 {
		t.Fatalf("--now waited\n%s", n.dump())
	}
	for _, d := range n.sleeps {
		if d == 30*time.Second {
			t.Fatalf("--now slept\n%s", n.dump())
		}
	}
}

func TestUpgradeWaitInterruptedChangesNothing(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.svc.states[service.AuditServiceName] = "running"
	u.svc.auditRunning = 100
	ctx, cancel := context.WithCancel(context.Background())
	u.ctx = ctx
	u.e.sleep = func(time.Duration) { cancel() }
	if code := u.run("--yes"); code == 0 {
		t.Fatalf("exit 0\n%s", u.dump())
	}
	if u.read(u.installed) != "exe:v1.2.0" || u.svc.index("stop adhibp-sync") >= 0 || u.svc.index("stop adhibp-audit") >= 0 || len(u.events) != 0 {
		t.Fatalf("interrupted wait changed something\n%s", u.dump())
	}
	if _, err := os.Stat(u.snapDir()); !os.IsNotExist(err) {
		t.Fatalf("snapshot made: %v", err)
	}
}

func TestUpgradeSwapUsesRename(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	staged := u.installed + ".new"
	var ops []string
	u.e.renameFile = func(old, new string) error {
		if old == u.installed || new == u.installed {
			ops = append(ops, "rename "+old+" "+new)
		}
		return os.Rename(old, new)
	}
	u.e.copyFile = func(src, dst string) error {
		if dst == u.installed {
			t.Fatalf("the installed path was opened for writing")
		}
		if dst == staged {
			// Staged before any service stops.
			if u.svc.index("stop adhibp-sync") >= 0 {
				t.Fatalf("staged after the services stopped: %v", u.svc.calls)
			}
			ops = append(ops, "stage")
		}
		return copyFileSync(src, dst)
	}
	if code := u.run("--yes"); code != 0 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	want := []string{"stage", "rename " + u.installed + " " + u.installed + ".prev", "rename " + staged + " " + u.installed}
	if strings.Join(ops, "|") != strings.Join(want, "|") {
		t.Fatalf("ops %v, want %v", ops, want)
	}
}

func TestUpgradeStagedCopyMustMatchHash(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.e.copyFile = func(src, dst string) error {
		if dst == u.installed+".new" {
			return os.WriteFile(dst, []byte("exe:tampered"), 0o600)
		}
		return copyFileSync(src, dst)
	}
	if code := u.run("--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:v1.2.0" || u.svc.index("stop adhibp-sync") >= 0 {
		t.Fatalf("changed something\n%s", u.dump())
	}
	if _, err := os.Stat(u.installed + ".new"); !os.IsNotExist(err) {
		t.Fatalf(".new left: %v", err)
	}
	if a := u.event(events.EvAdminAction); a == nil || a.Fields["detail"] != "hash_mismatch" || u.event(events.EvUpgradeRolledBack) != nil {
		t.Fatalf("events %+v", u.events)
	}
}

func TestUpgradeStaleStagedFileReplaced(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.write(u.installed+".new", "exe:stale")
	if code := u.run("--yes"); code != 0 || u.read(u.installed) != "exe:v1.3.0" {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
}

// failRename makes renames from src fail n times before they work.
func (u *upHarness) failRename(src string, n int) {
	u.e.renameFile = func(old, new string) error {
		if old == src && n > 0 {
			n--
			return errors.New("the process cannot access the file")
		}
		return os.Rename(old, new)
	}
}

func (u *upHarness) renamePauses() int {
	n := 0
	for _, d := range u.sleeps {
		if d == renamePause {
			n++
		}
	}
	return n
}

func TestUpgradeRenamesRetry(t *testing.T) {
	// The rollback's rename of .prev back fails twice (the stopped
	// service's image still mapped), then works.
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.migrateOnStart()
	u.svc.startErrs = []error{errors.New("service did not start")}
	u.failRename(u.installed+".prev", 2)
	u.assertRolledBack(u.run("--yes"))
	if n := u.renamePauses(); n != 2 {
		t.Fatalf("%d rename pauses, want 2\n%s", n, u.dump())
	}

	// The forward swap's first rename fails twice, then works.
	f := newUpgrade(t, "v1.2.0", "v1.3.0")
	f.failRename(f.installed, 2)
	if code := f.run("--yes"); code != 0 || f.read(f.installed) != "exe:v1.3.0" || f.read(f.installed+".prev") != "exe:v1.2.0" {
		t.Fatalf("exit %d\n%s", code, f.dump())
	}
	if n := f.renamePauses(); n != 2 {
		t.Fatalf("%d rename pauses, want 2", n)
	}

	// A rename that never works gives up after 20 tries (10 s).
	g := newUpgrade(t, "v1.2.0", "v1.3.0")
	g.failRename(g.installed, 1000)
	if code := g.run("--yes"); code != 1 || g.read(g.installed) != "exe:v1.2.0" {
		t.Fatalf("exit %d\n%s", code, g.dump())
	}
	if n := g.renamePauses(); n != renameTries-1 {
		t.Fatalf("%d rename pauses, want %d", n, renameTries-1)
	}
	if a := g.event(events.EvAdminAction); a == nil || a.Fields["detail"] != "swap_failed" || g.event(events.EvUpgradeRolledBack) != nil {
		t.Fatalf("events %+v", g.events)
	}
}

func TestUpgradeSnapshotFailureChangesNothing(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	// A previous upgrade's .prev exists; it must survive an abort.
	u.write(u.installed+".prev", "exe:v1.1.0")
	u.e.copyFile = func(src, dst string) error {
		if filepath.Base(src) == "audit.db" {
			return errors.New("disk full")
		}
		return copyFileSync(src, dst)
	}
	if code := u.run("--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:v1.2.0" || u.read(u.installed+".prev") != "exe:v1.1.0" {
		t.Fatalf("exe touched\n%s", u.dump())
	}
	if u.event(events.EvUpgradeRolledBack) != nil || u.event(events.EvUpgraded) != nil {
		t.Fatalf("events %v", u.ids())
	}
	if a := u.event(events.EvAdminAction); a == nil || a.Fields["outcome"] != "failed" || a.Fields["action"] != "upgrade" || a.Fields["detail"] != "snapshot_failed" {
		t.Fatalf("1900 = %+v", a)
	}
	// sync was running and is started again; the audit was not running.
	if u.svc.states[service.SyncServiceName] != "running" || u.svc.index("start adhibp-audit") >= 0 {
		t.Fatalf("calls %v", u.svc.calls)
	}
	if _, err := os.Stat(u.snapDir()); !os.IsNotExist(err) {
		t.Fatalf("incomplete snapshot left as %s: %v", u.snapDir(), err)
	}
	if _, err := os.Stat(u.installed + ".new"); !os.IsNotExist(err) {
		t.Fatalf("staged .new left after an abort: %v", err)
	}
}

func TestUpgradeStopFailureChangesNothing(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.svc.stopErr = map[string]error{service.AuditServiceName: errors.New("access denied")}
	if code := u.run("--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:v1.2.0" || u.event(events.EvUpgradeRolledBack) != nil {
		t.Fatalf("changed\n%s", u.dump())
	}
	if u.svc.states[service.SyncServiceName] != "running" {
		t.Fatalf("sync left stopped: %v", u.svc.calls)
	}
}

func TestUpgradeRestoreFailureKeepsPrev(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.svc.startErrs = []error{errors.New("service did not start")}
	u.e.renameFile = func(old, new string) error {
		if old == u.installed+".prev" {
			return errors.New("sharing violation")
		}
		return os.Rename(old, new)
	}
	if code := u.run("--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed+".prev") != "exe:v1.2.0" {
		t.Fatalf(".prev lost\n%s", u.dump())
	}
	// The old exe is not back: 1931's to is the new build still installed.
	newSHA, _ := fileSHA256(u.newExe)
	e := u.event(events.EvUpgradeRolledBack)
	if e == nil || e.Fields["detail"] != "start_failed,restore_failed" || e.Fields["from"] != "v1.3.0" || e.Fields["to"] != "v1.3.0" || e.Fields["sha256"] != newSHA {
		t.Fatalf("1931 = %+v", e)
	}
	msg := u.err.String()
	if !strings.Contains(msg, u.installed+".prev") || !strings.Contains(msg, u.snapDir()) {
		t.Fatalf("message does not say where the old exe and snapshot are\n%s", u.dump())
	}
	// With the old exe not back in place, nothing is started on the new one.
	if u.svc.count("start adhibp-sync") != 1 {
		t.Fatalf("calls %v", u.svc.calls)
	}
}

func TestUpgradePlanWarningIsNotAFailure(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.planErr = errors.New("exit status 1")
	if code := u.run("--yes"); code != 0 || !strings.Contains(u.err.String(), "warning") {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	u2 := newUpgrade(t, "v1.2.0", "v1.3.0")
	if code := u2.run("--yes"); code != 0 || strings.Contains(u2.out.String(), "plan:") {
		t.Fatalf("no changes printed a plan line\n%s", u2.dump())
	}
}

func TestParseVersionOutput(t *testing.T) {
	for in, want := range map[string]string{
		"adhibp v1.2.3 (abc, 2026-12-01)\n": "v1.2.3",
		"adhibp dev (unknown, unknown)\n":   "dev",
		"v1.0.0\n":                          "v1.0.0", // v1 builds print the bare version
		"dev\n":                             "dev",
		// What make windows stamps after a vX.Y.Z tag, clean or not.
		"adhibp v2.1.0-3-gabc1234 (abc1234, 2026-12-01)\n":       "v2.1.0-3-gabc1234",
		"adhibp v2.1.0-3-gabc1234-dirty (abc1234, 2026-12-01)\n": "v2.1.0-3-gabc1234-dirty",
	} {
		got, err := parseVersionOutput(in)
		if err != nil || got != want {
			t.Fatalf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "usage: adhibp <command>", "adhibp banana (x, y)"} {
		if _, err := parseVersionOutput(bad); err == nil {
			t.Fatalf("%q parsed", bad)
		}
	}
}

func TestExePathStripsQuotesAndArguments(t *testing.T) {
	for in, want := range map[string]string{
		`"C:\Program Files\adhibp\adhibp.exe" service sync --status-group S-1-5-21-1`: `C:\Program Files\adhibp\adhibp.exe`,
		`"C:\Program Files\adhibp\adhibp.exe"`:                                        `C:\Program Files\adhibp\adhibp.exe`,
		`C:\Program Files\adhibp\adhibp.exe service audit`:                            `C:\Program Files\adhibp\adhibp.exe`,
		`C:\tools\adhibp.EXE service sync`:                                            `C:\tools\adhibp.EXE`,
	} {
		if got := exePath(in); got != want {
			t.Fatalf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestRestartViaOnlyRestartsARunningService(t *testing.T) {
	f := &fakeSvc{states: map[string]string{service.SyncServiceName: "stopped"}}
	if ok, err := restartVia(context.Background(), f, service.SyncServiceName); ok || err != nil || f.index("stop adhibp-sync") >= 0 {
		t.Fatalf("stopped: %v %v %v", ok, err, f.calls)
	}
	f.states[service.SyncServiceName] = "running"
	if ok, err := restartVia(context.Background(), f, service.SyncServiceName); !ok || err != nil || f.index("stop adhibp-sync") > f.index("start adhibp-sync") {
		t.Fatalf("running: %v %v %v", ok, err, f.calls)
	}
}

// newRollback is an install where v1.3.0 is installed and the upgrade from
// v1.2.0 left v1.2.0 as .prev and its state snapshot in upgrade-v1.2.0.
func newRollback(t *testing.T) *upHarness {
	t.Helper()
	u := newUpgrade(t, "v1.3.0", "v1.4.0")
	u.write(u.prevPath(), "exe:v1.2.0")
	return u
}

func (u *upHarness) prevPath() string { return u.installed + ".prev" }

func (u *upHarness) rollback(extra ...string) int {
	args := append(u.args("--rollback", "-m", "bad build"), extra...)
	return runUpgradeCtx(u.ctx, args, u.e)
}

// assertUnchanged checks a refused or declined rollback touched nothing.
func (u *upHarness) assertUnchanged() {
	u.t.Helper()
	if u.read(u.installed) != "exe:v1.3.0" || u.read(u.prevPath()) != "exe:v1.2.0" || u.read(u.paths().ApplyDB()) != "apply-old" {
		u.t.Fatalf("files changed\n%s", u.dump())
	}
	for _, c := range u.svc.calls {
		if strings.HasPrefix(c, "stop ") || strings.HasPrefix(c, "start ") {
			u.t.Fatalf("service touched: %v", u.svc.calls)
		}
	}
	if len(u.events) != 0 {
		u.t.Fatalf("events %v", u.ids())
	}
}

func TestUpgradeRollbackExeOnly(t *testing.T) {
	u := newRollback(t)
	prevSHA, _ := fileSHA256(u.prevPath())
	newSHA, _ := fileSHA256(u.installed)
	if code := u.rollback("--yes"); code != 0 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if got := u.read(u.installed); got != "exe:v1.2.0" {
		t.Fatalf("installed = %q\n%s", got, u.dump())
	}
	// The build rolled back from becomes .prev: a later rollback goes forward.
	if got := u.read(u.prevPath()); got != "exe:v1.3.0" {
		t.Fatalf(".prev = %q", got)
	}
	if _, err := os.Stat(u.installed + ".rb"); !os.IsNotExist(err) {
		t.Fatalf(".rb left: %v", err)
	}
	// The databases are not touched.
	p := u.paths()
	if u.read(p.ApplyDB()) != "apply-old" || u.read(p.StateDB()+"-wal") != "state-wal-old" || u.read(p.Config()) != "config-old" {
		t.Fatalf("state changed\n%s", u.dump())
	}
	// The previous build's plan was run against the current state.
	if len(u.planCalls) != 1 || u.planCalls[0] != u.prevPath()+" plan --root "+u.root {
		t.Fatalf("plan calls %v", u.planCalls)
	}
	e := u.event(events.EvUpgradeRolledBack)
	if e == nil || e.Fields["detail"] != "manual" || e.Fields["from"] != "v1.3.0" || e.Fields["to"] != "v1.2.0" || e.Fields["sha256"] != prevSHA || e.Fields["reason"] != "bad build" {
		t.Fatalf("1931 = %+v\n%s", e, u.dump())
	}
	a := u.event(events.EvAdminAction)
	if a == nil || a.Fields["action"] != "upgrade_rollback" || a.Fields["outcome"] != "" || a.Fields["sha256"] != prevSHA {
		t.Fatalf("1900 = %+v", a)
	}
	if u.event(events.EvUpgraded) != nil {
		t.Fatal("1930 on a rollback")
	}
	stopSync, stopAudit, startSync := u.svc.index("stop adhibp-sync"), u.svc.index("stop adhibp-audit"), u.svc.index("start adhibp-sync")
	if stopSync < 0 || stopAudit < 0 || startSync < stopAudit || u.svc.count("start adhibp-sync") != 1 {
		t.Fatalf("calls %v", u.svc.calls)
	}
	if !strings.Contains(u.out.String(), "rolled back v1.3.0 → v1.2.0") {
		t.Fatalf("output\n%s", u.dump())
	}

	// Rolling back again goes forward to the build just rolled back from.
	u.reset()
	u.planCalls = nil
	if code := u.rollback("--yes"); code != 0 || u.read(u.installed) != "exe:v1.3.0" || u.read(u.prevPath()) != "exe:v1.2.0" {
		t.Fatalf("second rollback: exit %d\n%s", code, u.dump())
	}
	if e := u.event(events.EvUpgradeRolledBack); e == nil || e.Fields["sha256"] != newSHA {
		t.Fatalf("second 1931 = %+v", e)
	}
}

func TestUpgradeRollbackRefusesNewerSchema(t *testing.T) {
	u := newRollback(t)
	u.planErr = errors.New("exit status 1")
	u.planStderr = "\nplan: database schema version 2 is newer than this build (1)\nmore\n"
	if code := u.rollback("--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	msg := u.err.String()
	for _, want := range []string{"the previous build (v1.2.0) does not accept the current state", "database schema version 2 is newer than this build (1)", "--restore-snapshot restores the state saved before the upgrade"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message lacks %q\n%s", want, u.dump())
		}
	}
	u.assertUnchanged()
}

func TestUpgradeRollbackNoPrev(t *testing.T) {
	u := newRollback(t)
	os.Remove(u.prevPath())
	if code := u.rollback("--yes"); code != 1 || !strings.Contains(u.err.String(), u.prevPath()) {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:v1.3.0" || len(u.events) != 0 || u.svc.index("stop adhibp-sync") >= 0 || len(u.planCalls) != 0 {
		t.Fatalf("changed something\n%s", u.dump())
	}
}

func TestUpgradeRollbackRequiresReason(t *testing.T) {
	u := newRollback(t)
	if code := runUpgradeCtx(u.ctx, u.args("--rollback", "--yes"), u.e); code != 2 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	// An exe argument or upgrade-only flags make no sense with --rollback.
	for _, extra := range [][]string{{"some.exe"}, {"--allow-dev"}, {"--allow-downgrade"}} {
		u.reset()
		if code := u.rollback(append([]string{"--yes"}, extra...)...); code != 2 {
			t.Fatalf("%v: exit %d\n%s", extra, code, u.dump())
		}
	}
	// --restore-snapshot is for --rollback only.
	u.reset()
	if code := u.run("--yes", "--restore-snapshot"); code != 2 {
		t.Fatalf("upgrade --restore-snapshot: exit %d\n%s", code, u.dump())
	}
	u.assertUnchanged()
}

func TestUpgradeRollbackAsksForConfirmation(t *testing.T) {
	u := newRollback(t)
	u.e.in = strings.NewReader("n\n")
	if code := u.rollback(); code != 1 || !strings.Contains(u.out.String(), "[y/N]") {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	u.assertUnchanged()
	u.reset()
	u.e.in = strings.NewReader("y\n")
	if code := u.rollback(); code != 0 || u.read(u.installed) != "exe:v1.2.0" {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
}

// trustRegistry gives the upgrade harness the fake host with a trusted
// admin folder, so apply history is read through the apply registry. On
// this platform the registry file (root + `\admin\apply.db`) is not
// Paths.ApplyDB(), which the snapshot holds; on Windows they are one file.
func (u *upHarness) trustRegistry() {
	u.host.Paths[u.root+`\admin`] = plan.FakePath{Dir: true, SDDL: "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"}
	u.e.newHost = func(string) (plan.Host, error) { return u.host, nil }
}

// snapshotWithLoss snapshots the state as the upgrade from v1.2.0 would
// have, with config version 1 recorded before the snapshot time and
// version 2 and two ledger changes after it, then changes the live files.
func (u *upHarness) snapshotWithLoss() {
	u.t.Helper()
	u.trustRegistry()
	p := u.paths()
	os.Remove(p.AuditDB())
	snapTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	before, after := snapTime.Add(-time.Hour), snapTime.Add(time.Hour)
	reg := u.historyReg()
	for i, at := range []time.Time{before, after} {
		if _, err := reg.AddVersion(state.ConfigVersion{AppliedAt: at, Caller: "x", Reason: "r", Kind: "apply", Config: []byte{byte('a' + i)}}); err != nil {
			u.t.Fatal(err)
		}
	}
	ledger, err := state.OpenAudit(p.AuditDB(), false)
	if err != nil {
		u.t.Fatal(err)
	}
	if err := ledger.Flag(state.Flag{GUID: ad.GUID{1}, SAM: "a", FlaggedAt: before, Status: state.StatusFlagged}); err != nil {
		u.t.Fatal(err)
	}
	ledger.Close()
	snap := u.snapDir()
	if err := takeSnapshot(copyFileSync, snap, snapshotFiles(p, p.Config())); err != nil {
		u.t.Fatal(err)
	}
	if err := os.Chtimes(snap, snapTime, snapTime); err != nil {
		u.t.Fatal(err)
	}
	if ledger, err = state.OpenAudit(p.AuditDB(), false); err != nil {
		u.t.Fatal(err)
	}
	if err := ledger.Flag(state.Flag{GUID: ad.GUID{2}, SAM: "b", FlaggedAt: after, Status: state.StatusFlagged}); err != nil {
		u.t.Fatal(err)
	}
	if err := ledger.CloseFlag(ad.GUID{1}, "changed"); err != nil {
		u.t.Fatal(err)
	}
	ledger.Close()
	u.write(p.ApplyDB(), "apply-new")
	u.write(p.Config(), "config-new")
}

func TestUpgradeRollbackRestoreSnapshotListsLoss(t *testing.T) {
	u := newRollback(t)
	u.oldV = "v1.2.0" // snapDir() names the snapshot of the upgrade from v1.2.0
	u.now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	u.snapshotWithLoss()
	// The previous build would refuse the state: --restore-snapshot does
	// not ask it.
	u.planErr = errors.New("exit status 1")
	if code := u.rollback("--restore-snapshot", "--yes"); code != 0 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if len(u.planCalls) != 0 {
		t.Fatalf("plan run with --restore-snapshot: %v", u.planCalls)
	}
	out := u.out.String()
	for _, want := range []string{"config versions applied after the snapshot", "2", "2 audit ledger rows"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q\n%s", want, u.dump())
		}
	}
	if strings.Contains(out, "versions applied after the snapshot (") && !strings.Contains(out, "after the snapshot (1): 2") {
		t.Fatalf("loss lists more than version 2\n%s", u.dump())
	}
	p := u.paths()
	if u.read(p.ApplyDB()) != "apply-old" {
		t.Fatalf("apply.db is not the snapshot\n%s", u.dump())
	}
	if u.read(p.Config()) != "config-old" {
		t.Fatalf("config = %q", u.read(p.Config()))
	}
	// Side files are put back as the snapshot has them.
	if u.read(p.StateDB()+"-wal") != "state-wal-old" {
		t.Fatalf("state.db-wal = %q", u.read(p.StateDB()+"-wal"))
	}
	// The state being discarded is kept.
	kept := filepath.Join(p.AdminDir(), "rollback-v1.3.0")
	if got, _ := os.ReadFile(filepath.Join(kept, "apply.db")); string(got) != "apply-new" {
		t.Fatalf("current state not kept in %s\n%s", kept, u.dump())
	}
	if !strings.Contains(out, kept) {
		t.Fatalf("output does not say where the discarded state is\n%s", u.dump())
	}
	if u.read(u.installed) != "exe:v1.2.0" || u.read(u.prevPath()) != "exe:v1.3.0" {
		t.Fatalf("exe not swapped\n%s", u.dump())
	}
	if e := u.event(events.EvUpgradeRolledBack); e == nil || e.Fields["detail"] != "manual" {
		t.Fatalf("1931 = %+v", e)
	}
	if a := u.event(events.EvAdminAction); a == nil || a.Fields["action"] != "upgrade_rollback" || a.Fields["outcome"] != "" {
		t.Fatalf("1900 = %+v", a)
	}
	// The rollback is recorded in apply history through the registry.
	acts, err := u.historyReg().AdminActions()
	if err != nil || len(acts) == 0 || acts[len(acts)-1].Action != "upgrade_rollback" {
		t.Fatalf("admin actions %+v %v", acts, err)
	}
}

func TestUpgradeRollbackRestoreSnapshotAsks(t *testing.T) {
	u := newRollback(t)
	u.oldV = "v1.2.0"
	u.snapshotWithLoss()
	u.e.in = strings.NewReader("\n")
	if code := u.rollback("--restore-snapshot"); code != 1 || !strings.Contains(u.out.String(), "restore? [y/N]") {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.paths().ApplyDB()) != "apply-new" || u.read(u.installed) != "exe:v1.3.0" || len(u.events) != 0 || u.svc.index("stop adhibp-sync") >= 0 {
		t.Fatalf("declined restore changed something\n%s", u.dump())
	}
}

func TestUpgradeRollbackRestoreSnapshotMissing(t *testing.T) {
	u := newRollback(t)
	if code := u.rollback("--restore-snapshot", "--yes"); code != 1 || !strings.Contains(u.err.String(), "upgrade-v1.2.0") {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	u.assertUnchanged()
}

func TestUpgradeRollbackUnreadableLedgerIsANote(t *testing.T) {
	u := newRollback(t) // apply.db and audit.db are not databases here
	u.oldV = "v1.2.0"
	p := u.paths()
	if err := takeSnapshot(copyFileSync, u.snapDir(), snapshotFiles(p, p.Config())); err != nil {
		t.Fatal(err)
	}
	if code := u.rollback("--restore-snapshot", "--yes"); code != 0 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if !strings.Contains(u.out.String(), "could not read audit.db") || !strings.Contains(u.out.String(), "could not read apply.db") {
		t.Fatalf("no note\n%s", u.dump())
	}
}

func TestUpgradeRollbackRecoversMissingInstalled(t *testing.T) {
	// A crash between upgrade's two renames: installed moved to .prev, the
	// staged .new not yet renamed in.
	u := newRollback(t)
	os.Rename(u.prevPath(), u.prevPath()+".x")
	os.Rename(u.installed, u.prevPath())
	os.Remove(u.prevPath() + ".x")
	u.write(u.installed+".new", "exe:v1.4.0")
	u.svc.states[service.SyncServiceName] = "stopped"
	if code := u.rollback("--yes"); code != 0 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:v1.3.0" {
		t.Fatalf("installed = %q\n%s", u.read(u.installed), u.dump())
	}
	if u.read(u.installed+".new") != "exe:v1.4.0" {
		t.Fatalf(".new not left in place\n%s", u.dump())
	}
	if len(u.planCalls) != 0 {
		t.Fatalf("plan run: %v", u.planCalls)
	}
	out := u.out.String()
	if !strings.Contains(out, "recovered: installed path was missing; restored the previous build") || !strings.Contains(out, u.installed+".new") {
		t.Fatalf("output\n%s", u.dump())
	}
	if u.svc.states[service.SyncServiceName] != "running" {
		t.Fatalf("sync not started: %v", u.svc.calls)
	}
	if e := u.event(events.EvUpgradeRolledBack); e == nil || e.Fields["to"] != "v1.3.0" || e.Fields["detail"] != "recovered" {
		t.Fatalf("1931 = %+v", e)
	}
	if a := u.event(events.EvAdminAction); a == nil || a.Fields["action"] != "upgrade_rollback" || a.Fields["outcome"] != "" {
		t.Fatalf("1900 = %+v", a)
	}
}

// assertRollbackFailed checks a failed rollback left v1.3.0 installed and
// answering, v1.2.0 as .prev and recorded the failure.
func (u *upHarness) assertRollbackFailed(code int, detail string) {
	u.t.Helper()
	if code != 1 {
		u.t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:v1.3.0" || u.read(u.prevPath()) != "exe:v1.2.0" {
		u.t.Fatalf("installed %q, .prev %q\n%s", u.read(u.installed), u.read(u.prevPath()), u.dump())
	}
	if _, err := os.Stat(u.installed + ".rb"); !os.IsNotExist(err) {
		u.t.Fatalf(".rb left: %v", err)
	}
	if u.event(events.EvUpgradeRolledBack) != nil {
		u.t.Fatalf("1931 on a failed rollback")
	}
	a := u.event(events.EvAdminAction)
	if a == nil || a.Fields["action"] != "upgrade_rollback" || a.Fields["outcome"] != "failed" || a.Fields["detail"] != detail {
		u.t.Fatalf("1900 = %+v\n%s", a, u.dump())
	}
	if u.svc.states[service.SyncServiceName] != "running" || !strings.Contains(u.err.String(), "v1.3.0 answers") {
		u.t.Fatalf("v1.3.0 not confirmed running\n%s", u.dump())
	}
}

func TestUpgradeRollbackOldBuildFailsGoesBack(t *testing.T) {
	u := newRollback(t)
	u.svc.startErrs = []error{errors.New("service did not start")}
	u.assertRollbackFailed(u.rollback("--yes"), "start_failed")
	if !strings.Contains(u.err.String(), "service did not start") {
		t.Fatalf("cause not on stderr\n%s", u.dump())
	}
}

func TestUpgradeRollbackSilentOldBuildGoesBack(t *testing.T) {
	u := newRollback(t)
	u.newV = "v1.2.0" // silentNew: the v1.2.0 build never answers
	u.silentNew = true
	u.assertRollbackFailed(u.rollback("--yes"), "no_answer")
}

func TestUpgradeRollbackSwapFailureKeepsInstalled(t *testing.T) {
	// The rename of .prev to the installed path never works: the moved
	// exe is renamed back.
	u := newRollback(t)
	u.failRename(u.prevPath(), 1000)
	u.assertRollbackFailed(u.rollback("--yes"), "swap_failed")
}

func TestUpgradeRollbackRestoreFailurePutsStateBack(t *testing.T) {
	u := newRollback(t)
	u.oldV = "v1.2.0"
	u.snapshotWithLoss()
	u.e.copyFile = func(src, dst string) error {
		if filepath.Dir(src) == u.snapDir() && filepath.Base(src) == "audit.db" {
			return errors.New("disk full")
		}
		return copyFileSync(src, dst)
	}
	code := u.rollback("--restore-snapshot", "--yes")
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.paths().ApplyDB()) != "apply-new" {
		t.Fatalf("apply.db not put back\n%s", u.dump())
	}
	if u.read(u.paths().Config()) != "config-new" {
		t.Fatalf("config not put back")
	}
	if u.read(u.installed) != "exe:v1.3.0" || u.read(u.prevPath()) != "exe:v1.2.0" {
		t.Fatalf("exe moved\n%s", u.dump())
	}
	if a := u.event(events.EvAdminAction); a == nil || a.Fields["outcome"] != "failed" || a.Fields["detail"] != "restore_failed" {
		t.Fatalf("1900 = %+v", a)
	}
	if u.svc.states[service.SyncServiceName] != "running" {
		t.Fatalf("sync not started again: %v", u.svc.calls)
	}
}

func TestUpgradeRollbackStopFailureChangesNothing(t *testing.T) {
	u := newRollback(t)
	u.svc.stopErr = map[string]error{service.AuditServiceName: errors.New("access denied")}
	if code := u.rollback("--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:v1.3.0" || u.read(u.prevPath()) != "exe:v1.2.0" || u.svc.states[service.SyncServiceName] != "running" {
		t.Fatalf("changed\n%s", u.dump())
	}
	if a := u.event(events.EvAdminAction); a == nil || a.Fields["outcome"] != "failed" || a.Fields["detail"] != "stop_failed" {
		t.Fatalf("1900 = %+v", a)
	}
}

func TestUpgradeRollbackUntrustedRegistryIsANote(t *testing.T) {
	u := newRollback(t)
	u.oldV = "v1.2.0"
	u.snapshotWithLoss()
	u.host.Paths[u.root+`\admin`] = plan.FakePath{Dir: true, SDDL: "O:BAD:(A;;FA;;;WD)"}
	if code := u.rollback("--restore-snapshot", "--yes"); code != 0 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if !strings.Contains(u.out.String(), "could not read apply.db") || strings.Contains(u.out.String(), "versions applied after the snapshot (") {
		t.Fatalf("no note\n%s", u.dump())
	}
}

// failRenamesTo makes every rename to dst fail once fail() reports true.
func (u *upHarness) failRenamesTo(dst string, fail func() bool) {
	u.e.renameFile = func(old, new string) error {
		if new == dst && fail() {
			return errors.New("the process cannot access the file")
		}
		return os.Rename(old, new)
	}
}

func TestUpgradeRollbackSwapLosesExe(t *testing.T) {
	// The rename of .prev in fails and so does putting .rb back.
	u := newRollback(t)
	u.oldV = "v1.2.0"
	u.snapshotWithLoss()
	u.failRenamesTo(u.installed, func() bool { return true })
	if code := u.rollback("--restore-snapshot", "--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if _, err := os.Stat(u.installed); !os.IsNotExist(err) {
		t.Fatalf("installed exists: %v", err)
	}
	if u.read(u.installed+".rb") != "exe:v1.3.0" || u.read(u.prevPath()) != "exe:v1.2.0" {
		t.Fatalf("builds moved\n%s", u.dump())
	}
	msg := u.err.String()
	for _, want := range []string{"v1.3.0 is " + u.installed + ".rb", "v1.2.0 is " + u.prevPath(), "the state was not put back", filepath.Join(u.paths().AdminDir(), "rollback-v1.3.0")} {
		if !strings.Contains(msg, want) {
			t.Fatalf("stderr lacks %q\n%s", want, u.dump())
		}
	}
	if a := u.event(events.EvAdminAction); a == nil || a.Fields["outcome"] != "failed" || a.Fields["detail"] != "swap_failed,exe_missing" {
		t.Fatalf("1900 = %+v", a)
	}
	if u.svc.index("start adhibp-sync") >= 0 {
		t.Fatalf("started with no exe: %v", u.svc.calls)
	}
}

func TestUpgradeRollbackUndoLosesExe(t *testing.T) {
	// v1.2.0 does not start; undoing, the rename of .prev (now v1.3.0) in
	// fails and so does putting .rb (v1.2.0) back.
	u := newRollback(t)
	u.oldV = "v1.2.0"
	u.snapshotWithLoss()
	started := false
	u.svc.onStart = func() { started = true }
	u.svc.startErrs = []error{errors.New("service did not start")}
	u.failRenamesTo(u.installed, func() bool { return started })
	if code := u.rollback("--restore-snapshot", "--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if _, err := os.Stat(u.installed); !os.IsNotExist(err) {
		t.Fatalf("installed exists: %v", err)
	}
	if u.read(u.installed+".rb") != "exe:v1.2.0" || u.read(u.prevPath()) != "exe:v1.3.0" {
		t.Fatalf("builds moved\n%s", u.dump())
	}
	msg := u.err.String()
	for _, want := range []string{"v1.2.0 is " + u.installed + ".rb", "v1.3.0 is " + u.prevPath(), "the state was not put back", filepath.Join(u.paths().AdminDir(), "rollback-v1.3.0")} {
		if !strings.Contains(msg, want) {
			t.Fatalf("stderr lacks %q\n%s", want, u.dump())
		}
	}
	// The live state is still the snapshot: it was not put back.
	if u.read(u.paths().ApplyDB()) != "apply-old" {
		t.Fatalf("apply.db = %q", u.read(u.paths().ApplyDB()))
	}
	if a := u.event(events.EvAdminAction); a == nil || a.Fields["outcome"] != "failed" || a.Fields["detail"] != "start_failed,undo_failed,exe_missing" {
		t.Fatalf("1900 = %+v", a)
	}
	if n := u.svc.count("start adhibp-sync"); n != 1 {
		t.Fatalf("started %d times: %v", n, u.svc.calls)
	}
}

func TestUpgradeRollbackUnknownInstalledUndoAcceptsAnyVersion(t *testing.T) {
	// The installed build does not report a version; v1.2.0 fails to
	// start, so the undo puts it back and needs only an answer from it.
	u := newRollback(t)
	u.write(u.installed, "exe:garbage")
	u.svc.startErrs = []error{errors.New("service did not start")}
	if code := u.rollback("--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:garbage" || u.read(u.prevPath()) != "exe:v1.2.0" {
		t.Fatalf("not put back\n%s", u.dump())
	}
	if !strings.Contains(u.err.String(), "unknown answers on the status pipe") {
		t.Fatalf("stderr\n%s", u.dump())
	}
	if a := u.event(events.EvAdminAction); a == nil || a.Fields["detail"] != "start_failed" {
		t.Fatalf("1900 = %+v", a)
	}
}

// The first upgrade on a real install: the installed build predates
// version stamping (it prints a bare "dev") and its apply.db is at schema 1
// (registry only). The new build fails to start, so upgrade rolls back on
// its own; nothing on the way back may migrate apply.db, or the old build
// would refuse it.
func TestUpgradeFromBareDevRollbackKeepsApplySchema(t *testing.T) {
	u := newUpgrade(t, "dev", "v1.3.0")
	run := u.e.runExe
	u.e.runExe = func(ctx context.Context, path string, args ...string) (string, string, error) {
		if len(args) == 1 && args[0] == "version" && u.read(path) == "exe:dev" {
			return "dev\n", "", nil // builds before stamping print only this
		}
		return run(ctx, path, args...)
	}
	u.trustRegistry()
	// On Windows the registry and the snapshotted apply.db are one file;
	// here they are two, so both start at schema 1 and both are checked.
	live, reg := u.paths().ApplyDB(), plan.ApplyDBPath(u.root)
	for _, p := range []string{live, reg} {
		os.Remove(p)
		if err := state.CreateApplyAtSchema(p, 1); err != nil {
			t.Fatal(err)
		}
	}
	// The new build migrates the live apply.db before it fails.
	first := true
	u.svc.onStart = func() {
		if first {
			first = false
			if db, err := state.OpenApply(live); err == nil {
				db.Close()
			}
		}
	}
	u.svc.startErrs = []error{errors.New("service did not start")}
	if code := u.run("--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if got := u.read(u.installed); got != "exe:dev" {
		t.Fatalf("installed = %q\n%s", got, u.dump())
	}
	for _, p := range []string{live, reg} {
		if v := schemaOf(t, p); v != 1 {
			t.Fatalf("%s is at schema %d after the rollback, want 1\n%s", p, v, u.dump())
		}
	}
	e := u.event(events.EvUpgradeRolledBack)
	if e == nil || e.Fields["from"] != "v1.3.0" || e.Fields["to"] != "dev" || e.Fields["detail"] != "start_failed" {
		t.Fatalf("1931 = %+v\n%s", e, u.dump())
	}
	if a := u.event(events.EvAdminAction); a == nil || a.Fields["outcome"] != "failed" {
		t.Fatalf("1900 = %+v", a)
	}
	if !strings.Contains(u.err.String(), "rolled back: dev answers") {
		t.Fatalf("old build not confirmed\n%s", u.dump())
	}
}

// The staged copy's path is the installed one's too: giving it as the new
// exe would have stage() delete the file it is about to copy.
func TestUpgradeRefusesStagedPathAsNewExe(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.newExe = u.installed + ".new"
	u.write(u.newExe, "exe:v1.3.0")
	if code := u.run("--yes"); code == 0 || !strings.Contains(u.err.String(), "give a copy of the new build from somewhere else") {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.newExe) != "exe:v1.3.0" || u.read(u.installed) != "exe:v1.2.0" || len(u.events) != 0 {
		t.Fatalf("refusal changed something\n%s", u.dump())
	}
}

// An installed build whose version does not parse (a build stamped from a
// git describe that is not vX.Y.Z) is treated as unknown: the new build may
// be older, so --allow-downgrade is required, and a rollback to it accepts
// any version on the pipe.
func TestUpgradeUnparseableInstalledVersion(t *testing.T) {
	u := newUpgrade(t, "v1-140-g910f2ce", "v1.3.0")
	if code := u.run("--yes"); code == 0 || !strings.Contains(u.err.String(), "--allow-downgrade") {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if !strings.Contains(u.err.String(), "warning: the installed build") || u.read(u.installed) != "exe:v1-140-g910f2ce" || len(u.events) != 0 {
		t.Fatalf("refusal\n%s", u.dump())
	}

	u.reset()
	u.svc.startErrs = []error{errors.New("service did not start")}
	if code := u.run("--yes", "--allow-downgrade"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:v1-140-g910f2ce" || !strings.Contains(u.err.String(), "rolled back: unknown answers") {
		t.Fatalf("not rolled back\n%s", u.dump())
	}
	if _, err := os.Stat(filepath.Join(u.paths().AdminDir(), "upgrade-unknown")); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if e := u.event(events.EvUpgradeRolledBack); e == nil || e.Fields["to"] != "unknown" || e.Fields["detail"] != "start_failed" {
		t.Fatalf("1931 = %+v", e)
	}

	u.reset()
	if code := u.run("--yes", "--allow-downgrade"); code != 0 || u.read(u.installed) != "exe:v1.3.0" {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if e := u.event(events.EvUpgraded); e == nil || e.Fields["from"] != "unknown" {
		t.Fatalf("1930 = %+v", e)
	}
}

// realState makes the live apply.db (at applySchema), state.db and audit.db
// real databases and snapshots them as the upgrade from v1.2.0 would have,
// with the snapshot's apply.db at snapApply.
func (u *upHarness) realState(applySchema, snapApply int) {
	u.t.Helper()
	p := u.paths()
	for _, f := range []string{p.ApplyDB(), p.StateDB(), p.StateDB() + "-wal", p.AuditDB()} {
		os.Remove(f)
	}
	if err := state.CreateApplyAtSchema(p.ApplyDB(), snapApply); err != nil {
		u.t.Fatal(err)
	}
	s, err := state.OpenState(p.StateDB())
	if err != nil {
		u.t.Fatal(err)
	}
	s.Close()
	u.newLedger().Close()
	if err := takeSnapshot(copyFileSync, filepath.Join(p.AdminDir(), "upgrade-v1.2.0"), snapshotFiles(p, p.Config())); err != nil {
		u.t.Fatal(err)
	}
	os.Remove(p.ApplyDB())
	if err := state.CreateApplyAtSchema(p.ApplyDB(), applySchema); err != nil {
		u.t.Fatal(err)
	}
}

// An exe-only rollback is refused when a live database is at a higher
// schema than the snapshot taken before the upgrade from the previous
// build: the installed build migrated it, even if the previous build's
// plan cannot tell (a build from before history).
func TestUpgradeRollbackRefusesLiveSchemaAboveSnapshot(t *testing.T) {
	u := newRollback(t)
	u.realState(2, 1)
	if code := u.rollback("--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	msg := u.err.String()
	for _, want := range []string{"apply.db is at schema 2", "holds schema 1", "--restore-snapshot"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message lacks %q\n%s", want, u.dump())
		}
	}
	if u.read(u.installed) != "exe:v1.3.0" || u.svc.index("stop adhibp-sync") >= 0 || len(u.events) != 0 || len(u.planCalls) != 0 {
		t.Fatalf("refusal changed something\n%s", u.dump())
	}
	if v := schemaOf(t, u.paths().ApplyDB()); v != 2 {
		t.Fatalf("apply.db at %d", v)
	}

	// The same schemas as the snapshot: the previous build's plan decides.
	u = newRollback(t)
	u.realState(1, 1)
	if code := u.rollback("--yes"); code != 0 || u.read(u.installed) != "exe:v1.2.0" {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if len(u.planCalls) != 1 {
		t.Fatalf("plan calls %v", u.planCalls)
	}
}

// A previous build's plan that fails for some other reason (the directory
// is unreachable) is not a case for --restore-snapshot.
func TestUpgradeRollbackPlanFailsForOtherReason(t *testing.T) {
	u := newRollback(t)
	u.planErr = errors.New("exit status 1")
	u.planStderr = "plan: connect to dc1.corp.contoso.com: connection refused\n"
	if code := u.rollback("--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	msg := u.err.String()
	if !strings.Contains(msg, "connection refused") || !strings.Contains(msg, "fix the cause") || strings.Contains(msg, "--restore-snapshot") {
		t.Fatalf("message\n%s", u.dump())
	}
	u.assertUnchanged()

	// Unknown config keys: the config was edited for the newer build.
	u = newRollback(t)
	u.planErr = errors.New("exit status 1")
	u.planStderr = "plan: parse adhibp.yaml: yaml: unmarshal errors:\n  line 9: field drift not found in type config.Config\n"
	if code := u.rollback("--yes"); code != 1 || !strings.Contains(u.err.String(), "--restore-snapshot restores the state saved before the upgrade") {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	u.assertUnchanged()
}

// TestReplaceFileKeepsTargetSecurity: a restored file takes the security
// descriptor of the file it replaces (a config with an explicit, protected
// DACL must not come back with the folder's inherited one), applied to the
// temporary copy before it is renamed into place.
func TestReplaceFileKeepsTargetSecurity(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "snap.yaml")
	dst := filepath.Join(dir, "adhibp.yaml")
	if err := os.WriteFile(src, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls []string
	e := &env{
		copyFile:   copyFileSync,
		renameFile: os.Rename,
		sleep:      func(time.Duration) {},
		keepSecurity: func(from, to string) error {
			if b, err := os.ReadFile(to); err != nil || string(b) != "new" {
				t.Errorf("keepSecurity ran on %s before the copy was complete (%q, %v)", to, b, err)
			}
			calls = append(calls, from+" -> "+to)
			return nil
		},
	}
	if err := e.replaceFile(src, dst); err != nil {
		t.Fatal(err)
	}
	if want := dst + " -> " + dst + ".restore"; len(calls) != 1 || calls[0] != want {
		t.Fatalf("keepSecurity calls = %v, want [%s]", calls, want)
	}
	if b, _ := os.ReadFile(dst); string(b) != "new" {
		t.Fatalf("dst = %q, want new", b)
	}

	// A target that does not exist has no security to keep.
	calls = nil
	missing := filepath.Join(dir, "state.db-wal")
	if err := e.replaceFile(src, missing); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("keepSecurity called for a missing target: %v", calls)
	}

	// A failure to copy the security leaves the target untouched.
	e.keepSecurity = func(string, string) error { return errors.New("access denied") }
	if err := os.WriteFile(dst, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.replaceFile(src, dst); err == nil {
		t.Fatal("replaceFile succeeded although the security could not be kept")
	}
	if b, _ := os.ReadFile(dst); string(b) != "old" {
		t.Fatalf("dst = %q after a failed restore, want old", b)
	}
	if _, err := os.Lstat(dst + ".restore"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("temporary copy left behind: %v", err)
	}
}

// --restore-snapshot puts back an audit.db from before the pause, so the
// rolled-back build would enforce at its next nightly: an active pause is a
// reason to refuse until it is resumed (Fable R3 review M7).
func TestUpgradeRollbackRestoreSnapshotRefusesWhilePaused(t *testing.T) {
	u := newRollback(t)
	u.oldV = "v1.2.0"
	u.now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	u.snapshotWithLoss()
	ledger, err := state.OpenAudit(u.paths().AuditDB(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.SetPause(state.PauseState{Since: u.now.Add(-time.Hour), Until: u.now.Add(2 * time.Hour), By: "alice", Reason: "freeze"}); err != nil {
		t.Fatal(err)
	}
	ledger.Close()
	code := u.rollback("--restore-snapshot", "--yes")
	if code == 0 || !strings.Contains(u.err.String(), "adhibp resume") {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.paths().ApplyDB()) != "apply-new" || u.read(u.installed) != "exe:v1.3.0" || u.svc.index("stop adhibp-sync") >= 0 {
		t.Fatalf("refused rollback changed something\n%s", u.dump())
	}
}

// adhibp-pso, when installed, is stopped before the swap and, being
// demand-start, never started again.
func TestUpgradeStopsPSOService(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.svc.states[service.PSOServiceName] = "running"
	stateAtSwap := ""
	u.e.renameFile = func(old, new string) error {
		if old == u.installed && stateAtSwap == "" {
			stateAtSwap = u.svc.states[service.PSOServiceName]
		}
		return os.Rename(old, new)
	}
	if code := u.run("--yes"); code != 0 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if stateAtSwap != "stopped" {
		t.Fatalf("adhibp-pso %q at the swap\n%s", stateAtSwap, u.dump())
	}
	stopAudit, stopPSO := u.svc.index("stop adhibp-audit"), u.svc.index("stop adhibp-pso")
	if stopPSO < 0 || stopPSO < stopAudit || u.svc.index("start adhibp-pso") >= 0 || u.svc.states[service.PSOServiceName] != "stopped" {
		t.Fatalf("calls %v", u.svc.calls)
	}
}

// Without adhibp-pso installed, upgrade neither stops nor starts it.
func TestUpgradeWithoutPSOService(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	if code := u.run("--yes"); code != 0 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.svc.index("stop adhibp-pso") >= 0 || u.svc.index("start adhibp-pso") >= 0 {
		t.Fatalf("calls %v", u.svc.calls)
	}
}

// A running adhibp-pso that does not stop stops the upgrade like the other
// services: nothing changes, and it is not started.
func TestUpgradePSOStopFailureChangesNothing(t *testing.T) {
	u := newUpgrade(t, "v1.2.0", "v1.3.0")
	u.svc.states[service.PSOServiceName] = "running"
	u.svc.stopErr = map[string]error{service.PSOServiceName: errors.New("access denied")}
	if code := u.run("--yes"); code != 1 {
		t.Fatalf("exit %d\n%s", code, u.dump())
	}
	if u.read(u.installed) != "exe:v1.2.0" || u.event(events.EvUpgradeRolledBack) != nil || u.svc.index("start adhibp-pso") >= 0 {
		t.Fatalf("changed\n%s", u.dump())
	}
	if u.svc.states[service.SyncServiceName] != "running" || !strings.Contains(u.err.String(), "stop adhibp-pso: access denied") {
		t.Fatalf("sync left stopped or no message\n%s", u.dump())
	}
}
