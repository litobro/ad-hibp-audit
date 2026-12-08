package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/service"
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
	return f.states[name], nil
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
	e.sleep = func(d time.Duration) { u.sleeps = append(u.sleeps, d) }
	e.runExe = func(_ context.Context, path string, args ...string) (string, string, error) {
		if len(args) > 0 && args[0] == "plan" {
			return u.planOut, "", u.planErr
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
	e := u.event(events.EvUpgradeRolledBack)
	if e == nil || e.Fields["from"] != "v1.2.0" || e.Fields["to"] != "v1.3.0" || e.Fields["detail"] == "" || len(e.Fields["sha256"]) != 64 {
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
	e := u.event(events.EvUpgradeRolledBack)
	if e == nil || e.Fields["detail"] != "start_failed,restore_failed" {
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
