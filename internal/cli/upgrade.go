package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

// Upgrade runs `adhibp upgrade`.
func Upgrade(args []string, out, errOut io.Writer) int {
	return runUpgradeCtx(context.Background(), args, defaultEnv(out, errOut))
}

const upgradeHelp = `usage: adhibp upgrade <new.exe> -m <reason> [--yes] [--now] [--allow-dev] [--allow-downgrade]
       adhibp upgrade --rollback -m <reason> [--restore-snapshot] [--yes] [--now]

Replaces the installed adhibp.exe (the one adhibp-sync runs) with <new.exe>:
checks the new build's version, waits for a running audit to finish (--now
stops it, which makes that run partial), stops the services, snapshots
apply.db, state.db, audit.db and adhibp.yaml to admin\upgrade-<old version>\,
keeps the old exe as adhibp.exe.prev, starts adhibp-sync and waits up to 60 s
for it to report the new version. If anything fails after the services stop,
the old exe and the snapshot are put back and the old version is started.

--rollback swaps adhibp.exe.prev back in (the build it replaces becomes
adhibp.exe.prev), once no database is at a higher schema than in the
snapshot taken before the upgrade from that build and its plan accepts the
current state. If not (a newer database schema or config keys), --restore-snapshot
also puts back the state snapshot taken before the upgrade to it, after
listing the config versions and ledger changes that are lost; the state it
replaces is kept in admin\rollback-<installed version>\.`

// serviceNames are the services upgrade stops, in stop order: sync first, so
// it cannot start an audit (or adhibp-pso) while upgrade waits for or stops
// one; adhibp-pso (policies.staging) last, when it exists. adhibp-pso is
// demand-start: upgrade never starts it again, the sync starts it when a
// staged change is due.
func (e *env) serviceNames() []string {
	names := []string{service.SyncServiceName, service.AuditServiceName}
	if _, err := e.svc.State(service.PSOServiceName); !errors.Is(err, errNoService) {
		names = append(names, service.PSOServiceName)
	}
	return names
}

const (
	auditPoll  = 30 * time.Second // how often upgrade checks a running audit
	pipeWait   = 60 * time.Second // how long the new build has to answer
	pipePoll   = 2 * time.Second
	askTimeout = 5 * time.Second // one status pipe request
)

var errInterrupted = errors.New("interrupted while waiting for the audit to finish; nothing changed")

// upgrade is one run of `adhibp upgrade`.
type upgrade struct {
	e      *env
	c      *common
	reason string

	newExe, installed, prev string
	staged                  string // <installed>.new: the verified copy swapped in
	from, to, sha           string
	snapDir                 string
	waitShown               bool
}

func runUpgradeCtx(ctx context.Context, args []string, e *env) int {
	var c common
	var yes, now, allowDev, allowDowngrade, rollback, restoreSnap bool
	fs := e.newFlags("upgrade")
	c.add(fs, true)
	fs.BoolVar(&yes, "yes", false, "do not ask for confirmation")
	fs.BoolVar(&now, "now", false, "stop a running audit instead of waiting for it (the run is marked partial)")
	fs.BoolVar(&allowDev, "allow-dev", false, "install an unstamped dev build")
	fs.BoolVar(&allowDowngrade, "allow-downgrade", false, "install a build older than the installed one")
	fs.BoolVar(&rollback, "rollback", false, "swap adhibp.exe.prev back in")
	fs.BoolVar(&restoreSnap, "restore-snapshot", false, "with --rollback: also put back the state snapshot taken before the upgrade")
	fs.Usage = func() { fmt.Fprintln(e.errOut, upgradeHelp) }
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if rollback {
		if len(pos) != 0 || allowDev || allowDowngrade {
			return e.finish("upgrade", usagef("%s", upgradeHelp))
		}
	} else if len(pos) != 1 || restoreSnap {
		return e.finish("upgrade", usagef("%s", upgradeHelp))
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("upgrade", err)
	}
	if rollback {
		u := &upgrade{e: e, c: &c, reason: reason}
		return u.manualRollback(ctx, now, restoreSnap, yes)
	}
	u := &upgrade{e: e, c: &c, reason: reason, newExe: pos[0]}

	// Step 1: what is installed, what is new, and may it be installed.
	if err := u.check(ctx, allowDev, allowDowngrade); err != nil {
		return e.finish("upgrade", err)
	}
	fmt.Fprintf(e.out, "installed: %s\nnew: %s\nsha256: %s\n", u.from, u.to, u.sha)
	if !yes {
		fmt.Fprint(e.out, "upgrade? [y/N] ")
		if !confirm(e.in) {
			fmt.Fprintln(e.errOut, "upgrade cancelled; nothing changed")
			return 1
		}
	}
	// From here Ctrl-C ends the wait for the audit and nothing else: once
	// services stop, upgrade finishes or rolls back.
	ctx, stopSignals := signal.NotifyContext(ctx, os.Interrupt)
	defer stopSignals()

	// Step 2: wait for a running audit (or, with --now, stop it in step 3).
	if !now {
		if err := u.waitAudit(ctx); err != nil {
			return e.finish("upgrade", err)
		}
	}

	work := context.WithoutCancel(ctx)
	// Stage the new exe in the install folder (it inherits the folder's
	// ACL) and verify it, so the swap is two renames and the install path
	// is never without an exe.
	if err := u.stage(); err != nil {
		return u.abort(work, nil, err)
	}

	// Step 3: stop the services. Nothing has changed until the exe moves.
	stopped, err := u.stopServices(ctx, work, now)
	if err != nil {
		if !isUpgradeError(err) { // the wait for the audit was interrupted
			u.startAgain(work, stopped)
			return e.finish("upgrade", err)
		}
		return u.abort(work, stopped, err)
	}
	paths := u.c.paths()
	u.snapDir = filepath.Join(paths.AdminDir(), "upgrade-"+u.from)
	files := snapshotFiles(paths, u.c.configPath())
	if err := takeSnapshot(e.copyFile, u.snapDir, files); err != nil {
		return u.abort(work, stopped, failed("snapshot_failed", fmt.Errorf("snapshot to %s: %w", u.snapDir, err)))
	}
	moved, err := e.swapExe(u.installed, u.prev, u.staged)
	if err != nil {
		err = failed("swap_failed", err)
	} else if got, herr := fileSHA256(u.installed); herr != nil || got != u.sha {
		// A rename does not change bytes; this guards the staged file
		// being replaced between staging and the swap.
		err = failed("hash_mismatch", fmt.Errorf("the installed copy does not have the sha256 shown (%v)", herr))
	}
	if err != nil {
		if !moved {
			return u.abort(work, stopped, err)
		}
		return u.rollBack(work, files, err)
	}

	// Step 4: start the new build and wait for it to answer.
	if err := u.startVerify(work, u.to); err != nil {
		return u.rollBack(work, files, err)
	}

	// Step 6: record it, then show what the new build would change.
	e.send(events.EvUpgraded, map[string]string{"from": u.from, "to": u.to, "sha256": u.sha, "reason": u.reason})
	e.adminAction("upgrade", u.reason, "from", u.from, "to", u.to, "sha256", u.sha)
	fmt.Fprintf(e.out, "upgraded %s → %s\n", u.from, u.to)
	fmt.Fprintf(e.out, "previous exe kept as %s; state snapshot in %s\n", u.prev, u.snapDir)
	u.planCheck(ctx)
	return 0
}

// check fills in the installed exe, both versions and the new file's hash,
// and refuses an install the flags do not allow. Nothing changes here.
func (u *upgrade) check(ctx context.Context, allowDev, allowDowngrade bool) error {
	e := u.e
	installed, err := e.svc.BinaryPath(service.SyncServiceName)
	if err != nil {
		return fmt.Errorf("find the installed exe from %s: %w", service.SyncServiceName, err)
	}
	u.installed, u.prev = installed, installed+".prev"
	ni, err := os.Stat(u.newExe)
	if err != nil {
		return err
	}
	for _, p := range []string{u.installed, u.prev, u.installed + ".new"} {
		if pi, err := os.Stat(p); err == nil && os.SameFile(ni, pi) {
			return fmt.Errorf("%s is %s: give a copy of the new build from somewhere else", u.newExe, p)
		}
	}
	if u.to, err = exeVersion(ctx, e, u.newExe); err != nil {
		return err
	}
	if u.to == "dev" && !allowDev {
		return fmt.Errorf("%s is an unstamped dev build; use --allow-dev to install it anyway", u.newExe)
	}
	if u.from, err = exeVersion(ctx, e, u.installed); errors.Is(err, errBadVersion) {
		// Nothing to compare with: the new build may be older.
		fmt.Fprintf(e.errOut, "warning: the installed build: %v; treating its version as %s\n", err, unknownVersion)
		u.from = unknownVersion
		if !allowDowngrade {
			return fmt.Errorf("the installed build's version is unknown, so %s may be older than it; use --allow-downgrade to install it anyway", u.to)
		}
	} else if err != nil {
		return fmt.Errorf("the installed build: %w", err)
	}
	if !allowDowngrade && u.to != "dev" && u.from != "dev" {
		nv, _ := version.Parse(u.to)
		iv, _ := version.Parse(u.from)
		if version.Compare(nv, iv) < 0 {
			return fmt.Errorf("%s is older than the installed %s; use --allow-downgrade to install it anyway", u.to, u.from)
		}
	}
	if u.sha, err = fileSHA256(u.newExe); err != nil {
		return err
	}
	return nil
}

// exeVersion runs `<path> version` and returns the version it reports.
func exeVersion(ctx context.Context, e *env, path string) (string, error) {
	out, errOut, err := e.runExe(ctx, path, "version")
	if err != nil {
		if s := firstLine(errOut); s != "" {
			return "", fmt.Errorf("%s version: %w (%s)", path, err, s)
		}
		return "", fmt.Errorf("%s version: %w", path, err)
	}
	v, err := parseVersionOutput(out)
	if err != nil {
		return "", fmt.Errorf("%s version: %w", path, err)
	}
	return v, nil
}

// errBadVersion is a `version` output that does not hold a version this
// build understands.
var errBadVersion = errors.New("unrecognised version")

// versionToken is what a version may hold: it names the snapshot folder.
var versionToken = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)

// parseVersionOutput reads `adhibp version` output: "adhibp <v> (<commit>,
// <date>)", or the bare version that builds before 2.0 printed. The version
// is "dev" or a semver version.Parse accepts.
func parseVersionOutput(out string) (string, error) {
	f := strings.Fields(firstLine(out))
	var v string
	switch {
	case len(f) >= 2 && f[0] == "adhibp":
		v = f[1]
	case len(f) == 1:
		v = f[0]
	default:
		return "", fmt.Errorf("%w output %q", errBadVersion, firstLine(out))
	}
	if v == "dev" {
		return v, nil
	}
	if _, err := version.Parse(v); err != nil || !versionToken.MatchString(v) {
		return "", fmt.Errorf("%w %q", errBadVersion, v)
	}
	return v, nil
}

func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return ""
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// waitAudit returns once adhibp-audit is stopped, checking every 30 s with
// no upper bound. It says it is waiting once per upgrade. A cancelled ctx
// (Ctrl-C) returns errInterrupted.
func (u *upgrade) waitAudit(ctx context.Context) error {
	e := u.e
	for {
		st, err := e.svc.State(service.AuditServiceName)
		if err != nil {
			return fmt.Errorf("query %s: %w", service.AuditServiceName, err)
		}
		if st == "stopped" {
			return nil
		}
		if !u.waitShown {
			fmt.Fprintln(e.out, "waiting for the running audit to finish (Ctrl-C to stop waiting; --now stops the audit)")
			u.waitShown = true
		}
		e.sleepCtx(ctx, auditPoll)
		if ctx.Err() != nil {
			return errInterrupted
		}
	}
}

// sleepCtx sleeps for d (e.sleep) or until ctx is done.
func (e *env) sleepCtx(ctx context.Context, d time.Duration) {
	done := make(chan struct{})
	go func() { e.sleep(d); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// startAgain starts services upgrade stopped, in order, when it gives up
// before changing anything.
func (u *upgrade) startAgain(ctx context.Context, names []string) {
	for _, name := range names {
		if err := u.e.svc.Start(ctx, name); err != nil {
			fmt.Fprintf(u.e.errOut, "could not start %s again: %v\n", name, err)
		}
	}
}

// abort ends an upgrade that failed before the exe was moved: nothing has
// changed, so the stopped services start again. No 1931: nothing was rolled
// back.
func (u *upgrade) abort(ctx context.Context, stopped []string, cause error) int {
	if u.staged != "" {
		if err := os.Remove(u.staged); err != nil && !errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintf(u.e.errOut, "could not remove %s: %v\n", u.staged, err)
		}
	}
	u.startAgain(ctx, stopped)
	fmt.Fprintf(u.e.errOut, "nothing changed: %s is still %s\n", u.installed, u.from)
	u.e.adminAction("upgrade", u.reason, "outcome", "failed", "from", u.from, "to", u.to, "sha256", u.sha, "detail", causeCode(cause))
	return u.e.finish("upgrade", cause)
}

// rollBack undoes a failed upgrade after the exe was moved: it stops the
// services, puts the old exe and the snapshot back, starts adhibp-sync and
// checks the old version answers. If anything cannot be put back it starts
// nothing, keeps adhibp.exe.prev and the snapshot, and says what is where.
func (u *upgrade) rollBack(ctx context.Context, files []snapFile, cause error) int {
	e := u.e
	fmt.Fprintf(e.errOut, "upgrade failed: %v\nrolling back to %s\n", cause, u.from)
	var problems []string
	for _, name := range e.serviceNames() {
		if err := e.svc.Stop(ctx, name); err != nil {
			problems = append(problems, fmt.Sprintf("stop %s: %v", name, err))
		}
	}
	exeBack := false
	if len(problems) == 0 {
		// Never overwrite files a running service holds.
		if err := e.restoreExe(u.installed, u.prev); err != nil {
			problems = append(problems, err.Error())
		} else {
			exeBack = true
		}
		if notRestored, err := e.restoreSnapshot(u.snapDir, files); err != nil {
			problems = append(problems, err.Error())
			for _, f := range notRestored {
				fmt.Fprintf(e.errOut, "not restored: %s (snapshot copy in %s)\n", f, u.snapDir)
			}
		}
	}
	if exeBack {
		// The second swap rename may not have happened.
		if err := os.Remove(u.staged); err != nil && !errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintf(e.errOut, "could not remove %s: %v\n", u.staged, err)
		}
	}
	// Events carry short codes only; the full text (with paths) is on stderr.
	detail := causeCode(cause)
	if len(problems) > 0 {
		detail += ",restore_failed"
		fmt.Fprintf(e.errOut, "ROLLBACK INCOMPLETE: %s\n", strings.Join(problems, "; "))
		if !exeBack {
			fmt.Fprintf(e.errOut, "the old exe (%s) is %s; it belongs at %s\n", u.from, u.prev, u.installed)
		}
		fmt.Fprintf(e.errOut, "the state snapshot taken before the upgrade is in %s (copy its files over the live ones)\n", u.snapDir)
		fmt.Fprintf(e.errOut, "no service was started; put the old exe and the snapshot back, then start %s\n", service.SyncServiceName)
		return u.rolledBack(detail, exeBack)
	}
	if err := u.startVerify(ctx, verifyWant(u.from)); err != nil {
		detail += ",old_" + causeCode(err)
		fmt.Fprintf(e.errOut, "old exe and snapshot restored, but: %v\n", err)
		return u.rolledBack(detail, true)
	}
	fmt.Fprintf(e.errOut, "rolled back: %s answers on the status pipe\n", u.from)
	return u.rolledBack(detail, true)
}

// rolledBack records an automatic rollback and returns exit code 1. In
// 1931, as in a manual rollback's, from is the build installed before the
// event (the new one), to the build installed after it and sha256 that
// build's hash; when the old exe could not be put back, to is whatever the
// installed path holds (the new build), or absent when it holds nothing.
// 1900 records the upgrade that failed: from, to and sha256 of the new exe.
func (u *upgrade) rolledBack(detail string, exeBack bool) int {
	e := u.e
	f := map[string]string{"from": u.to, "reason": u.reason, "detail": detail}
	if sha, err := fileSHA256(u.installed); err == nil {
		f["sha256"] = sha
		f["to"] = u.to
		if exeBack {
			f["to"] = u.from
		}
	}
	e.send(events.EvUpgradeRolledBack, f)
	e.adminAction("upgrade", u.reason, "outcome", "failed", "from", u.from, "to", u.to, "sha256", u.sha, "detail", detail)
	return 1
}

// stopServices stops every adhibp service in order. Unless now is set it
// first waits for a running audit: adhibp-sync may have started one since
// the caller last waited, and with sync stopped none can start. stopped
// lists the services that were not stopped before, for startAgain. A stop
// failure is a stop_failed upgradeError; an interrupted wait is returned
// as it is.
func (u *upgrade) stopServices(ctx, work context.Context, now bool) (stopped []string, err error) {
	e := u.e
	for _, name := range e.serviceNames() {
		if name == service.AuditServiceName && !now {
			if err := u.waitAudit(ctx); err != nil {
				return stopped, err
			}
		}
		st, err := e.svc.State(name)
		if err != nil {
			return stopped, failed("stop_failed", fmt.Errorf("query %s: %w", name, err))
		}
		if st != "stopped" && name != service.PSOServiceName { // demand-start: never started again
			stopped = append(stopped, name)
		}
		// Stop is sent even to a stopped service: it is a no-op then.
		if err := e.svc.Stop(work, name); err != nil {
			return stopped, failed("stop_failed", fmt.Errorf("stop %s: %w", name, err))
		}
	}
	return stopped, nil
}

// startVerify starts adhibp-sync and waits for the status pipe to report
// want ("" accepts any version). Its errors carry the codes start_failed, no_answer (the pipe never
// answered) and wrong_version.
func (u *upgrade) startVerify(ctx context.Context, want string) error {
	e := u.e
	if err := e.svc.Start(ctx, service.SyncServiceName); err != nil {
		return failed("start_failed", fmt.Errorf("start %s: %w", service.SyncServiceName, err))
	}
	if seen, err := e.awaitVersion(want); err != nil {
		code := "no_answer"
		if seen != "" {
			code = "wrong_version"
		}
		return failed(code, fmt.Errorf("%s did not report %s within %s: %w", service.SyncServiceName, want, pipeWait, err))
	}
	return nil
}

// awaitVersion polls the status pipe until it reports want (any version
// when want is ""): up to 60 s, 2 s apart. Otherwise it returns the last thing the pipe said, and seen is the
// last other version it reported ("" if it never answered).
func (e *env) awaitVersion(want string) (seen string, err error) {
	start := time.Now()
	var last error
	for i := 0; ; i++ {
		v, err := e.pipeVersion()
		if err == nil && (want == "" || v == want) {
			return v, nil
		}
		last = err
		if err == nil {
			seen = v
			last = fmt.Errorf("it reports %s", v)
		}
		if i >= int(pipeWait/pipePoll) || time.Since(start) >= pipeWait {
			return seen, last
		}
		e.sleep(pipePoll)
	}
}

// pipeVersion asks the status pipe for the running version, giving up
// after askTimeout so a build that accepts and never answers cannot hold
// the upgrade.
func (e *env) pipeVersion() (string, error) {
	type answer struct {
		v   string
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		resp, err := e.ask(service.Request{Op: service.OpStatus})
		if err == nil && resp.Status == nil {
			err = errors.New("the status pipe answered without a status")
		}
		if err != nil {
			ch <- answer{"", err}
			return
		}
		ch <- answer{resp.Status.Version, nil}
	}()
	select {
	case a := <-ch:
		return a.v, a.err
	case <-time.After(askTimeout):
		return "", fmt.Errorf("the status pipe did not answer within %s", askTimeout)
	}
}

// planChanges reads the change count from `plan` output.
var planChanges = regexp.MustCompile(`(?m)^Changes \((\d+);`)

// planArgs runs `plan` read-only against this command's root and config.
func (u *upgrade) planArgs() []string {
	args := []string{"plan", "--root", u.c.root}
	if u.c.config != "" {
		args = append(args, "--config", u.c.config)
	}
	return args
}

// planCheck runs the new build's plan and prints one line if it wants
// changes. It never fails the upgrade.
func (u *upgrade) planCheck(ctx context.Context) {
	e := u.e
	out, errOut, err := e.runExe(ctx, u.installed, u.planArgs()...)
	if err != nil {
		msg := err.Error()
		if s := firstLine(errOut); s != "" {
			msg += ": " + s
		}
		fmt.Fprintf(e.errOut, "warning: the new build's plan did not run (%s); run adhibp plan\n", msg)
		return
	}
	switch m := planChanges.FindStringSubmatch(out); {
	case m != nil:
		fmt.Fprintf(e.out, "plan: %s changes pending, run adhibp plan\n", m[1])
	case strings.Contains(out, "No changes."):
	default:
		fmt.Fprintln(e.out, "plan: the new build reports changes, run adhibp plan")
	}
}

// snapFile is one file an upgrade snapshot holds: live is its path in use,
// name its file name in the snapshot folder.
type snapFile struct{ live, name string }

// snapshotFiles are the files a new build may migrate: the three databases
// with any -wal and -shm, and the config.
func snapshotFiles(p service.Paths, config string) []snapFile {
	var files []snapFile
	for _, db := range []string{p.ApplyDB(), p.StateDB(), p.AuditDB()} {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			files = append(files, snapFile{live: db + suffix, name: filepath.Base(db) + suffix})
		}
	}
	return append(files, snapFile{live: config, name: "adhibp.yaml"})
}

// takeSnapshot copies the files that exist into dir, replacing an earlier
// snapshot of the same name only once the new one is complete. A file
// absent from the snapshot was absent when it was taken.
func takeSnapshot(copyFile func(src, dst string) error, dir string, files []snapFile) error {
	partial := dir + ".partial"
	if err := os.RemoveAll(partial); err != nil {
		return err
	}
	if err := os.MkdirAll(partial, 0o700); err != nil {
		return err
	}
	fail := func(err error) error {
		os.RemoveAll(partial)
		return err
	}
	for _, f := range files {
		if _, err := os.Lstat(f.live); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return fail(err)
		}
		if err := copyFile(f.live, filepath.Join(partial, f.name)); err != nil {
			return fail(fmt.Errorf("copy %s: %w", f.live, err))
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return fail(err)
	}
	if err := os.Rename(partial, dir); err != nil {
		return fail(err)
	}
	return nil
}

// restoreSnapshot puts every file back as the snapshot in dir has it: a
// file in the snapshot replaces the live one, and a live file the snapshot
// does not have (a -wal the new build created) is deleted, so SQLite never
// replays a newer WAL into an older database. It carries on past failures
// and returns the live paths it could not restore.
func (e *env) restoreSnapshot(dir string, files []snapFile) (failed []string, err error) {
	var errs []error
	for _, f := range files {
		src := filepath.Join(dir, f.name)
		var ferr error
		if _, serr := os.Lstat(src); errors.Is(serr, fs.ErrNotExist) {
			if rerr := os.Remove(f.live); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
				ferr = rerr
			}
		} else if serr != nil {
			ferr = serr
		} else {
			ferr = e.replaceFile(src, f.live)
		}
		if ferr != nil {
			failed = append(failed, f.live)
			errs = append(errs, fmt.Errorf("restore %s: %w", f.live, ferr))
		}
	}
	return failed, errors.Join(errs...)
}

// replaceFile copies src next to dst and renames it over dst (retrying), so
// dst is either the old file or the whole new one. The copy is created in
// dst's folder and would take that folder's inherited ACL; when dst exists,
// its DACL is put on the copy before the rename, so a file with
// its own protected DACL (adhibp.yaml) keeps it.
func (e *env) replaceFile(src, dst string) error {
	tmp := dst + ".restore"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := e.copyFile(src, tmp); err != nil {
		return err
	}
	if _, err := os.Lstat(dst); err == nil {
		if err := e.keepSecurity(dst, tmp); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("keep the security of %s: %w", dst, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		os.Remove(tmp)
		return err
	}
	if err := e.renameRetry(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// swapExe moves the installed exe to prev (replacing an older prev) and
// renames staged (a verified copy in the same folder) to the installed path.
// Both steps are renames, so the swap works while the installed file is the
// running image and the install path is empty only between two renames.
// moved reports whether the installed exe was moved: from then on
// restoreExe undoes it.
func (e *env) swapExe(installed, prev, staged string) (moved bool, err error) {
	if err := os.Remove(prev); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("remove the old %s: %w", prev, err)
	}
	if err := e.renameRetry(installed, prev); err != nil {
		return false, fmt.Errorf("move %s to %s: %w", installed, prev, err)
	}
	if err := e.renameRetry(staged, installed); err != nil {
		return true, fmt.Errorf("move %s to %s: %w", staged, installed, err)
	}
	return true, nil
}

// restoreExe renames prev back over installed in one step (the new exe is
// replaced, never deleted first), so the installed path always holds an exe.
// prev is never deleted: if the rename fails both files are where they were.
func (e *env) restoreExe(installed, prev string) error {
	if err := e.renameRetry(prev, installed); err != nil {
		return fmt.Errorf("move %s back to %s: %w", prev, installed, err)
	}
	return nil
}

const (
	renameTries = 20                     // a rename is tried this many times
	renamePause = 500 * time.Millisecond // apart: up to 10 s in all
)

// renameRetry renames old to new, retrying for up to 10 s: a just-stopped
// service's image or database can stay open for a moment after the SCM
// reports it stopped.
func (e *env) renameRetry(old, new string) error {
	for i := 1; ; i++ {
		err := e.renameFile(old, new)
		if err == nil || i >= renameTries {
			return err
		}
		e.sleep(renamePause)
	}
}

// stage copies the new exe to <installed>.new, replacing a stale one, and
// checks it has the hash shown at the prompt.
func (u *upgrade) stage() error {
	u.staged = u.installed + ".new"
	if err := os.Remove(u.staged); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return failed("copy_failed", fmt.Errorf("remove a stale %s: %w", u.staged, err))
	}
	if err := u.e.copyFile(u.newExe, u.staged); err != nil {
		return failed("copy_failed", fmt.Errorf("copy %s to %s: %w", u.newExe, u.staged, err))
	}
	got, err := fileSHA256(u.staged)
	if err != nil {
		return failed("copy_failed", fmt.Errorf("hash %s: %w", u.staged, err))
	}
	if got != u.sha {
		return failed("hash_mismatch", fmt.Errorf("%s changed after its hash was shown (the copy has sha256 %s)", u.newExe, got))
	}
	return nil
}

// upgradeError is a failure with the short code that events carry as
// detail. Its text, which may hold paths, goes to stderr only.
type upgradeError struct {
	code string
	err  error
}

func (u upgradeError) Error() string { return u.err.Error() }
func (u upgradeError) Unwrap() error { return u.err }

func failed(code string, err error) error { return upgradeError{code, err} }

func isUpgradeError(err error) bool {
	var ue upgradeError
	return errors.As(err, &ue)
}

// causeCode is err's event code.
func causeCode(err error) string {
	var ue upgradeError
	if errors.As(err, &ue) {
		return ue.code
	}
	return "failed"
}

// unknownVersion stands for a build whose version could not be read: it is
// rolled back (or upgraded from) anyway, and starting it again accepts any
// version on the status pipe.
const unknownVersion = "unknown"

// verifyWant is what startVerify waits for when starting the build v.
func verifyWant(v string) string {
	if v == unknownVersion {
		return "" // nothing to compare with: any answer will do
	}
	return v
}

// manualRollback runs `upgrade --rollback`: it swaps adhibp.exe.prev back
// in, once the previous build's plan accepts the current state, or with
// restore set together with the state snapshot the upgrade to the
// installed build took. The build it replaces becomes adhibp.exe.prev, so
// a second rollback goes forward again. Here from is the installed build
// and to the previous one.
func (u *upgrade) manualRollback(ctx context.Context, now, restore, yes bool) int {
	e := u.e
	installed, err := e.svc.BinaryPath(service.SyncServiceName)
	if err != nil {
		return e.finish("upgrade", fmt.Errorf("find the installed exe from %s: %w", service.SyncServiceName, err))
	}
	u.installed, u.prev = installed, installed+".prev"
	rb := exchangeTemp(installed)
	if ok, err := pathExists(u.prev); err != nil {
		return e.finish("upgrade", err)
	} else if !ok {
		msg := fmt.Sprintf("there is no previous build to roll back to: %s does not exist", u.prev)
		if ok, _ := pathExists(rb); ok {
			msg += fmt.Sprintf(" (%s holds the build an earlier rollback replaced: rename it to %s)", rb, u.prev)
		}
		return e.finish("upgrade", errors.New(msg))
	}
	if ok, err := pathExists(u.installed); err != nil {
		return e.finish("upgrade", err)
	} else if !ok {
		return u.recoverInstalled(ctx, now, restore, yes)
	}
	if ok, err := pathExists(rb); err != nil || ok {
		return e.finish("upgrade", fmt.Errorf("%s exists (left by an earlier rollback): check which build it is and move it away", rb))
	}
	if u.to, err = exeVersion(ctx, e, u.prev); errors.Is(err, errBadVersion) {
		// An upgrade from it named its snapshot upgrade-unknown.
		fmt.Fprintf(e.errOut, "warning: the previous build: %v; treating its version as %s\n", err, unknownVersion)
		u.to = unknownVersion
	} else if err != nil {
		return e.finish("upgrade", fmt.Errorf("the previous build: %w", err))
	}
	if u.from, err = exeVersion(ctx, e, u.installed); err != nil {
		// A broken installed build is a reason to roll back, not to refuse.
		fmt.Fprintf(e.errOut, "warning: the installed build: %v\n", err)
		u.from = unknownVersion
	}
	if u.sha, err = fileSHA256(u.prev); err != nil {
		return e.finish("upgrade", err)
	}
	paths := u.c.paths()
	snapDir := filepath.Join(paths.AdminDir(), "upgrade-"+u.to)
	if restore {
		at, err := checkSnapshot(snapDir)
		if err != nil {
			return e.finish("upgrade", err)
		}
		if err := refuseWhilePaused(paths.AuditDB(), e.now()); err != nil {
			return e.finish("upgrade", err)
		}
		u.listLoss(snapDir, at)
	} else if err := u.prevAccepts(ctx, snapDir); err != nil {
		return e.finish("upgrade", err)
	}
	fmt.Fprintf(e.out, "installed: %s\nprevious: %s\nsha256: %s\n", u.from, u.to, u.sha)
	if !yes {
		if restore {
			fmt.Fprint(e.out, "restore? [y/N] ")
		} else {
			fmt.Fprint(e.out, "roll back? [y/N] ")
		}
		if !confirm(e.in) {
			fmt.Fprintln(e.errOut, "rollback cancelled; nothing changed")
			return 1
		}
	}
	ctx, stopSignals := signal.NotifyContext(ctx, os.Interrupt)
	defer stopSignals()
	if !now {
		if err := u.waitAudit(ctx); err != nil {
			return e.finish("upgrade", err)
		}
	}
	work := context.WithoutCancel(ctx)
	stopped, err := u.stopServices(ctx, work, now)
	if err != nil {
		return u.rollbackGiveUp(work, stopped, err)
	}

	// The state first: if it cannot be restored the exe is not touched.
	files := snapshotFiles(paths, u.c.configPath())
	keepDir := filepath.Join(paths.AdminDir(), "rollback-"+u.from)
	if restore {
		if err := takeSnapshot(e.copyFile, keepDir, files); err != nil {
			return u.rollbackGiveUp(work, stopped, failed("snapshot_failed", fmt.Errorf("keep the current state in %s: %w", keepDir, err)))
		}
		fmt.Fprintf(e.out, "the state being replaced is kept in %s\n", keepDir)
		if notRestored, err := e.restoreSnapshot(snapDir, files); err != nil {
			for _, f := range notRestored {
				fmt.Fprintf(e.errOut, "not restored: %s\n", f)
			}
			cause := failed("restore_failed", err)
			if _, uerr := e.restoreSnapshot(keepDir, files); uerr != nil {
				fmt.Fprintf(e.errOut, "rollback failed: %v\nROLLBACK INCOMPLETE: could not put the current state back either: %v\n", err, uerr)
				fmt.Fprintf(e.errOut, "the state before this rollback is in %s, the snapshot in %s; %s is still installed\n", keepDir, snapDir, u.from)
				fmt.Fprintf(e.errOut, "no service was started; copy one of them over the live files, then start %s\n", service.SyncServiceName)
				return u.rollbackFailed("restore_failed,undo_failed")
			}
			return u.rollbackGiveUp(work, stopped, cause)
		}
	}

	if empty, err := e.exchangeExe(u.installed, u.prev); err != nil {
		if empty {
			return u.exeLost(failed("swap_failed", err), "swap_failed,exe_missing", u.from, u.to, restore, keepDir)
		}
		return u.undoRollback(work, failed("swap_failed", err), false, restore, files, keepDir)
	}
	if got, herr := fileSHA256(u.installed); herr != nil || got != u.sha {
		return u.undoRollback(work, failed("hash_mismatch", fmt.Errorf("the installed copy does not have the sha256 shown (%v)", herr)), true, restore, files, keepDir)
	}
	if err := u.startVerify(work, verifyWant(u.to)); err != nil {
		return u.undoRollback(work, err, true, restore, files, keepDir)
	}

	detail := "manual"
	u.rollbackDone(detail, restore)
	fmt.Fprintf(e.out, "rolled back %s → %s\n", u.from, u.to)
	fmt.Fprintf(e.out, "%s is now %s; adhibp upgrade --rollback goes back to it\n", u.prev, u.from)
	return 0
}

// recoverInstalled handles an install whose exe is missing while .prev is
// there: an upgrade stopped between its two renames. Nothing can check the
// state against the missing build, and the new build never ran, so it
// renames .prev back and starts it. A staged .new is left as it is.
func (u *upgrade) recoverInstalled(ctx context.Context, now, restore, yes bool) int {
	e := u.e
	var err error
	if u.to, err = exeVersion(ctx, e, u.prev); err != nil {
		return e.finish("upgrade", fmt.Errorf("the previous build: %w", err))
	}
	if u.sha, err = fileSHA256(u.prev); err != nil {
		return e.finish("upgrade", err)
	}
	fmt.Fprintf(e.out, "the installed exe %s is missing (an upgrade stopped between its renames)\nprevious: %s\nsha256: %s\n", u.installed, u.to, u.sha)
	if restore {
		fmt.Fprintln(e.out, "note: --restore-snapshot is not used: the new build never ran, so the state is as the snapshot has it")
	}
	staged := u.installed + ".new"
	var stagedNote string
	if ok, _ := pathExists(staged); ok {
		if v, err := exeVersion(ctx, e, staged); err == nil {
			stagedNote = fmt.Sprintf("%s (%s) is left in place: to try the upgrade again, copy it elsewhere and run adhibp upgrade with the copy", staged, v)
		} else {
			stagedNote = fmt.Sprintf("%s is left in place; it does not report a version (%v)", staged, err)
		}
	}
	if !yes {
		fmt.Fprint(e.out, "restore the previous build? [y/N] ")
		if !confirm(e.in) {
			fmt.Fprintln(e.errOut, "rollback cancelled; nothing changed")
			return 1
		}
	}
	ctx, stopSignals := signal.NotifyContext(ctx, os.Interrupt)
	defer stopSignals()
	if !now {
		if err := u.waitAudit(ctx); err != nil {
			return e.finish("upgrade", err)
		}
	}
	work := context.WithoutCancel(ctx)
	stopped, err := u.stopServices(ctx, work, now)
	if err != nil {
		return u.rollbackGiveUp(work, stopped, err)
	}
	if err := e.restoreExe(u.installed, u.prev); err != nil {
		fmt.Fprintf(e.errOut, "rollback failed: %v\nthe previous build is %s; it belongs at %s\n", err, u.prev, u.installed)
		return u.rollbackFailed("swap_failed")
	}
	if err := u.startVerify(work, u.to); err != nil {
		fmt.Fprintf(e.errOut, "rollback failed: %s is back at %s, but: %v\n", u.to, u.installed, err)
		return u.rollbackFailed(causeCode(err))
	}
	fmt.Fprintln(e.out, "recovered: installed path was missing; restored the previous build")
	fmt.Fprintf(e.out, "%s answers on the status pipe\n", u.to)
	if stagedNote != "" {
		fmt.Fprintln(e.out, stagedNote)
	}
	u.rollbackDone("recovered", false)
	return 0
}

// prevAccepts decides whether the previous build may be swapped in on its
// own, without the snapshot. First, when the snapshot taken before the
// upgrade from it (admin\upgrade-<prev>\) is there, no live database may
// be at a higher schema than its copy there: the installed build migrated
// it, and a build from before history cannot say so itself. Then the
// previous build's plan runs read-only against the current state; when it
// refuses a newer schema or unknown config keys the answer is
// --restore-snapshot, otherwise the cause is to be fixed first. Without
// the snapshot the plan alone decides.
func (u *upgrade) prevAccepts(ctx context.Context, snapDir string) error {
	if err := u.schemasMatchSnapshot(snapDir); err != nil {
		return err
	}
	_, errOut, err := u.e.runExe(ctx, u.prev, u.planArgs()...)
	if err == nil {
		return nil
	}
	why := firstLine(errOut)
	if why == "" {
		why = err.Error()
	}
	if strings.Contains(errOut, "newer than this build") || strings.Contains(errOut, "not found in type") {
		return fmt.Errorf("the previous build (%s) does not accept the current state: %s; --restore-snapshot restores the state saved before the upgrade", u.to, why)
	}
	return fmt.Errorf("the previous build's (%s) plan failed: %s; fix the cause and retry the rollback", u.to, why)
}

// schemasMatchSnapshot refuses an exe-only rollback when apply.db, state.db
// or audit.db is at a higher schema than its copy in snapDir (absent counts
// as 0). A missing snapDir is not checked. Schemas are read without
// migrating anything.
func (u *upgrade) schemasMatchSnapshot(snapDir string) error {
	if ok, err := pathExists(snapDir); err != nil || !ok {
		return err
	}
	p := u.c.paths()
	for _, live := range []string{p.ApplyDB(), p.StateDB(), p.AuditDB()} {
		name := filepath.Base(live)
		lv, err := state.SchemaVersion(live)
		if err != nil {
			return fmt.Errorf("read the schema of %s: %w; --restore-snapshot restores the state saved before the upgrade", live, err)
		}
		sv, err := state.SchemaVersion(filepath.Join(snapDir, name))
		if err != nil {
			return fmt.Errorf("read the schema of %s in %s: %w", name, snapDir, err)
		}
		if lv > sv {
			return fmt.Errorf("the previous build (%s) cannot use the current state: %s is at schema %d but the snapshot taken before the upgrade from it (%s) holds schema %d, so a later build migrated it; --restore-snapshot restores the state saved before the upgrade", u.to, name, lv, snapDir, sv)
		}
	}
	return nil
}

// checkSnapshot returns the time of the snapshot in dir (the folder's
// modification time), refusing a missing or incomplete one: restoring a
// snapshot deletes live files it does not have.
func checkSnapshot(dir string) (time.Time, error) {
	fi, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, fmt.Errorf("no state snapshot to restore: %s does not exist", dir)
	}
	if err != nil {
		return time.Time{}, err
	}
	if !fi.IsDir() {
		return time.Time{}, fmt.Errorf("%s is not a folder", dir)
	}
	if ok, err := pathExists(filepath.Join(dir, "adhibp.yaml")); err != nil || !ok {
		return time.Time{}, fmt.Errorf("the snapshot in %s is incomplete: it has no adhibp.yaml", dir)
	}
	return fi.ModTime(), nil
}

// listLoss prints what restoring the snapshot taken at at discards: config
// versions applied since (by id) and audit ledger rows flagged or closed
// since. A database it cannot read is noted, not fatal.
func (u *upgrade) listLoss(dir string, at time.Time) {
	out := u.e.out
	p := u.c.paths()
	fmt.Fprintf(out, "--restore-snapshot puts back the state saved in %s at %s; this is lost:\n", dir, at.UTC().Format(time.RFC3339))
	switch ids, err := u.versionsSince(at); {
	case err != nil:
		fmt.Fprintf(out, "  config versions: could not read apply.db (%v)\n", err)
	case len(ids) == 0:
		fmt.Fprintln(out, "  config versions applied after the snapshot: none")
	default:
		fmt.Fprintf(out, "  config versions applied after the snapshot (%d): %s\n", len(ids), strings.Join(ids, ", "))
	}
	if n, err := flagsSince(p.AuditDB(), at); err != nil {
		fmt.Fprintf(out, "  audit ledger: could not read audit.db (%v)\n", err)
	} else {
		fmt.Fprintf(out, "  %d audit ledger rows flagged or closed after the snapshot\n", n)
	}
}

// versionsSince lists the ids of config versions applied after at, oldest
// first, through the apply registry (its trust checks included).
func (u *upgrade) versionsSince(at time.Time) ([]string, error) {
	if u.e.newHost == nil {
		return nil, errors.New("no host to check apply.db on")
	}
	reg, err := u.e.historyRegistry(u.c)
	if err != nil {
		return nil, err
	}
	vs, err := reg.Versions(0)
	if err != nil {
		return nil, err
	}
	var ids []string
	for i := len(vs) - 1; i >= 0; i-- {
		if vs[i].AppliedAt.After(at) {
			ids = append(ids, strconv.FormatInt(vs[i].ID, 10))
		}
	}
	return ids, nil
}

// refuseWhilePaused refuses --restore-snapshot while a pause is active: the
// snapshot's audit.db is from before the pause, so the build rolled back to
// would enforce at its next nightly without anyone resuming. A missing or
// unreadable audit.db is not a reason to refuse a recovery.
func refuseWhilePaused(path string, now time.Time) error {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	db, err := state.OpenAudit(path, true)
	if err != nil {
		return nil
	}
	defer db.Close()
	p, err := db.Pause(now)
	if err != nil || p == nil {
		return nil
	}
	return fmt.Errorf("enforcement is paused until %s (%s: %s), and the snapshot's audit.db is from before the pause, so the rolled-back build would enforce at its next nightly: run adhibp resume -m <reason> first, then roll back and pause again if needed",
		p.Until.UTC().Format(time.RFC3339), p.By, p.Reason)
}

// flagsSince counts audit.db flags rows changed after at, read-only.
func flagsSince(path string, at time.Time) (int, error) {
	if _, err := os.Stat(path); err != nil {
		return 0, err
	}
	db, err := state.OpenAudit(path, true)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	return db.FlagsChangedSince(at)
}

// undoRollback ends a rollback that failed once it began changing things:
// it stops the services, puts the exe back (if swapped) and the state back
// (if restored, from keepDir), then starts adhibp-sync on the build that
// was installed and checks it answers. If anything cannot be put back it
// starts nothing and says what is where.
func (u *upgrade) undoRollback(ctx context.Context, cause error, swapped, restored bool, files []snapFile, keepDir string) int {
	e := u.e
	fmt.Fprintf(e.errOut, "rollback failed: %v\nputting %s back\n", cause, u.from)
	detail := causeCode(cause)
	var problems []string
	rb := exchangeTemp(u.installed)
	if swapped {
		for _, name := range e.serviceNames() {
			if err := e.svc.Stop(ctx, name); err != nil {
				problems = append(problems, fmt.Sprintf("stop %s: %v", name, err))
			}
		}
		if len(problems) == 0 {
			// exchangeExe may have left the replaced build at .rb.
			if ok, _ := pathExists(u.prev); !ok {
				if err := e.renameRetry(rb, u.prev); err != nil {
					problems = append(problems, fmt.Sprintf("move %s to %s: %v", rb, u.prev, err))
				}
			}
		}
		if len(problems) == 0 {
			if empty, err := e.exchangeExe(u.installed, u.prev); err != nil {
				if empty {
					// The undo exchange moved the build rolled back to (to)
					// to .rb and could not move from back in from .prev.
					return u.exeLost(cause, causeCode(cause)+",undo_failed,exe_missing", u.to, u.from, restored, keepDir)
				}
				problems = append(problems, err.Error())
			}
		}
	}
	if len(problems) == 0 && restored {
		if notRestored, err := e.restoreSnapshot(keepDir, files); err != nil {
			problems = append(problems, err.Error())
			for _, f := range notRestored {
				fmt.Fprintf(e.errOut, "not restored: %s (copy in %s)\n", f, keepDir)
			}
		}
	}
	if len(problems) > 0 {
		detail += ",undo_failed"
		fmt.Fprintf(e.errOut, "ROLLBACK INCOMPLETE: %s\n", strings.Join(problems, "; "))
		fmt.Fprintf(e.errOut, "%s should be at %s and %s at %s\n", u.from, u.installed, u.to, u.prev)
		if restored {
			fmt.Fprintf(e.errOut, "the state before this rollback is in %s\n", keepDir)
		}
		fmt.Fprintf(e.errOut, "no service was started; put them back, then start %s\n", service.SyncServiceName)
		return u.rollbackFailed(detail)
	}
	if err := u.startVerify(ctx, verifyWant(u.from)); err != nil {
		detail += ",undo_" + causeCode(err)
		fmt.Fprintf(e.errOut, "%s is back in place, but: %v\n", u.from, err)
		return u.rollbackFailed(detail)
	}
	fmt.Fprintf(e.errOut, "%s answers on the status pipe\n", u.from)
	return u.rollbackFailed(detail)
}

// exeLost reports an exchange that left the installed path empty: atRB is
// the build at <installed>.rb and atPrev the one at .prev. If stateKept is
// set, the restored snapshot is still live and the state from before the
// rollback is in keepDir. Nothing is started.
func (u *upgrade) exeLost(cause error, detail, atRB, atPrev string, stateKept bool, keepDir string) int {
	e := u.e
	fmt.Fprintf(e.errOut, "rollback failed: %v\nROLLBACK INCOMPLETE: %s has no exe\n", cause, u.installed)
	fmt.Fprintf(e.errOut, "%s is %s and %s is %s; rename one of them to %s\n", atRB, exchangeTemp(u.installed), atPrev, u.prev, u.installed)
	if stateKept {
		fmt.Fprintf(e.errOut, "the state was not put back: the live files are the snapshot of %s; the state from before this rollback is in %s\n", u.to, keepDir)
	}
	fmt.Fprintf(e.errOut, "no service was started; start %s once an exe is in place\n", service.SyncServiceName)
	return u.rollbackFailed(detail)
}

// rollbackGiveUp ends a rollback that failed before anything changed: the
// stopped services start again. An interrupted wait is not recorded.
func (u *upgrade) rollbackGiveUp(ctx context.Context, stopped []string, cause error) int {
	u.startAgain(ctx, stopped)
	if !isUpgradeError(cause) {
		return u.e.finish("upgrade", cause)
	}
	u.e.finish("upgrade", cause)
	if u.from != "" {
		fmt.Fprintf(u.e.errOut, "nothing changed: %s is still %s\n", u.installed, u.from)
	} else {
		fmt.Fprintln(u.e.errOut, "nothing changed")
	}
	return u.rollbackFailed(causeCode(cause))
}

// rollbackFailed records a failed `upgrade --rollback` and returns 1.
func (u *upgrade) rollbackFailed(detail string) int {
	u.e.adminAction("upgrade_rollback", u.reason, "outcome", "failed", "from", u.from, "to", u.to, "sha256", u.sha, "detail", detail)
	return 1
}

// rollbackDone records a successful `upgrade --rollback`: 1931 with the
// detail code and the hash of the exe now installed, and 1900.
func (u *upgrade) rollbackDone(detail string, restored bool) {
	f := map[string]string{"to": u.to, "sha256": u.sha, "reason": u.reason, "detail": detail}
	if u.from != "" {
		f["from"] = u.from
	}
	u.e.send(events.EvUpgradeRolledBack, f)
	if restored {
		detail += ",snapshot_restored"
	}
	u.e.adminAction("upgrade_rollback", u.reason, "from", u.from, "to", u.to, "sha256", u.sha, "detail", detail)
}

// exchangeTemp is where exchangeExe parks the installed exe.
func exchangeTemp(installed string) string { return installed + ".rb" }

// exchangeExe swaps installed and prev by three renames: installed to
// <installed>.rb, prev to installed (swapExe), then .rb to prev. If the
// second rename fails the first is undone; empty reports that this failed
// too, leaving installed without an exe (the builds are then .rb and
// prev). A failed third rename is only a warning: the swap is done and the
// replaced build stays at .rb. It refuses to start while .rb exists, as
// swapExe would delete it.
func (e *env) exchangeExe(installed, prev string) (empty bool, err error) {
	rb := exchangeTemp(installed)
	if ok, err := pathExists(rb); err != nil {
		return false, err
	} else if ok {
		return false, fmt.Errorf("%s exists: check which build it is and move it away", rb)
	}
	moved, err := e.swapExe(installed, rb, prev)
	if err != nil {
		if moved {
			if rerr := e.restoreExe(installed, rb); rerr != nil {
				return true, fmt.Errorf("%w; %v", err, rerr)
			}
		}
		return false, err
	}
	if err := e.renameRetry(rb, prev); err != nil {
		fmt.Fprintf(e.errOut, "warning: could not move %s to %s: %v; the replaced build stays at %s\n", rb, prev, err, rb)
	}
	return false, nil
}

// pathExists reports whether path exists (without following a final link).
func pathExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
