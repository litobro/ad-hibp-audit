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
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

// Upgrade runs `adhibp upgrade`.
func Upgrade(args []string, out, errOut io.Writer) int {
	return runUpgradeCtx(context.Background(), args, defaultEnv(out, errOut))
}

const upgradeHelp = `usage: adhibp upgrade <new.exe> -m <reason> [--yes] [--now] [--allow-dev] [--allow-downgrade]

Replaces the installed adhibp.exe (the one adhibp-sync runs) with <new.exe>:
checks the new build's version, waits for a running audit to finish (--now
stops it, which makes that run partial), stops the services, snapshots
apply.db, state.db, audit.db and adhibp.yaml to admin\upgrade-<old version>\,
keeps the old exe as adhibp.exe.prev, starts adhibp-sync and waits up to 60 s
for it to report the new version. If anything fails after the services stop,
the old exe and the snapshot are put back and the old version is started.`

// serviceNames are the services upgrade stops, in stop order: sync first, so
// it cannot start an audit while upgrade waits for or stops one.
func serviceNames() []string {
	return []string{service.SyncServiceName, service.AuditServiceName}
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
	var yes, now, allowDev, allowDowngrade bool
	fs := e.newFlags("upgrade")
	c.add(fs, true)
	fs.BoolVar(&yes, "yes", false, "do not ask for confirmation")
	fs.BoolVar(&now, "now", false, "stop a running audit instead of waiting for it (the run is marked partial)")
	fs.BoolVar(&allowDev, "allow-dev", false, "install an unstamped dev build")
	fs.BoolVar(&allowDowngrade, "allow-downgrade", false, "install a build older than the installed one")
	fs.Usage = func() { fmt.Fprintln(e.errOut, upgradeHelp) }
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		return e.finish("upgrade", usagef("%s", upgradeHelp))
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("upgrade", err)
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
	var stopped []string
	for _, name := range serviceNames() {
		if name == service.AuditServiceName && !now {
			// adhibp-sync may have started an audit since step 2; with
			// sync now stopped, none can start while we wait for it.
			if err := u.waitAudit(ctx); err != nil {
				u.startAgain(work, stopped)
				return e.finish("upgrade", err)
			}
		}
		st, err := e.svc.State(name)
		if err != nil {
			return u.abort(work, stopped, failed("stop_failed", fmt.Errorf("query %s: %w", name, err)))
		}
		if st != "stopped" {
			stopped = append(stopped, name) // started again if upgrade gives up
		}
		// Stop is sent even to a stopped service: it is a no-op then.
		if err := e.svc.Stop(work, name); err != nil {
			return u.abort(work, stopped, failed("stop_failed", fmt.Errorf("stop %s: %w", name, err)))
		}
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
	if err := e.svc.Start(work, service.SyncServiceName); err != nil {
		return u.rollBack(work, files, failed("start_failed", fmt.Errorf("start %s: %w", service.SyncServiceName, err)))
	}
	if seen, err := e.awaitVersion(u.to); err != nil {
		code := "no_answer"
		if seen != "" {
			code = "wrong_version"
		}
		return u.rollBack(work, files, failed(code, fmt.Errorf("%s did not report %s within %s: %w", service.SyncServiceName, u.to, pipeWait, err)))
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
	for _, p := range []string{u.installed, u.prev} {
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
	if u.from, err = exeVersion(ctx, e, u.installed); err != nil {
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
		return "", fmt.Errorf("unrecognised version output %q", firstLine(out))
	}
	if v == "dev" {
		return v, nil
	}
	if _, err := version.Parse(v); err != nil || !versionToken.MatchString(v) {
		return "", fmt.Errorf("unrecognised version %q", v)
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
	for _, name := range serviceNames() {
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
		return u.rolledBack(detail)
	}
	if err := e.svc.Start(ctx, service.SyncServiceName); err != nil {
		detail += ",old_start_failed"
		fmt.Fprintf(e.errOut, "old exe and snapshot restored, but %s did not start: %v\n", service.SyncServiceName, err)
		return u.rolledBack(detail)
	}
	if _, err := e.awaitVersion(u.from); err != nil {
		detail += ",old_no_answer"
		fmt.Fprintf(e.errOut, "old exe and snapshot restored, but %s did not report %s: %v\n", service.SyncServiceName, u.from, err)
		return u.rolledBack(detail)
	}
	fmt.Fprintf(e.errOut, "rolled back: %s answers on the status pipe\n", u.from)
	return u.rolledBack(detail)
}

// rolledBack records an automatic rollback and returns exit code 1.
func (u *upgrade) rolledBack(detail string) int {
	e := u.e
	e.send(events.EvUpgradeRolledBack, map[string]string{"from": u.from, "to": u.to, "sha256": u.sha, "reason": u.reason, "detail": detail})
	e.adminAction("upgrade", u.reason, "outcome", "failed", "from", u.from, "to", u.to, "sha256", u.sha, "detail", detail)
	return 1
}

// awaitVersion polls the status pipe until it reports want: up to 60 s, 2 s
// apart. Otherwise it returns the last thing the pipe said, and seen is the
// last other version it reported ("" if it never answered).
func (e *env) awaitVersion(want string) (seen string, err error) {
	start := time.Now()
	var last error
	for i := 0; ; i++ {
		v, err := e.pipeVersion()
		if err == nil && v == want {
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

// planCheck runs the new build's plan and prints one line if it wants
// changes. It never fails the upgrade.
func (u *upgrade) planCheck(ctx context.Context) {
	e := u.e
	args := []string{"plan", "--root", u.c.root}
	if u.c.config != "" {
		args = append(args, "--config", u.c.config)
	}
	out, errOut, err := e.runExe(ctx, u.installed, args...)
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
// dst is either the old file or the whole new one.
func (e *env) replaceFile(src, dst string) error {
	tmp := dst + ".restore"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := e.copyFile(src, tmp); err != nil {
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

// causeCode is err's event code.
func causeCode(err error) string {
	var ue upgradeError
	if errors.As(err, &ue) {
		return ue.code
	}
	return "failed"
}
