package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Pause runs `adhibp pause <duration> -m <reason>`.
func Pause(args []string, out, errOut io.Writer) int { return runPause(args, defaultEnv(out, errOut)) }

// Resume runs `adhibp resume -m <reason>`.
func Resume(args []string, out, errOut io.Writer) int {
	return runResume(args, defaultEnv(out, errOut))
}

// parsePauseDuration accepts a Go duration (90m, 36h) or whole days (2d). It
// must be positive and at most state.MaxPause.
func parsePauseDuration(s string) (time.Duration, error) {
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil {
			return 0, fmt.Errorf("%q is not a duration (use 90m, 36h or 2d)", s)
		}
		if days > int(state.MaxPause/(24*time.Hour)) {
			return 0, fmt.Errorf("a pause is at most %s", state.MaxPause)
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("%q is not a duration (use 90m, 36h or 2d)", s)
		}
	}
	switch {
	case d <= 0:
		return 0, errors.New("the pause must be longer than zero")
	case d > state.MaxPause:
		return 0, fmt.Errorf("a pause is at most %s", state.MaxPause)
	}
	return d, nil
}

func runPause(args []string, e *env) int {
	const use = "usage: adhibp pause <duration> -m <reason>   (duration: 90m, 36h, 2d; at most 7d)"
	var c common
	fs := e.newFlags("pause")
	c.add(fs, true)
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		return e.finish("pause", usagef("%s", use))
	}
	d, err := parsePauseDuration(pos[0])
	if err != nil {
		return e.finish("pause", usagef("%v\n%s", err, use))
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("pause", err)
	}
	// The reason is published in snapshot.json, whose validator rejects
	// control characters: the sync would then see an invalid snapshot.
	if state.HasControl(reason) {
		return e.finish("pause", usagef("the reason must not contain control characters (newline, tab, line separator, ...)"))
	}
	db, err := c.openLedger(false)
	if err != nil {
		return e.finish("pause", err)
	}
	defer db.Close()
	now := e.now().UTC()
	caller := e.caller()
	until := now.Add(d)
	if err := db.SetPause(state.PauseState{Since: now, Until: until, By: caller, Reason: reason}); err != nil {
		return e.finish("pause", err)
	}
	e.send(events.EvPaused, map[string]string{
		"until": until.Format(time.RFC3339), "since": now.Format(time.RFC3339),
		"reason": reason, "caller": caller, "via": e.viaOrCLI(),
	})
	e.adminAction("pause", reason, "until", until.Format(time.RFC3339))
	e.writePauseFile(&c, "pause", until)
	fmt.Fprintf(e.out, "paused until %s (%s)\n", until.Local().Format("2006-01-02 15:04 MST"), d)
	fmt.Fprintln(e.out, "a sync job already in progress finishes as it started; an audit run in progress writes nothing unless it has already started writing")
	// A failed refresh leaves the sync with an older snapshot that does not
	// show the pause: like enforce off, remove it so the sync runs dry.
	if err := e.refreshSnapshot(&c, db, true, "pause"); err != nil {
		fmt.Fprintf(e.errOut, "pause: the pause is recorded, but snapshot.json could not be refreshed or removed: %v\n"+
			"pause: the %s service may keep writing until the next audit run. Stop it now (sc stop %s), fix the problem and run this command again.\n",
			err, service.SyncServiceName, service.SyncServiceName)
		return 1
	}
	return 0
}

func runResume(args []string, e *env) int {
	var c common
	fs := e.newFlags("resume")
	c.add(fs, true)
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 0 {
		return e.finish("resume", usagef("usage: adhibp resume -m <reason>"))
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("resume", err)
	}
	db, err := c.openLedger(false)
	if err != nil {
		return e.finish("resume", err)
	}
	defer db.Close()
	now := e.now().UTC()
	row, err := db.PauseRow()
	if err != nil {
		return e.finish("resume", err)
	}
	if row == nil {
		return e.finish("resume", errors.New("not paused"))
	}
	if !row.Until.After(now) {
		return e.finish("resume", fmt.Errorf("not paused: the pause ended at %s", row.Until.UTC().Format(time.RFC3339)))
	}
	caller := e.caller()
	if err := db.ClearPause("resume", caller, reason, now); err != nil {
		if errors.Is(err, state.ErrNotPaused) {
			return e.finish("resume", errors.New("not paused"))
		}
		return e.finish("resume", err)
	}
	e.send(events.EvResumed, map[string]string{"detail": "manual", "caller": caller, "reason": reason, "via": e.viaOrCLI()})
	e.adminAction("resume", reason)
	e.writePauseFile(&c, "resume", time.Time{})
	fmt.Fprintln(e.out, "resumed")
	if err := e.refreshSnapshot(&c, db, false, "resume"); err != nil {
		fmt.Fprintf(e.errOut, "resume: the pause is cleared, but snapshot.json could not be refreshed: %v\n"+
			"resume: the %s service stays in dry-run until the next audit run. Fix the problem and run this command again.\n",
			err, service.SyncServiceName)
		return 1
	}
	return 0
}

// writePauseFile writes state\pso\pause.json, which adhibp-pso reads
// (it never reads snapshot.json): until is the end of the pause, zero for
// not paused. It writes only when state\pso exists. A failure is a
// warning: the pause is recorded in audit.db.
func (e *env) writePauseFile(c *common, cmd string, until time.Time) {
	paths := c.paths()
	if _, err := os.Stat(paths.PSODir()); errors.Is(err, fs.ErrNotExist) {
		return
	}
	err := func() error {
		cfg, _, _, err := c.loadConfig()
		if err != nil {
			return err
		}
		ctx := context.Background()
		adm, err := e.connect(ctx, cfg)
		if err != nil {
			return err
		}
		defer adm.Close()
		host, err := e.newHost(c.root)
		if err != nil {
			return err
		}
		return writePauseJSON(ctx, adm, cfg, host, paths, until)
	}()
	if err != nil {
		hint := "adhibp-pso does not see this pause: fix the problem and run adhibp pause again"
		if until.IsZero() {
			hint = "adhibp-pso still holds staged changes until the old pause ends: fix the problem, then run adhibp pause <duration> -m <reason> and adhibp resume -m <reason>"
		}
		fmt.Fprintf(e.errOut, "%s: warning: %s not written: %v; %s\n", cmd, paths.PSOPause(), err, hint)
	}
}

// writePauseJSON writes pause.json with its layout ACL, atomically and as
// valid JSON (adhibp-pso treats an unreadable file as paused).
func writePauseJSON(ctx context.Context, adm ad.Admin, cfg *config.Config, host plan.Host, paths service.Paths, until time.Time) error {
	// pause.json has staged.json's ACL (plan.PSOPauseSDDL ==
	// plan.PSOStagedSDDL): Administrators write, the PSO gMSA reads.
	sddl, _, err := plan.StagedFileSDDLs(ctx, cfg, adm)
	if err != nil {
		return err
	}
	b, err := json.Marshal(stage.PauseFile{Until: until.UTC()})
	if err != nil {
		return err
	}
	return host.WriteFileAtomic(paths.PSOPause(), sddl, append(b, '\n'))
}

// pauseFileFromLedger runs after apply: with policies.staging, when the
// audit ledger holds a pause in effect and pause.json does not say so (apply
// has just created it not paused, say), it writes the ledger's until, so
// adhibp-pso honours the pause in effect. A failure is a warning.
func (e *env) pauseFileFromLedger(ctx context.Context, adm ad.Admin, cfg *config.Config, host plan.Host, c *common) {
	paths := c.paths()
	if !cfg.Domain().Policies.Staging {
		return
	}
	if _, err := os.Stat(paths.PSODir()); err != nil {
		return
	}
	db, err := c.openLedger(true)
	if err != nil {
		return
	}
	now := e.now()
	p, err := db.Pause(now)
	db.Close()
	if err != nil || p == nil {
		return
	}
	until, paused, perr := stage.ReadPauseAt(paths.PSOPause(), now)
	if perr == nil && paused && until.Equal(p.Until) {
		return
	}
	if err := writePauseJSON(ctx, adm, cfg, host, paths, p.Until); err != nil {
		fmt.Fprintf(e.errOut, "apply: warning: %s not written: %v; adhibp-pso does not see the pause in effect (until %s): run adhibp pause again\n",
			paths.PSOPause(), err, p.Until.UTC().Format(time.RFC3339))
		return
	}
	fmt.Fprintf(e.out, "pause.json set to the pause in effect (until %s)\n", p.Until.UTC().Format(time.RFC3339))
}
