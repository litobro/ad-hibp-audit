package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

// ask sends one request to the status pipe and returns the response.
func (e *env) ask(req service.Request) (service.Response, error) {
	conn, err := e.dialPipe()
	if errors.Is(err, errPipeRefused) {
		return service.Response{}, err // not a down pipe: no start, no retry
	}
	if err != nil {
		return service.Response{}, errPipeDown{err}
	}
	defer conn.Close()
	if err := service.WriteMessage(conn, req); err != nil {
		return service.Response{}, err
	}
	var resp service.Response
	if err := service.ReadResponse(conn, &resp); err != nil {
		return service.Response{}, err
	}
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

// Status runs `adhibp status [user]`.
func Status(args []string, out, errOut io.Writer) int {
	return runStatus(args, defaultEnv(out, errOut))
}

const statusHelp = `usage: adhibp status [user]

Live state from the sync service's status pipe. If the service is not running,
the last audit snapshot (state\audit\snapshot.json) is shown instead. In
snapshot mode an account that was cleared shows as "not flagged", because the
snapshot lists open flags only.`

func runStatus(args []string, e *env) int {
	var c common
	fs := e.newFlags("status")
	c.add(fs, false)
	fs.Usage = func() { fmt.Fprintln(e.errOut, statusHelp) }
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) > 1 {
		return e.finish("status", usagef("%s", statusHelp))
	}
	if len(pos) == 1 {
		fmt.Fprintf(e.out, "cli: %s\n", version.String())
		return e.statusUser(&c, pos[0])
	}
	resp, err := e.ask(service.Request{Op: service.OpStatus})
	if err != nil {
		fmt.Fprintf(e.errOut, "status pipe unavailable (%v); showing the last audit snapshot\n", err)
		return e.snapshotStatus(&c)
	}
	st := resp.Status
	printPause(e.out, st.Pause)
	fmt.Fprintf(e.out, "cli: %s\n", version.String())
	fmt.Fprintf(e.out, "adhibp %s at %s\n", st.Version, st.Now.Format(time.RFC3339))
	if st.Mode != "" {
		clean := "?"
		if st.CleanRuns != nil {
			clean = fmt.Sprint(*st.CleanRuns)
		}
		fmt.Fprintf(e.out, "enforcement: %s (clean runs %s)\n", st.Mode, clean)
	}
	if st.Flagged != nil {
		fmt.Fprintf(e.out, "flagged accounts: %d\n", *st.Flagged)
	}
	if st.CoverageGaps != nil {
		fmt.Fprintf(e.out, "coverage gaps: %d\n", *st.CoverageGaps)
	}
	if s := st.Store; s != nil {
		fmt.Fprintf(e.out, "hash store %s: %d hashes, %s old\n", s.Version, s.Count, (time.Duration(s.AgeSeconds) * time.Second).Round(time.Minute))
	}
	if !st.LastNightly.IsZero() {
		fmt.Fprintf(e.out, "last nightly audit: %s\n", st.LastNightly.Format(time.RFC3339))
	}
	for _, j := range st.Jobs {
		next := "-"
		if !j.Next.IsZero() {
			next = j.Next.Format(time.RFC3339)
		}
		last := j.LastResult
		if last == "" {
			last = "never run"
		}
		fmt.Fprintf(e.out, "job %-12s next %s  last: %s\n", j.Name, next, last)
	}
	for _, m := range st.Errors {
		fmt.Fprintf(e.out, "could not read: %s\n", m)
	}
	e.printReplicationDC(&c)
	return 0
}

// printReplicationDC prints the DC the audit would replicate from. It is
// best effort: status works without a readable config or a DC.
func (e *env) printReplicationDC(c *common) {
	cfg, _, _, err := c.loadConfig()
	if err != nil {
		fmt.Fprintf(e.out, "replication DC: unknown (config: %v)\n", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	repl, write, fellBack, err := e.replicationDC(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.out, "replication DC: unknown (%v)\n", err)
		return
	}
	fmt.Fprintf(e.out, "replication DC: %s (dc.replicate %s; LDAP on %s)\n", repl, cfg.Domain().DC.Replicate, write)
	if fellBack != nil {
		fmt.Fprintf(e.out, "  fallback: %v\n", fellBack)
	}
}

// printPause prints the pause line, which leads the status output while a
// pause is active.
func printPause(w io.Writer, p *service.PauseInfo) {
	if p == nil {
		return
	}
	fmt.Fprintf(w, "PAUSED until %s (since %s) by %s: %s\n", p.Until.Format(time.RFC3339), p.Since.Format(time.RFC3339), p.By, p.Reason)
}

func (e *env) readSnapshot(c *common) (*state.Snapshot, error) {
	return state.ReadSnapshot(c.paths().Snapshot(), e.now())
}

func (e *env) snapshotStatus(c *common) int {
	snap, err := e.readSnapshot(c)
	if err != nil {
		fmt.Fprintf(e.out, "cli: %s\n", version.String())
		return e.finish("status", fmt.Errorf("no snapshot either: %w", err))
	}
	if snap.Paused(e.now()) {
		p := snap.Pause
		printPause(e.out, &service.PauseInfo{Since: p.Since, Until: p.Until, By: p.By, Reason: p.Reason})
	}
	fmt.Fprintf(e.out, "cli: %s\n", version.String())
	fmt.Fprintf(e.out, "snapshot of %s\nenforcement: %s (clean runs %d)\nflagged accounts: %d\n",
		snap.WrittenAt.Format(time.RFC3339), snap.Mode, snap.CleanRuns, len(snap.OpenFlags))
	if !snap.LastNightly.IsZero() {
		fmt.Fprintf(e.out, "last nightly audit: %s\n", snap.LastNightly.Format(time.RFC3339))
	}
	e.printReplicationDC(c)
	return 0
}

func (e *env) statusUser(c *common, sam string) int {
	resp, err := e.ask(service.Request{Op: service.OpUser, User: sam})
	if err == nil {
		u := resp.User
		switch {
		case u.Flagged:
			fmt.Fprintf(e.out, "%s: flagged (%s) since %s; deadline %s; offences %d", u.User, u.Status,
				u.FlaggedAt.Format(time.RFC3339), u.Deadline.Format(time.RFC3339), u.Offences)
			if u.PasswordChanged {
				fmt.Fprint(e.out, "; password changed since the flag, awaiting re-check")
			}
		case u.Cleared:
			fmt.Fprintf(e.out, "%s: not flagged (cleared: %s)", u.User, u.CloseReason)
		default:
			fmt.Fprintf(e.out, "%s: not flagged", u.User)
		}
		if u.MustChange {
			fmt.Fprint(e.out, "; password expired: must change at next sign-in")
		}
		fmt.Fprintln(e.out)
		return 0
	}
	fmt.Fprintf(e.errOut, "status pipe unavailable (%v); using the last audit snapshot\n", err)
	snap, serr := e.readSnapshot(c)
	if serr != nil {
		if errors.Is(serr, os.ErrNotExist) {
			serr = fmt.Errorf("no snapshot yet: %w", serr)
		}
		return e.finish("status", serr)
	}
	for _, f := range snap.OpenFlags {
		if strings.EqualFold(f.SAM, sam) {
			fmt.Fprintf(e.out, "%s: flagged (%s) since %s; deadline %s; offences %d\n", f.SAM, f.Status,
				f.FlaggedAt.Format(time.RFC3339), f.ExpiresAt.Format(time.RFC3339), f.Offences)
			return 0
		}
	}
	fmt.Fprintf(e.out, "%s: not flagged (snapshot of %s; cleared accounts also show as not flagged)\n", sam, snap.WrittenAt.Format(time.RFC3339))
	return 0
}
