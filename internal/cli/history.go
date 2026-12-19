package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

const noHistory = "no config history yet (run adhibp apply)"

// History runs `adhibp history`.
func History(args []string, out, errOut io.Writer) int {
	return runHistory(args, defaultEnv(out, errOut))
}

// Diff runs `adhibp diff`.
func Diff(args []string, out, errOut io.Writer) int { return runDiff(args, defaultEnv(out, errOut)) }

// Show runs `adhibp show`.
func Show(args []string, out, errOut io.Writer) int { return runShow(args, defaultEnv(out, errOut)) }

// ledgerKind says which audit.db table also records an admin action.
var ledgerKind = map[string]string{"enforce_on": "mode", "enforce_off": "mode", "enforce_auto": "mode", "exception_add": "exception", "pause": "pause", "resume": "pause"}

type histRow struct {
	id, caller, kind, reason, build string
	at                              time.Time
	// For audit.db rows: the table and the raw values an admin_actions row
	// is matched against.
	ledger, rawCaller, rawReason string
}

// absorbs reports whether ledger row l is the audit.db copy of admin action
// x: same table, same reason, within 5 s, and for mode changes the same
// caller. (An exception's owner is the risk owner named on the command line,
// not the caller, so exceptions match on reason and time only.)
func absorbs(l histRow, x state.AdminAction) bool {
	if l.ledger == "" || l.ledger != ledgerKind[x.Action] || l.rawReason != x.Reason {
		return false
	}
	if l.ledger != "exception" && l.rawCaller != x.Caller {
		return false
	}
	d := l.at.Sub(x.At)
	return d >= -5*time.Second && d <= 5*time.Second
}

// oneLine keeps a free-text field from breaking the table.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func runHistory(args []string, e *env) int {
	var c common
	var all bool
	var n int
	fs := e.newFlags("history")
	c.add(fs, false)
	fs.BoolVar(&all, "all", false, "also show admin actions, enforcement mode changes, exceptions and pauses")
	fs.IntVar(&n, "n", 20, "number of rows to show (0 shows all)")
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) > 0 || n < 0 {
		return e.finish("history", usagef("usage: adhibp history [--all] [-n N]"))
	}
	e.importOrWarn(context.Background(), &c, "history")
	rows, baseline, err := e.historyRowsN(&c, all, n)
	if err != nil {
		return e.finish("history", err)
	}
	if len(rows) == 0 {
		fmt.Fprintln(e.out, noHistory)
		return 0
	}
	tw := tabwriter.NewWriter(e.out, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "id\ttime\tcaller\tkind\treason\tbuild")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.id, r.at.UTC().Format(time.RFC3339),
			oneLine(r.caller), r.kind, oneLine(r.reason), oneLine(r.build))
	}
	if err := tw.Flush(); err != nil {
		return e.finish("history", err)
	}
	if baseline {
		fmt.Fprintln(e.out, "* baseline recorded at upgrade, not applied by this build")
	}
	return 0
}

// historyRows returns what `history` (with all, `history --all`) lists,
// newest first. No history yet is no rows. A ledger that cannot be read is
// noted on errOut and its rows left out.
func (e *env) historyRows(c *common, all bool) ([]histRow, error) {
	rows, _, err := e.historyRowsN(c, all, 0)
	return rows, err
}

// historyRowsN is historyRows trimmed to the newest n rows (0: all).
// baseline reports a baseline version among those read (the footnote
// `history` prints).
func (e *env) historyRowsN(c *common, all bool, n int) (rows []histRow, baseline bool, err error) {
	host, err := e.newHost(c.root)
	if err != nil {
		return nil, false, err
	}
	reg, err := registry(host)
	if err != nil {
		return nil, false, hintRegistry(err)
	}
	limit := n
	if all {
		limit = 0 // merged below, then trimmed
	}
	vs, err := reg.Versions(limit)
	if errors.Is(err, plan.ErrHistoryUnavailable) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, hintRegistry(err)
	}
	for _, v := range vs {
		kind := v.Kind
		if v.Baseline {
			kind += "*"
			baseline = true
		}
		rows = append(rows, histRow{strconv.FormatInt(v.ID, 10), v.Caller, kind, v.Reason, v.ExeVersion, v.AppliedAt, "", "", ""})
	}
	if all {
		xs, err := reg.AdminActions()
		if err != nil && !errors.Is(err, plan.ErrHistoryUnavailable) {
			return nil, false, hintRegistry(err)
		}
		more, lerr := c.ledgerRows()
		if lerr != nil {
			fmt.Fprintf(e.errOut, "history: enforcement mode changes, exceptions and pauses omitted: %v\n", lerr)
		}
		used := make([]bool, len(more))
		for _, x := range xs {
			// A ledger row is the richer copy of the admin action that made
			// it; each absorbs at most one. Unmatched admin rows always show.
			dup := false
			for i, l := range more {
				if !used[i] && absorbs(l, x) {
					used[i], dup = true, true
					break
				}
			}
			if dup {
				continue
			}
			rows = append(rows, histRow{"-", x.Caller, x.Action, x.Reason, x.ExeVersion, x.At, "", "", ""})
		}
		rows = append(rows, more...)
	}
	// Newest first; rows of equal time keep their source order (versions
	// first) so output is stable.
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].at.After(rows[j].at) })
	if n > 0 && len(rows) > n {
		rows = rows[:n]
	}
	return rows, baseline, nil
}

// ledgerRows reads mode changes, exception creations and pause changes from audit.db,
// read-only. The ledger being absent is an error the caller turns into a note.
func (c *common) ledgerRows() ([]histRow, error) {
	db, err := c.openLedger(true)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var rows []histRow
	ms, err := db.ModeHistory()
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		rows = append(rows, histRow{"-", m.By, "enforce", string(m.Mode) + ": " + m.Reason, "", m.At, "mode", m.By, m.Reason})
	}
	xs, err := db.AllExceptions()
	if err != nil {
		return nil, err
	}
	for _, x := range xs {
		reason := x.Reason
		if x.SAM != "" {
			reason = x.SAM + ": " + reason
		}
		rows = append(rows, histRow{"-", x.Owner, "exception", reason, "", x.Created, "exception", x.Owner, x.Reason})
	}
	ps, err := db.PauseHistory()
	if err != nil {
		return nil, err
	}
	for _, p := range ps {
		kind, reason := "pause", p.Reason
		switch p.Action {
		case "resume":
			kind = "resume"
		case "expired":
			kind = "pause_expired"
		default:
			reason = "until " + p.Until.UTC().Format(time.RFC3339) + ": " + p.Reason
		}
		rows = append(rows, histRow{"-", p.By, kind, reason, "", p.At, "pause", p.By, p.Reason})
	}
	return rows, nil
}

// versionBytes returns the config of version id, with the user-facing error
// for a missing one.
func versionBytes(reg *plan.ApplyRegistry, id int64) ([]byte, error) {
	v, err := reg.VersionByID(id)
	if errors.Is(err, state.ErrNoVersion) || errors.Is(err, plan.ErrHistoryUnavailable) {
		return nil, fmt.Errorf("no config version %d", id)
	}
	if err != nil {
		return nil, hintRegistry(err)
	}
	return v.Config, nil
}

func parseVersionID(s string) (int64, error) {
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 0 {
		return 0, usagef("%q is not a config version number", s)
	}
	return id, nil
}

func (e *env) historyRegistry(c *common) (*plan.ApplyRegistry, error) {
	host, err := e.newHost(c.root)
	if err != nil {
		return nil, err
	}
	reg, err := registry(host)
	if err != nil {
		return nil, hintRegistry(err)
	}
	return reg, nil
}

func runDiff(args []string, e *env) int {
	var c common
	fs := e.newFlags("diff")
	c.add(fs, false)
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) > 2 {
		return e.finish("diff", usagef("usage: adhibp diff [N [M]]"))
	}
	var ids []int64
	for _, p := range pos {
		id, err := parseVersionID(p)
		if err != nil {
			return e.finish("diff", err)
		}
		ids = append(ids, id)
	}
	reg, err := e.historyRegistry(&c)
	if err != nil {
		return e.finish("diff", err)
	}
	var a, b []byte
	if len(ids) == 0 {
		v, err := reg.LatestVersion()
		if errors.Is(err, state.ErrNoVersion) || errors.Is(err, plan.ErrHistoryUnavailable) {
			return e.finish("diff", errors.New(noHistory))
		}
		if err != nil {
			return e.finish("diff", hintRegistry(err))
		}
		a = v.Config
	} else if a, err = versionBytes(reg, ids[0]); err != nil {
		return e.finish("diff", err)
	}
	if len(ids) == 2 {
		b, err = versionBytes(reg, ids[1])
	} else {
		b, err = os.ReadFile(c.configPath())
	}
	if err != nil {
		return e.finish("diff", err)
	}
	changes, err := config.Diff(a, b)
	if err != nil {
		return e.finish("diff", err)
	}
	if len(changes) == 0 {
		fmt.Fprintln(e.out, "no differences")
		return 0
	}
	for _, k := range changes {
		fmt.Fprintln(e.out, k.String())
	}
	return 0
}

func runShow(args []string, e *env) int {
	var c common
	fs := e.newFlags("show")
	c.add(fs, false)
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		return e.finish("show", usagef("usage: adhibp show N"))
	}
	id, err := parseVersionID(pos[0])
	if err != nil {
		return e.finish("show", err)
	}
	reg, err := e.historyRegistry(&c)
	if err != nil {
		return e.finish("show", err)
	}
	b, err := versionBytes(reg, id)
	if err != nil {
		return e.finish("show", err)
	}
	if _, err := e.out.Write(b); err != nil {
		return e.finish("show", err)
	}
	return 0
}
