package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/stage"
)

// psoLateAfter is how late a due entry may be and still apply: a change
// held up longer (service down, or paused) is not applied, so a weakening
// never lands at an unexpected time.
const psoLateAfter = 24 * time.Hour

// PSOService applies due staged PSO changes (policies.staging) once per
// start, records each outcome in results.jsonl and returns. It runs as the
// PSO gMSA, which may write only the stageable PSO setting attributes. It
// reads adhibp.yaml, staged.json, pause.json and results.jsonl, and never a
// file the sync service can write (snapshot.json included).
//
// It never writes when in doubt: an entry is written only when every PSO
// of it reads by objectGUID with exactly the expected values, and a pause
// (or an unreadable pause.json) stops the run.
type PSOService struct {
	Cfg   *config.Config
	Paths Paths
	Bus   Emitter
	Now   func() time.Time
	Logf  func(format string, args ...any)

	PickDC  func(ctx context.Context, realm, prefer string, fallbacks []string) (string, error)
	OpenDir func(ctx context.Context, server, realm string) (ad.Directory, error)
}

// NewPSOService wires the production dependencies.
func NewPSOService(cfg *config.Config, p Paths, bus Emitter, logf func(string, ...any)) *PSOService {
	return &PSOService{Cfg: cfg, Paths: p, Bus: bus, Now: time.Now, Logf: logf, PickDC: ad.PickDC, OpenDir: ad.Open}
}

func (p *PSOService) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// RunOnce handles every due entry without a final result, in due order:
// late (more than psoLateAfter past due), paused (stops the run), drifted,
// or written and read back (applied or write_failed). It connects to AD
// only when an entry needs a read. An error (unreadable staged.json or
// results.jsonl, no DC, a stop) ends the run; the entry being handled then
// gets no result, so the next start handles it again.
func (p *PSOService) RunOnce(ctx context.Context) error {
	dom := p.Cfg.Domain()
	if !dom.Policies.Staging {
		p.logf("pso: policies.staging is off; nothing to do")
		return nil
	}
	now := p.Now().UTC()
	staged, err := stage.ReadStaged(p.Paths.PSOStaged())
	if err != nil {
		return fmt.Errorf("read staged changes: %w", err)
	}
	results, err := stage.ReadResults(p.Paths.PSOResults())
	if err != nil {
		return fmt.Errorf("read results: %w", err)
	}
	final, pausedBefore := map[string]bool{}, map[string]bool{}
	for _, r := range results {
		if stage.Final(r.Outcome) {
			final[r.ID] = true
		} else {
			pausedBefore[r.ID] = true
		}
	}
	var due []stage.Entry
	for _, e := range staged.Entries {
		if !final[e.ID] && !e.Due.After(now) {
			due = append(due, e)
		}
	}
	slices.SortStableFunc(due, func(a, b stage.Entry) int {
		if c := a.Due.Compare(b.Due); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})

	run := &psoRun{p: p, dom: dom, now: now}
	defer run.close()
	for _, e := range due {
		if err := ctx.Err(); err != nil {
			return err
		}
		if now.Sub(e.Due) > psoLateAfter {
			p.logf("pso: %s was due %s, more than %s ago; not applied", e.ID, e.Due.Format(time.RFC3339), psoLateAfter)
			emit(p.Bus, p.logf, events.EvStagedNotApplied, map[string]string{"id": e.ID, "detail": "late"})
			if err := p.record(stage.Result{ID: e.ID, At: now, Outcome: "late",
				Detail: "due " + e.Due.Format(time.RFC3339) + ", more than 24h ago"}); err != nil {
				return err
			}
			continue
		}
		until, paused, perr := stage.ReadPauseAt(p.Paths.PSOPause(), now)
		if perr != nil {
			p.logf("pso: pause.json: %v; treating as paused", perr)
		}
		if paused {
			p.logf("pso: paused (until %s); %s and later entries wait", until.Format(time.RFC3339), e.ID)
			if !pausedBefore[e.ID] {
				emit(p.Bus, p.logf, events.EvStagedNotApplied, map[string]string{"id": e.ID, "detail": "paused"})
				if err := p.record(stage.Result{ID: e.ID, At: now, Outcome: "paused"}); err != nil {
					return err
				}
			}
			return nil
		}
		if err := run.entry(ctx, e); err != nil {
			return err
		}
	}
	return nil
}

func (p *PSOService) record(r stage.Result) error {
	if err := stage.AppendResult(p.Paths.PSOResults(), r); err != nil {
		return fmt.Errorf("record result of %s (%s): %w", r.ID, r.Outcome, err)
	}
	return nil
}

// psoRun is one RunOnce's directory connection, opened on first use.
type psoRun struct {
	p   *PSOService
	dom *config.Domain
	now time.Time
	d   ad.Directory
	rd  ad.ObjectReader
	wr  ad.PSOSettingsWriter
}

func (r *psoRun) connect(ctx context.Context) error {
	if r.d != nil {
		return nil
	}
	dc, err := r.p.PickDC(ctx, r.dom.Name, r.dom.DC.Prefer, r.dom.DC.Fallbacks)
	if err != nil {
		return fmt.Errorf("pick DC: %w", err)
	}
	d, err := r.p.OpenDir(ctx, dc, r.dom.Name)
	if err != nil {
		return fmt.Errorf("connect %s: %w", dc, err)
	}
	rd, ok1 := d.(ad.ObjectReader)
	wr, ok2 := d.(ad.PSOSettingsWriter)
	if !ok1 || !ok2 {
		d.Close()
		return errors.New("directory cannot read PSOs by objectGUID or write PSO settings")
	}
	r.d, r.rd, r.wr = d, rd, wr
	r.p.logf("pso: connected to %s", dc)
	return nil
}

func (r *psoRun) close() {
	if r.d != nil {
		r.d.Close()
	}
}

// read reads the PSO of c by its staged objectGUID.
func (r *psoRun) read(ctx context.Context, c stage.PSOChange) (ad.PSOInfo, error) {
	b, err := hex.DecodeString(c.GUID)
	if err != nil || len(b) != len(ad.GUID{}) {
		return ad.PSOInfo{}, fmt.Errorf("invalid objectGUID %q", c.GUID)
	}
	return r.rd.ReadPSOByGUID(ctx, ad.GUID(b))
}

// entry handles one due entry that is neither late nor paused: drifted, or
// written and read back.
func (r *psoRun) entry(ctx context.Context, e stage.Entry) error {
	if err := r.connect(ctx); err != nil {
		return err
	}
	p := r.p

	// Every PSO must read with exactly the expected values before any is
	// written.
	live := make([]ad.PSOInfo, len(e.PSOs))
	read := make([]bool, len(e.PSOs))
	before := map[string]string{}
	var diffs []string
	var names, settings []string
	for i, c := range e.PSOs {
		info, err := r.read(ctx, c)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err() // a stop, not a finding
			}
			diffs = append(diffs, fmt.Sprintf("%s %s: cannot read: %v", c.Role, c.Name, err))
			names = appendNew(names, c.Name)
			for _, a := range c.Attrs {
				settings = appendNew(settings, stage.Field(a))
			}
			continue
		}
		live[i], read[i] = info, true
		putValues(before, c, info.Settings)
		for _, a := range c.Attrs {
			if !stage.SameValue(a, c.Expected, info.Settings) {
				f := stage.Field(a)
				diffs = append(diffs, fmt.Sprintf("%s %s expected %s, found %s", c.Role, f,
					drift.FormatPSOValue(f, c.Expected), drift.FormatPSOValue(f, info.Settings)))
				names = appendNew(names, c.Name)
				settings = appendNew(settings, f)
			}
		}
	}
	if len(diffs) > 0 && alreadyApplied(e, live, read) {
		// An earlier run wrote the new values but could not record the
		// result: record it now rather than report drift.
		p.logf("pso: %s already applied (the PSOs hold the new values); recorded as applied", e.ID)
		return r.applied(e, live, live, "already applied")
	}
	if len(diffs) > 0 {
		p.logf("pso: %s drifted since staging, not applied: %s", e.ID, strings.Join(diffs, "; "))
		emit(p.Bus, p.logf, events.EvStagedNotApplied, map[string]string{
			"id": e.ID, "detail": "drifted", "pso": strings.Join(names, ", "), "settings": strings.Join(settings, ", "),
		})
		return p.record(stage.Result{ID: e.ID, At: r.now, Outcome: "drifted", Detail: strings.Join(diffs, "; "), Before: before})
	}

	// Nothing is written that could not then be recorded: a write whose
	// result is lost would look like drift at every later start.
	if err := stage.CheckAppend(p.Paths.PSOResults()); err != nil {
		return fmt.Errorf("results.jsonl cannot be written, %s not applied: %w", e.ID, err)
	}

	// Write each PSO, to the object read by objectGUID, then read it back.
	// The first failure stops the entry: no further PSO is written and
	// nothing is rolled back or retried.
	after := make([]*ad.PSOSettings, len(e.PSOs))
	failed := -1
	var why string
	var failedSettings []string
	for i, c := range e.PSOs {
		if err := r.wr.UpdatePSOSettings(ctx, live[i].DN, c.New, c.Attrs); err != nil {
			if cerr := ctx.Err(); i == 0 && cerr != nil && errors.Is(err, cerr) {
				// The write was refused for the stop, before anything of
				// the entry was written: no result, so the next start
				// handles it again.
				return cerr
			}
			failed, why = i, fmt.Sprintf("%s %s: write failed: %v", c.Role, c.Name, err)
			for _, a := range c.Attrs {
				failedSettings = append(failedSettings, stage.Field(a))
			}
			break
		}
		back, err := r.read(ctx, c)
		if err != nil {
			failed, why = i, fmt.Sprintf("%s %s: read back failed: %v", c.Role, c.Name, err)
			for _, a := range c.Attrs {
				failedSettings = append(failedSettings, stage.Field(a))
			}
			break
		}
		after[i] = &back.Settings
		var bad []string
		for _, a := range c.Attrs {
			if !stage.SameValue(a, c.New, back.Settings) {
				f := stage.Field(a)
				bad = append(bad, fmt.Sprintf("%s wrote %s, read back %s", f,
					drift.FormatPSOValue(f, c.New), drift.FormatPSOValue(f, back.Settings)))
				failedSettings = append(failedSettings, f)
			}
		}
		if len(bad) > 0 {
			failed, why = i, fmt.Sprintf("%s %s: %s", c.Role, c.Name, strings.Join(bad, ", "))
			break
		}
	}

	if failed >= 0 {
		// Read back every PSO not yet read back, so the result shows what AD
		// holds now (the PSOs before the failed one were written).
		afterMap := map[string]string{}
		for i, c := range e.PSOs {
			if after[i] == nil {
				if back, err := r.read(context.WithoutCancel(ctx), c); err == nil {
					after[i] = &back.Settings
				} else {
					why += fmt.Sprintf("; %s %s: cannot read back: %v", c.Role, c.Name, err)
				}
			}
			if after[i] != nil {
				putValues(afterMap, c, *after[i])
			}
		}
		var written []string
		for _, c := range e.PSOs[:failed] {
			written = append(written, fmt.Sprintf("%s %s: written", c.Role, c.Name))
		}
		why = strings.Join(append(written, why), "; ")
		p.logf("pso: %s not applied: %s", e.ID, why)
		emit(p.Bus, p.logf, events.EvStagedNotApplied, map[string]string{
			"id": e.ID, "detail": "write_failed", "pso": e.PSOs[failed].Name, "settings": strings.Join(failedSettings, ", "),
		})
		return p.record(stage.Result{ID: e.ID, At: r.now, Outcome: "write_failed", Detail: why, Before: before, After: afterMap})
	}

	back := make([]ad.PSOInfo, len(e.PSOs))
	for i := range e.PSOs {
		back[i] = ad.PSOInfo{Settings: *after[i]}
	}
	p.logf("pso: %s applied", e.ID)
	return r.applied(e, live, back, "")
}

// alreadyApplied reports whether every PSO of e was read and holds e's
// new value for every staged setting.
func alreadyApplied(e stage.Entry, live []ad.PSOInfo, read []bool) bool {
	for i, c := range e.PSOs {
		if !read[i] {
			return false
		}
		for _, a := range c.Attrs {
			if !stage.SameValue(a, c.New, live[i].Settings) {
				return false
			}
		}
	}
	return true
}

// applied emits 1800 per PSO of e (severity 7 when it weakens) and records
// the applied result; detail, when set, notes an entry found already
// applied (the 1800 then carries detail=already_applied).
func (r *psoRun) applied(e stage.Entry, before, after []ad.PSOInfo, detail string) error {
	p := r.p
	beforeMap, afterMap := map[string]string{}, map[string]string{}
	sev := 0
	if e.Weaken {
		sev = alertSeverity
	}
	for i, c := range e.PSOs {
		putValues(beforeMap, c, before[i].Settings)
		putValues(afterMap, c, after[i].Settings)
		f := map[string]string{
			"id": e.ID, "pso": c.Name, "weaken": strconv.FormatBool(e.Weaken),
			"before": formatValues(c.Attrs, before[i].Settings), "after": formatValues(c.Attrs, after[i].Settings),
		}
		if detail != "" {
			f["detail"] = strings.ReplaceAll(detail, " ", "_")
		}
		emitSev(p.Bus, p.logf, events.EvStagedApplied, sev, f)
	}
	return p.record(stage.Result{ID: e.ID, At: r.now, Outcome: "applied", Detail: detail, Before: beforeMap, After: afterMap})
}

// putValues adds c's attrs as "<role>.<field>" = value in s to m.
func putValues(m map[string]string, c stage.PSOChange, s ad.PSOSettings) {
	for _, a := range c.Attrs {
		f := stage.Field(a)
		m[c.Role+"."+f] = drift.FormatPSOValue(f, s)
	}
}

// formatValues renders attrs of s as "min_length=12, history=24".
func formatValues(attrs []string, s ad.PSOSettings) string {
	out := make([]string, 0, len(attrs))
	for _, a := range attrs {
		f := stage.Field(a)
		out = append(out, f+"="+drift.FormatPSOValue(f, s))
	}
	return strings.Join(out, ", ")
}

func appendNew(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}
