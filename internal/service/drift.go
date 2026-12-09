package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/events"
)

// 1402 detail codes.
const (
	driftDesiredMissing    = "desired_missing"
	driftDesiredUnreadable = "desired_unreadable"
	driftDirUnavailable    = "directory_unavailable"
	driftNotReadable       = "not_readable"
	driftStateUnreadable   = "state_unreadable"
	driftCheckFailed       = "check_failed"
)

// Event field limits: a finding's full value stays in drift.json and the
// digest; events carry at most this much.
const (
	driftValueMax = 200
	driftRowsMax  = 500
)

// driftJob is the hourly drift check (design R2 6.2): it compares the live
// state, read as the sync identity, with desired.json and raises 1400 for
// each new difference, 1401 for each that disappeared, and 1402 when the
// check cannot run or some rows cannot be read (each 1402 detail code at
// most once a day). The open findings live in state\sync\drift.json.
// Without desired.json, or without the directory, nothing is reconciled:
// open findings stay open and no 1401 is raised. Drift never changes what
// the sync or audit does.
func (s *SyncService) driftJob(ctx context.Context) error {
	s.driftRun.Lock()
	defer s.driftRun.Unlock()
	now := s.Now()
	st := s.driftBase(now)

	want, err := drift.Read(s.Paths.Desired())
	if err != nil {
		detail := driftDesiredUnreadable
		if errors.Is(err, os.ErrNotExist) {
			detail = driftDesiredMissing
		}
		s.logf("drift: desired.json: %v", err)
		st.DesiredProblem = detail
		s.driftAlert(&st, now, detail, "")
		return errors.Join(fmt.Errorf("drift: desired.json: %w", err), s.driftSave(st, now))
	}
	st.DesiredProblem = ""

	r, closeDir, err := s.driftReader(ctx)
	if err != nil {
		s.logf("drift: %v", err)
		s.driftAlert(&st, now, driftDirUnavailable, "")
		return errors.Join(fmt.Errorf("drift: %w", err), s.driftSave(st, now))
	}
	defer closeDir()

	hr := drift.NewSyncHostReader
	if s.NewHostReader != nil {
		hr = s.NewHostReader
	}
	findings, errs := drift.Compare(ctx, want, r, hr(), false)
	if ctx.Err() != nil {
		return ctx.Err() // stopping: the next run checks again
	}
	next, raised, cleared := drift.ReconcileChecked(st, findings, errs, now)
	next.Version = want.Version
	ver := strconv.FormatInt(want.Version, 10)
	for _, f := range raised {
		emit(s, s.logf, events.EvDriftDetected, map[string]string{
			"object": driftEventText(f.Object, 0), "attribute": driftEventText(f.Attribute, 0),
			"expected": driftEventText(f.Expected, driftValueMax), "found": driftEventText(f.Found, driftValueMax),
			"version": ver, "kind": f.Kind,
		})
	}
	for _, f := range cleared {
		emit(s, s.logf, events.EvDriftCleared, map[string]string{
			"object": driftEventText(f.Object, 0), "attribute": driftEventText(f.Attribute, 0), "kind": f.Kind,
		})
	}
	var unreadable, failed []string
	for _, e := range errs {
		if e.Detail == drift.DetailNotReadable {
			unreadable = append(unreadable, e.Row)
			continue
		}
		s.logf("drift: %s: %s", e.Row, e.Detail)
		failed = append(failed, e.Row)
	}
	if len(unreadable) > 0 {
		s.driftAlert(&next, now, driftNotReadable, strings.Join(unreadable, ","))
	}
	if len(failed) > 0 {
		s.driftAlert(&next, now, driftCheckFailed, strings.Join(failed, ","))
	}
	if len(raised)+len(cleared) > 0 {
		s.logf("drift: %d new, %d cleared, %d open", len(raised), len(cleared), len(next.Open))
	}
	return s.driftSave(next, now)
}

// driftReader opens the directory exactly as syncJob does (dc.prefer, then
// the fallbacks) and returns its object reader.
func (s *SyncService) driftReader(ctx context.Context) (ad.ObjectReader, func(), error) {
	dom := s.Cfg.Domain()
	dc, err := s.PickDC(ctx, dom.Name, dom.DC.Prefer, dom.DC.Fallbacks)
	if err != nil {
		return nil, nil, fmt.Errorf("pick DC: %w", err)
	}
	dir, err := s.OpenDir(ctx, dc, dom.Name)
	if err != nil {
		return nil, nil, fmt.Errorf("connect %s: %w", dc, err)
	}
	r, ok := dir.(ad.ObjectReader)
	if !ok {
		dir.Close()
		return nil, nil, fmt.Errorf("connect %s: the directory cannot read managed objects", dc)
	}
	return r, func() { dir.Close() }, nil
}

// driftBase returns the state this check starts from: the last one this
// process kept, else drift.json. An unreadable drift.json starts an empty
// state (1402 state_unreadable).
func (s *SyncService) driftBase(now time.Time) drift.State {
	s.mu.Lock()
	mem := s.driftState
	s.mu.Unlock()
	if mem != nil {
		return copyDriftState(*mem)
	}
	st, err := drift.LoadState(s.Paths.DriftState())
	if err != nil {
		s.logf("drift: %v; starting from an empty state", err)
		s.driftAlert(&st, now, driftStateUnreadable, "")
	}
	return st
}

// driftAlert emits a 1402 with detail unless that code alerted within the
// last 24 hours (in st, or in this process if st could not be saved).
func (s *SyncService) driftAlert(st *drift.State, now time.Time, detail, rows string) {
	s.mu.Lock()
	last, ok := s.driftAlerted[detail]
	s.mu.Unlock()
	if !st.AlertDue(detail, now) || (ok && now.Sub(last) < drift.AlertInterval) {
		return
	}
	if st.Alerted == nil {
		st.Alerted = map[string]time.Time{}
	}
	st.Alerted[detail] = now
	s.mu.Lock()
	if s.driftAlerted == nil {
		s.driftAlerted = map[string]time.Time{}
	}
	s.driftAlerted[detail] = now
	s.mu.Unlock()
	f := map[string]string{"detail": detail}
	if rows != "" {
		f["rows"] = driftEventText(rows, driftRowsMax)
	}
	emit(s, s.logf, events.EvDriftFailed, f)
}

// driftSave keeps st for the next check and writes drift.json. A failed
// write is a 1402 check_failed; this process carries on from st.
func (s *SyncService) driftSave(st drift.State, now time.Time) error {
	keep := copyDriftState(st)
	s.mu.Lock()
	s.driftState = &keep
	s.mu.Unlock()
	if err := st.Save(s.Paths.DriftState()); err != nil {
		s.logf("drift: save state: %v", err)
		s.driftAlert(&st, now, driftCheckFailed, "")
		return fmt.Errorf("drift: save state: %w", err)
	}
	return nil
}

func copyDriftState(st drift.State) drift.State {
	out := st
	out.Open = make(map[string]drift.Open, len(st.Open))
	for k, v := range st.Open {
		out.Open[k] = v
	}
	out.Alerted = make(map[string]time.Time, len(st.Alerted))
	for k, v := range st.Alerted {
		out.Alerted[k] = v
	}
	return out
}

// eventHexRun matches what events.New refuses as hash material.
var eventHexRun = regexp.MustCompile(`[0-9a-fA-F]{32,}`)

// driftEventText prepares a finding value for an event: any run of 32 or
// more hex characters (an unparsed ACE's raw bytes) becomes "<hex>", and
// the result is cut to max bytes (0: no limit) on a character boundary.
func driftEventText(v string, max int) string {
	v = eventHexRun.ReplaceAllString(v, "<hex>")
	if max <= 0 || len(v) <= max {
		return v
	}
	const more = "..."
	n := max - len(more)
	for n > 0 && !utf8.RuneStart(v[n]) {
		n--
	}
	return v[:n] + more
}

// driftDigestLines are the digest's drift lines: "drift: N open", one line
// per open finding, and a line when desired.json was missing or unreadable
// at the last check. Nothing when nothing is open and desired.json was
// fine.
func (s *SyncService) driftDigestLines() []string {
	s.mu.Lock()
	mem := s.driftState
	s.mu.Unlock()
	var st drift.State
	if mem != nil {
		st = *mem
	} else {
		var err error
		if st, err = drift.LoadState(s.Paths.DriftState()); err != nil {
			s.logf("digest: drift state: %v", err)
		}
	}
	if len(st.Open) == 0 && st.DesiredProblem == "" {
		return nil
	}
	keys := make([]string, 0, len(st.Open))
	for k := range st.Open {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := []string{fmt.Sprintf("drift: %d open", len(st.Open))}
	for _, k := range keys {
		o := st.Open[k]
		f := o.Finding
		lines = append(lines, fmt.Sprintf("  %s %s %s: %s → %s (since %s)", f.Kind, f.Object, f.Attribute, f.Expected, f.Found,
			o.FirstSeen.UTC().Format("2006-01-02")))
	}
	switch st.DesiredProblem {
	case driftDesiredMissing:
		lines = append(lines, "drift: desired.json missing at the last check; drift not checked (run apply)")
	case driftDesiredUnreadable:
		lines = append(lines, "drift: desired.json unreadable at the last check; drift not checked (run apply)")
	}
	return lines
}
