package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

func TestParsePauseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"2h": 2 * time.Hour, "90m": 90 * time.Minute, "3d": 72 * time.Hour, "7d": 168 * time.Hour} {
		if got, err := parsePauseDuration(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"8d", "169h", "0h", "-1h", "", "x", "0d", "-2d", "1.5d"} {
		if _, err := parsePauseDuration(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func pausedHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	return h
}

func (h *harness) ledgerRO() *state.AuditDB {
	h.t.Helper()
	db, err := state.OpenAudit(h.paths().AuditDB(), true)
	if err != nil {
		h.t.Fatal(err)
	}
	return db
}

func TestPauseWritesRowEventAndSnapshot(t *testing.T) {
	h := pausedHarness(t)
	if code := runPause(h.args("4h", "-m", "patching"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.out.String(), "a sync job already in progress finishes as it started; an audit run in progress writes nothing unless it has already started writing") {
		t.Fatalf("stdout %q", h.out.String())
	}
	db := h.ledgerRO()
	defer db.Close()
	p, err := db.Pause(h.now)
	if err != nil || p == nil || !p.Until.Equal(h.now.Add(4*time.Hour)) || p.Reason != "patching" || p.By != `CORP\tester` {
		t.Fatalf("pause = %+v %v", p, err)
	}
	ev := h.event(events.EvPaused)
	if ev == nil {
		t.Fatalf("events = %v", h.ids())
	}
	if f := ev.Fields; f["until"] != h.now.Add(4*time.Hour).UTC().Format(time.RFC3339) || f["reason"] != "patching" || f["caller"] != `CORP\tester` {
		t.Fatalf("1920 = %v", f)
	}
	if f := h.event(events.EvAdminAction).Fields; f["action"] != "pause" || f["via"] != "cli" {
		t.Fatalf("1900 = %v", f)
	}
	snap, err := state.ReadSnapshot(h.paths().Snapshot(), h.now)
	if err != nil || snap.Pause == nil || !snap.Pause.Until.Equal(h.now.Add(4*time.Hour)) {
		t.Fatalf("snapshot = %+v %v", snap, err)
	}
}

func TestPauseRequiresReason(t *testing.T) {
	h := pausedHarness(t)
	if code := runPause(h.args("4h"), h.e); code != 2 || len(h.events) != 0 {
		t.Fatalf("exit %d events %v", code, h.ids())
	}
	for _, a := range [][]string{{}, {"4h", "extra", "-m", "x"}, {"9d", "-m", "x"}, {"soon", "-m", "x"}} {
		if code := runPause(h.args(a...), h.e); code != 2 {
			t.Fatalf("%v: exit %d", a, code)
		}
	}
	db := h.ledgerRO()
	defer db.Close()
	if p, _ := db.PauseRow(); p != nil || len(h.events) != 0 {
		t.Fatalf("row %+v events %v", p, h.ids())
	}
}

func TestPauseRefusesControlCharactersInReason(t *testing.T) {
	h := pausedHarness(t)
	for _, r := range []string{"line one\nline two", "tab\there", "bell\a", "line\u2028sep", "para\u2029sep", "c1\u0085mid"} {
		if code := runPause(h.args("4h", "-m", r), h.e); code != 2 {
			t.Fatalf("%q: exit %d", r, code)
		}
	}
	db := h.ledgerRO()
	defer db.Close()
	if p, _ := db.PauseRow(); p != nil || len(h.events) != 0 {
		t.Fatalf("row %+v events %v", p, h.ids())
	}
}

func TestPauseAgainReplaces(t *testing.T) {
	h := pausedHarness(t)
	if code := runPause(h.args("4h", "-m", "first"), h.e); code != 0 {
		t.Fatal(h.err.String())
	}
	if code := runPause(h.args("1d", "-m", "second"), h.e); code != 0 {
		t.Fatal(h.err.String())
	}
	db := h.ledgerRO()
	defer db.Close()
	p, _ := db.Pause(h.now)
	if p == nil || !p.Until.Equal(h.now.Add(24*time.Hour)) || p.Reason != "second" {
		t.Fatalf("pause = %+v", p)
	}
	hist, _ := db.PauseHistory()
	if len(hist) != 2 {
		t.Fatalf("history = %+v", hist)
	}
}

func TestResume(t *testing.T) {
	h := pausedHarness(t)
	if code := runPause(h.args("4h", "-m", "patching"), h.e); code != 0 {
		t.Fatal(h.err.String())
	}
	h.reset()
	if code := runResume(h.args("-m", "done"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	db := h.ledgerRO()
	defer db.Close()
	if p, _ := db.PauseRow(); p != nil {
		t.Fatalf("row remains: %+v", p)
	}
	ev := h.event(events.EvResumed)
	if ev == nil {
		t.Fatalf("events = %v", h.ids())
	}
	if f := ev.Fields; f["detail"] != "manual" || f["caller"] != `CORP\tester` || f["reason"] != "done" {
		t.Fatalf("1921 = %v", f)
	}
	if f := h.event(events.EvAdminAction).Fields; f["action"] != "resume" {
		t.Fatalf("1900 = %v", f)
	}
	snap, err := state.ReadSnapshot(h.paths().Snapshot(), h.now)
	if err != nil || snap.Pause != nil {
		t.Fatalf("snapshot = %+v %v", snap, err)
	}
	hist, _ := db.PauseHistory()
	if len(hist) != 2 || hist[1].Action != "resume" || hist[1].By != `CORP\tester` || hist[1].Reason != "done" {
		t.Fatalf("history = %+v", hist)
	}
}

func TestResumeRequiresReason(t *testing.T) {
	h := pausedHarness(t)
	runPause(h.args("4h", "-m", "x"), h.e)
	h.reset()
	if code := runResume(h.args(), h.e); code != 2 || len(h.events) != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestResumeWhenNotPaused(t *testing.T) {
	h := pausedHarness(t)
	if code := runResume(h.args("-m", "x"), h.e); code != 1 || !strings.Contains(h.err.String(), "not paused") || len(h.events) != 0 {
		t.Fatalf("exit %d err %q events %v", code, h.err.String(), h.ids())
	}
	// An expired row: still not paused; say when it ended.
	runPause(h.args("1h", "-m", "x"), h.e)
	h.reset()
	h.now = h.now.Add(2 * time.Hour)
	if code := runResume(h.args("-m", "x"), h.e); code != 1 || !strings.Contains(h.err.String(), "not paused") ||
		!strings.Contains(h.err.String(), "2026-12-04T13:00:00Z") || len(h.events) != 0 {
		t.Fatalf("exit %d err %q events %v", code, h.err.String(), h.ids())
	}
}

// R1: a pause whose snapshot cannot be refreshed follows enforce off: the
// snapshot is removed (a missing snapshot means a dry sync) and the command
// exits 0 with a warning.
func TestPauseSnapshotRefreshFailsRemovesSnapshot(t *testing.T) {
	h := newHarness(t)
	h.newLedger().Close() // no config: the refresh cannot resolve the sync gMSA
	writeEnforcedSnapshot(t, h)
	if code := runPause(h.args("4h", "-m", "patching"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if _, err := os.Stat(h.paths().Snapshot()); !os.IsNotExist(err) {
		t.Fatalf("snapshot.json still present (stat err %v)", err)
	}
	if !strings.Contains(h.err.String(), "removed") {
		t.Fatalf("stderr: %s", h.err.String())
	}
}

func TestPauseFailsLoudlyWhenSnapshotCannotBeRemoved(t *testing.T) {
	h := pausedHarness(t)
	if err := os.MkdirAll(filepath.Join(h.paths().Snapshot(), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	code := runPause(h.args("4h", "-m", "patching"), h.e)
	if code != 1 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	for _, want := range []string{"recorded", "next audit run", "sc stop " + service.SyncServiceName, "again"} {
		if !strings.Contains(h.err.String(), want) {
			t.Fatalf("stderr lacks %q: %s", want, h.err.String())
		}
	}
	if h.event(events.EvPaused) == nil {
		t.Fatalf("events = %v", h.ids())
	}
}

func TestResumeExitsNonZeroWhenRefreshFails(t *testing.T) {
	h := pausedHarness(t)
	if code := runPause(h.args("4h", "-m", "x"), h.e); code != 0 {
		t.Fatal(h.err.String())
	}
	if err := os.Remove(h.paths().Config()); err != nil {
		t.Fatal(err)
	}
	h.reset()
	if code := runResume(h.args("-m", "done"), h.e); code != 1 || !strings.Contains(h.err.String(), "dry") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

func TestAdminActionVia(t *testing.T) {
	h := installed(t)
	h.e.via = "ui"
	h.reset()
	h.e.adminAction("pause", "why")
	if f := h.event(events.EvAdminAction).Fields; f["via"] != "ui" {
		t.Fatalf("1900 = %v", f)
	}
	xs, err := h.historyReg().AdminActions()
	if err != nil || len(xs) == 0 || xs[len(xs)-1].Via != "ui" {
		t.Fatalf("admin actions = %+v %v", xs, err)
	}
	h.e.via = ""
	h.e.adminAction("pause", "again")
	xs, _ = h.historyReg().AdminActions()
	if xs[len(xs)-1].Via != "cli" {
		t.Fatalf("empty via recorded as %q", xs[len(xs)-1].Via)
	}
}

// pauseFileSDDL is the ACL pause.json must have: staged.json's
// (Administrators write, the PSO gMSA reads).
func (h *harness) pauseFileSDDL() string {
	h.t.Helper()
	cfg, err := config.Load(h.paths().Config())
	if err != nil {
		h.t.Fatal(err)
	}
	sddl, _, err := plan.StagedFileSDDLs(context.Background(), cfg, h.adm)
	if err != nil {
		h.t.Fatal(err)
	}
	return sddl
}

func TestPauseWritesPauseJSON(t *testing.T) {
	h, _, _ := stagingInstalled(t)
	h.newLedger().Close()
	h.reset()
	if code := runPause(h.args("4h", "-m", "patching"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	fp, ok := h.host.Paths[h.paths().PSOPause()]
	if !ok {
		t.Fatalf("pause.json not written: %s", h.err.String())
	}
	until := h.now.Add(4 * time.Hour).UTC()
	if want := `{"until":"` + until.Format(time.RFC3339) + `"}` + "\n"; string(fp.Data) != want {
		t.Fatalf("pause.json %q, want %q", fp.Data, want)
	}
	if fp.SDDL != h.pauseFileSDDL() {
		t.Fatalf("pause.json SDDL %s", fp.SDDL)
	}
	// adhibp-pso reads it as paused.
	if got, paused, err := stage.ReadPauseAt(h.paths().PSOPause(), h.now); err != nil || !paused || !got.Equal(until) {
		t.Fatalf("ReadPauseAt = %v %v %v", got, paused, err)
	}
}

func TestResumeClearsPauseJSON(t *testing.T) {
	h, _, _ := stagingInstalled(t)
	h.newLedger().Close()
	if code := runPause(h.args("4h", "-m", "patching"), h.e); code != 0 {
		t.Fatalf("pause: exit %d: %s", code, h.err.String())
	}
	h.reset()
	if code := runResume(h.args("-m", "done"), h.e); code != 0 {
		t.Fatalf("resume: exit %d: %s", code, h.err.String())
	}
	fp := h.host.Paths[h.paths().PSOPause()]
	if want := `{"until":"0001-01-01T00:00:00Z"}` + "\n"; string(fp.Data) != want || fp.SDDL != h.pauseFileSDDL() {
		t.Fatalf("pause.json %q %s", fp.Data, fp.SDDL)
	}
	if _, paused, err := stage.ReadPauseAt(h.paths().PSOPause(), h.now); err != nil || paused {
		t.Fatalf("ReadPauseAt: paused %v %v", paused, err)
	}
}

// Without state\pso no pause.json is written; a failed write only warns.
func TestPauseJSONOnlyWithPSOFolder(t *testing.T) {
	h := pausedHarness(t)
	if code := runPause(h.args("4h", "-m", "patching"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if _, ok := h.host.Paths[h.paths().PSOPause()]; ok || h.err.Len() != 0 {
		t.Fatalf("pause.json written without state\\pso: %s", h.err.String())
	}

	h, _, _ = stagingInstalled(t)
	h.newLedger().Close()
	h.host.FailOn["WriteFileAtomic"] = errors.New("disk full")
	h.reset()
	if code := runPause(h.args("4h", "-m", "patching"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.err.String(), "pause: warning: "+h.paths().PSOPause()+" not written: disk full; adhibp-pso does not see this pause: fix the problem and run adhibp pause again") || h.event(events.EvPaused) == nil {
		t.Fatalf("stderr %q events %v", h.err.String(), h.ids())
	}
	// A failed resume leaves pause.json saying paused: the hint says how
	// to clear it.
	h.reset()
	if code := runResume(h.args("-m", "done"), h.e); code != 0 {
		t.Fatalf("resume: exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.err.String(), "resume: warning: "+h.paths().PSOPause()+" not written: disk full; adhibp-pso still holds staged changes until the old pause ends: fix the problem, then run adhibp pause <duration> -m <reason> and adhibp resume -m <reason>") {
		t.Fatalf("stderr %q", h.err.String())
	}
}

// apply with staging makes pause.json show a pause the ledger holds (a
// pause.json apply just created says not paused).
func TestApplyWritesPauseInEffect(t *testing.T) {
	h, _, _ := stagingInstalled(t)
	db := h.newLedger()
	until := h.now.Add(6 * time.Hour).UTC()
	if err := db.SetPause(state.PauseState{Since: h.now, Until: until, By: `CORP\bob`, Reason: "incident"}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if code := h.apply("next"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	fp, ok := h.host.Paths[h.paths().PSOPause()]
	if !ok || fp.SDDL != h.pauseFileSDDL() {
		t.Fatalf("pause.json not written: %s", h.err.String())
	}
	if got, paused, err := stage.ReadPauseAt(h.paths().PSOPause(), h.now); err != nil || !paused || !got.Equal(until) {
		t.Fatalf("ReadPauseAt = %v %v %v", got, paused, err)
	}
	// Already right: not written again.
	writes := len(h.host.Calls)
	if code := h.apply("again"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	for _, c := range h.host.Calls[writes:] {
		if c == "write:"+h.paths().PSOPause() {
			t.Fatal("pause.json rewritten")
		}
	}
}

// Without a pause in effect apply leaves pause.json alone.
func TestApplyNoPauseLeavesPauseJSON(t *testing.T) {
	h, _, _ := stagingInstalled(t)
	h.newLedger().Close()
	if code := h.apply("next"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if _, ok := h.host.Paths[h.paths().PSOPause()]; ok {
		t.Fatal("pause.json written")
	}
}
