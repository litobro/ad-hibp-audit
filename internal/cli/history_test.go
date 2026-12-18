package cli

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

func (h *harness) cmdOut(f func([]string, *env) int, a ...string) (int, string) {
	h.t.Helper()
	h.reset()
	code := f(h.args(a...), h.e)
	return code, h.out.String()
}

func TestHistoryListsVersions(t *testing.T) {
	h := installed(t)
	h.now = h.now.Add(time.Hour)
	h.editConfig("min_length: 15", "min_length: 16")
	if code := h.apply("second"); code != 0 {
		t.Fatalf("apply: %s", h.err.String())
	}
	code, out := h.cmdOut(runHistory)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "id") {
		t.Fatalf("output:\n%s", out)
	}
	if !strings.HasPrefix(lines[1], "2") || !strings.Contains(lines[1], "second") || !strings.Contains(lines[1], `CORP\tester`) ||
		!strings.Contains(lines[1], "2026-12-04T13:00:00Z") || !strings.HasPrefix(lines[2], "1") {
		t.Fatalf("rows:\n%s", out)
	}
}

func TestHistoryAllMergesModeChanges(t *testing.T) {
	h := newHarness(t)
	h.now = time.Now().Add(-3 * time.Hour)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	if code := h.apply("first"); code != 0 {
		t.Fatalf("apply: %s", h.err.String())
	}
	h.newLedger().Close()
	h.now = time.Now()
	h.reset()
	if code := runEnforce([]string{"on", "-m", "go live", "--root", h.root}, h.e); code != 0 {
		t.Fatalf("enforce: %s", h.err.String())
	}
	time.Sleep(10 * time.Millisecond)
	h.now = time.Now().Add(time.Hour)
	h.editConfig("min_length: 15", "min_length: 16")
	if code := h.apply("second"); code != 0 {
		t.Fatalf("apply: %s", h.err.String())
	}
	code, out := h.cmdOut(runHistory, "--all")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 {
		t.Fatalf("output:\n%s", out)
	}
	if !strings.Contains(lines[1], "second") || !strings.HasPrefix(lines[2], "-") ||
		!strings.Contains(lines[2], "enforce") || !strings.Contains(lines[2], "enforced: go live") || !strings.Contains(lines[3], "first") {
		t.Fatalf("order:\n%s", out)
	}
	// without --all the mode row is absent
	if _, out = h.cmdOut(runHistory); strings.Contains(out, "go live") {
		t.Fatalf("mode row without --all:\n%s", out)
	}
	if _, out = h.cmdOut(runHistory, "-n", "1"); strings.Count(out, "\n") != 2 {
		t.Fatalf("-n 1:\n%s", out)
	}
}

func TestHistoryNoneYet(t *testing.T) {
	h := newHarness(t)
	code, out := h.cmdOut(runHistory)
	if code != 0 || !strings.Contains(out, "no config history yet (run adhibp apply)") {
		t.Fatalf("exit %d out %q err %q", code, out, h.err.String())
	}
}

func TestDiffAgainstDisk(t *testing.T) {
	h := installed(t)
	if _, out := h.cmdOut(runDiff); strings.TrimSpace(out) != "no differences" {
		t.Fatalf("unchanged: %q %q", out, h.err.String())
	}
	h.editConfig("min_length: 15", "min_length: 16")
	code, out := h.cmdOut(runDiff)
	if code != 0 || !strings.Contains(out, "min_length: 15 → 16") {
		t.Fatalf("exit %d out %q", code, out)
	}
	if _, out = h.cmdOut(runDiff, "1"); !strings.Contains(out, "→ 16") {
		t.Fatalf("diff 1: %q", out)
	}
	if len(h.events) != 0 {
		t.Fatalf("read-only command emitted events: %v", h.events)
	}
}

func TestDiffTwoVersions(t *testing.T) {
	h := installed(t)
	h.editConfig("min_length: 15", "min_length: 16")
	if code := h.apply("second"); code != 0 {
		t.Fatalf("apply: %s", h.err.String())
	}
	code, out := h.cmdOut(runDiff, "1", "2")
	if code != 0 || !strings.Contains(out, "min_length: 15 → 16") {
		t.Fatalf("exit %d out %q", code, out)
	}
	if _, out = h.cmdOut(runDiff, "2", "2"); strings.TrimSpace(out) != "no differences" {
		t.Fatalf("same: %q", out)
	}
}

func TestShowExactBytes(t *testing.T) {
	h := installed(t)
	want, err := os.ReadFile(h.paths().Config())
	if err != nil {
		t.Fatal(err)
	}
	code, out := h.cmdOut(runShow, "1")
	if code != 0 || out != string(want) {
		t.Fatalf("exit %d, bytes differ:\n%q\nvs\n%q", code, out, want)
	}
}

func TestDiffUnknownVersion(t *testing.T) {
	h := installed(t)
	for _, f := range []func([]string, *env) int{runDiff, runShow} {
		h.reset()
		if code := f(h.args("99"), h.e); code != 1 || !strings.Contains(h.err.String(), "no config version 99") {
			t.Fatalf("exit %d err %q", code, h.err.String())
		}
	}
	h.reset()
	if code := runDiff(h.args("1", "99"), h.e); code != 1 || !strings.Contains(h.err.String(), "no config version 99") {
		t.Fatalf("exit %d err %q", code, h.err.String())
	}
}

func TestHistoryAllKeepsAdminActionsWithoutLedger(t *testing.T) {
	h := installed(t)
	if err := h.historyReg().AddAdminAction(state.AdminAction{At: h.now, Caller: `CORP\tester`, Action: "enforce_on", Reason: "go live"}); err != nil {
		t.Fatal(err)
	}
	code, out := h.cmdOut(runHistory, "--all")
	if code != 0 || !strings.Contains(out, "enforce_on") || !strings.Contains(h.err.String(), "omitted") {
		t.Fatalf("exit %d out %q err %q", code, out, h.err.String())
	}
}

func TestHistoryAllDedupsExceptionAdd(t *testing.T) {
	h := installed(t)
	h.now = time.Now()
	h.newLedger().Close()
	h.addUser("alice", 1)
	if code := runException(h.sargs("add", "alice", "--owner", "ops", "--reason", "legacy app", "--expires", "90d"), h.e); code != 0 {
		t.Fatalf("add: %s", h.err.String())
	}
	_, out := h.cmdOut(runHistory, "--all")
	if n := strings.Count(out, "legacy app"); n != 1 || strings.Contains(out, "exception_add") {
		t.Fatalf("want one exception row:\n%s", out)
	}
}

func TestHistoryAllKeepsAddAfterRemove(t *testing.T) {
	h := installed(t)
	h.now = time.Now()
	h.newLedger().Close()
	h.addUser("alice", 1)
	if code := runException(h.sargs("add", "alice", "--owner", "ops", "--reason", "legacy app", "--expires", "90d"), h.e); code != 0 {
		t.Fatalf("add: %s", h.err.String())
	}
	if code := runException(h.sargs("remove", "alice", "-m", "retired"), h.e); code != 0 {
		t.Fatalf("remove: %s", h.err.String())
	}
	_, out := h.cmdOut(runHistory, "--all")
	if !strings.Contains(out, "exception_add") || !strings.Contains(out, "exception_remove") {
		t.Fatalf("add or remove row lost:\n%s", out)
	}
}

func TestHistoryAllKeepsEnforceRowAfterLedgerReset(t *testing.T) {
	h := installed(t)
	h.now = time.Now()
	h.newLedger().Close()
	if code := runEnforce([]string{"on", "-m", "go live", "--root", h.root}, h.e); code != 0 {
		t.Fatalf("enforce: %s", h.err.String())
	}
	if err := os.Remove(h.paths().AuditDB()); err != nil {
		t.Fatal(err)
	}
	h.newLedger().Close() // fresh ledger: its mode_history is empty
	_, out := h.cmdOut(runHistory, "--all")
	if !strings.Contains(out, "enforce_on") {
		t.Fatalf("admin row hidden:\n%s", out)
	}
}

func TestHistoryAllShowsPauses(t *testing.T) {
	h := installed(t)
	h.newLedger().Close()
	h.now = h.now.Add(time.Hour)
	if code := runPause(h.args("1h", "-m", "patching"), h.e); code != 0 {
		t.Fatal(h.err.String())
	}
	h.now = h.now.Add(10 * time.Minute)
	if code := runResume(h.args("-m", "finished early"), h.e); code != 0 {
		t.Fatal(h.err.String())
	}
	h.now = h.now.Add(10 * time.Minute)
	if code := runPause(h.args("1h", "-m", "again"), h.e); code != 0 {
		t.Fatal(h.err.String())
	}
	db, err := state.OpenAudit(h.paths().AuditDB(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ClearPause("expired", "audit", "pause ended", h.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	db.Close()
	code, out := h.cmdOut(runHistory, "--all")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	for _, want := range []string{"pause_expired", "resume", "finished early", `CORP\tester`, "patching", "again", "2026-12-04T13:00:00Z"} {
		if !strings.Contains(out, want) {
			t.Fatalf("history lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "\npause ") == 0 && !strings.Contains(out, "  pause  ") {
		t.Fatalf("no pause row:\n%s", out)
	}
}

// history imports adhibp-pso's results first: an applied staged change is a
// staged_pso version, a failed one (with --all) a staged_<outcome> row.
func TestHistoryAllShowsStagedOutcomes(t *testing.T) {
	h, p, ent := importReady(t)
	late := stage.Entry{ID: "s20261204T120100-cd34", Due: ent.Due, Created: h.now.Add(-72 * time.Hour), Caller: `CORP\bob`,
		Reason: "longer history", PSOs: []stage.PSOChange{{Role: "baseline", GUID: hex.EncodeToString(p.GUID[:]), Name: p.Name, DN: p.DN,
			Attrs: []string{"msDS-PasswordHistoryLength"}, Expected: ad.PSOSettings{History: 24}, New: ad.PSOSettings{History: 30}}}}
	h.writeStaged(ent, late)
	h.addResult(stage.Result{ID: ent.ID, At: ent.Due.Add(time.Minute), Outcome: "applied"})
	h.addResult(stage.Result{ID: late.ID, At: ent.Due.Add(2 * time.Minute), Outcome: "write_failed", Detail: "baseline PSO-Baseline: write failed: unwilling to perform"})

	code, out := h.cmdOut(runHistory)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	rows := strings.Split(strings.TrimSpace(out), "\n")
	var vrow string
	for _, r := range rows {
		if strings.Contains(r, "staged_pso") {
			vrow = r
		}
	}
	if vrow == "" || !strings.HasPrefix(vrow, "2 ") || !strings.Contains(vrow, `CORP\alice`) || !strings.Contains(vrow, "staged "+ent.ID+": longer passwords") {
		t.Fatalf("history:\n%s", out)
	}
	if strings.Contains(out, "staged_write_failed") {
		t.Fatalf("history without --all shows admin actions:\n%s", out)
	}

	code, out = h.cmdOut(runHistory, "--all")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	var arow string
	for _, r := range strings.Split(out, "\n") {
		if strings.Contains(r, "staged_write_failed") {
			arow = r
		}
	}
	if arow == "" || !strings.HasPrefix(arow, "- ") || !strings.Contains(arow, `CORP\bob`) || !strings.Contains(arow, "staged "+late.ID+": longer history") ||
		!strings.Contains(arow, ent.Due.Add(2*time.Minute).Format(time.RFC3339)) || !strings.Contains(out, "staged_pso") {
		t.Fatalf("history --all:\n%s", out)
	}
}
