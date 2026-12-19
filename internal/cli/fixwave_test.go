package cli

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/stage"
)

// C1: adhibp-sync adds its start-pso job and the PSO relay only when
// policies.staging is on at its start, so an apply that turns staging on
// (or off) restarts it.
func TestApplyStagingTogglesRestartSync(t *testing.T) {
	h := installed(t)
	h.syncRestarts = 0
	h.writeStagingConfig(nil)
	if code := h.apply("staging on"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if h.syncRestarts != 1 || !strings.Contains(h.out.String(), "domains[0].policies.staging") {
		t.Fatalf("staging on: restarts %d\n%s", h.syncRestarts, h.out.String())
	}
	h.syncRestarts = 0
	h.editConfig("staging: true", "staging: false")
	if code := h.apply("staging off"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if h.syncRestarts != 1 || !strings.Contains(h.out.String(), "domains[0].policies.staging") {
		t.Fatalf("staging off: restarts %d\n%s", h.syncRestarts, h.out.String())
	}
}

// hourlyDrift is the hourly drift check at now: drift.CompareAt on
// desired.json as the CLI last wrote it, read as the sync identity.
func (h *harness) hourlyDrift(now time.Time) []drift.Finding {
	h.t.Helper()
	want, _ := h.desired()
	fs, errs := drift.CompareAt(context.Background(), now, want, h.adm, nil, false)
	if len(errs) != 0 {
		h.t.Fatalf("check errors %+v", errs)
	}
	return fs
}

// psoService is adhibp-pso over the harness's directory and files.
func (h *harness) psoService(bus *recBus) *service.PSOService {
	h.t.Helper()
	cfg, err := config.Load(h.paths().Config())
	if err != nil {
		h.t.Fatal(err)
	}
	return &service.PSOService{Cfg: cfg, Paths: h.paths(), Bus: bus, Now: func() time.Time { return h.now },
		PickDC:  func(context.Context, string, string, []string) (string, error) { return "dc1.corp.contoso.com", nil },
		OpenDir: func(context.Context, string, string) (ad.Directory, error) { return h.adm, nil }}
}

// oldPolicyInstalled is a staging install applied with the old baseline
// (min_length 12, complexity on), then adhibp.yaml edited to the new one
// (15, off) and not applied: the operator's flow before stage.
func oldPolicyInstalled(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.writeStagingConfig(nil)
	h.editConfig("min_length: 15", "min_length: 12")
	h.editConfig("complexity: false", "complexity: true")
	h.adm.AddOU("CN=Users," + testDomainDN)
	if code := h.apply("old policy"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	h.writeStaged() // state\pso on disk, as apply makes it
	h.editConfig("min_length: 12", "min_length: 15")
	h.editConfig("complexity: true", "complexity: false")
	return h
}

// C2: the real operator flow with no apply between stage and the drift
// check: apply 12/on, edit to 15/off, stage, adhibp-pso applies it after
// due. The hourly drift check on desired.json finds nothing before due,
// after adhibp-pso wrote the new values, and after the import.
func TestStageThenServiceNoDriftWithoutApply(t *testing.T) {
	h := oldPolicyInstalled(t)
	if fs := h.hourlyDrift(h.now); len(fs) != 0 {
		t.Fatalf("before stage: %+v", fs)
	}
	if code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "new standard"); code != 0 {
		t.Fatalf("stage: exit %d\n%s%s", code, out, h.err.String())
	}
	if fs := h.hourlyDrift(h.now); len(fs) != 0 {
		t.Fatalf("after stage, before due: %+v", fs)
	}
	if fs := h.hourlyDrift(stageDue.Add(-time.Minute)); len(fs) != 0 {
		t.Fatalf("just before due: %+v", fs)
	}
	h.now = stageDue.Add(5 * time.Minute)
	if fs := h.hourlyDrift(h.now); len(fs) != 0 {
		t.Fatalf("due, not yet applied: %+v", fs)
	}
	bus := &recBus{}
	if err := h.psoService(bus).RunOnce(context.Background()); err != nil {
		t.Fatalf("adhibp-pso: %v", err)
	}
	if rs, _ := stage.ReadResults(h.paths().PSOResults()); len(rs) != 1 || rs[0].Outcome != "applied" {
		t.Fatalf("results %+v", rs)
	}
	for _, at := range []time.Time{h.now, h.now.Add(23 * time.Hour), h.now.Add(30 * 24 * time.Hour)} {
		if fs := h.hourlyDrift(at); len(fs) != 0 {
			t.Fatalf("after adhibp-pso, at %s: %+v", at, fs)
		}
	}
	if n := h.importNow(); n != 1 {
		t.Fatalf("imported %d: %s", n, h.err.String())
	}
	if fs := h.hourlyDrift(h.now); len(fs) != 0 {
		t.Fatalf("after import: %+v", fs)
	}
}

// C2: stage cancel rewrites desired.json too: after due, a cancelled
// value is drift again.
func TestStageCancelRewritesDesired(t *testing.T) {
	h := oldPolicyInstalled(t)
	if code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "new standard"); code != 0 {
		t.Fatalf("stage: exit %d\n%s%s", code, out, h.err.String())
	}
	s, _ := h.stagedFile()
	if d, _ := h.desired(); len(d.PSOs) == 0 || len(d.PSOs[0].Staged) == 0 {
		t.Fatalf("desired.json after stage: %+v", d.PSOs)
	}
	h.reset()
	if code := runStage(h.sargs("cancel", s.Entries[0].ID, "-m", "not now"), h.e); code != 0 {
		t.Fatalf("cancel: exit %d: %s", code, h.err.String())
	}
	d, _ := h.desired()
	for _, w := range d.PSOs {
		if len(w.Staged) != 0 {
			t.Fatalf("desired.json after cancel: %+v", w)
		}
	}
	// Someone writes the cancelled values after due: drift.
	for _, w := range d.PSOs {
		p := h.psoByGUID(w.GUID)
		p.Settings.MinLength, p.Settings.Complexity = 15, false
		h.adm.SetPSO(p.GUID, p)
	}
	if fs := h.hourlyDrift(stageDue.Add(time.Hour)); len(fs) == 0 {
		t.Fatal("cancelled values accepted after due")
	}
}

// I1 (c): an entry more than 24 h past due with no final result is
// flagged by plan, stage list and the import.
func TestOverdueStagedEntryWarns(t *testing.T) {
	h, _, ent := stagingInstalled(t)
	want := "staged change " + ent.ID + " was due " + ent.Due.UTC().Format(time.RFC3339) + " and has no result: check adhibp-pso, then cancel or re-stage"
	h.now = ent.Due.Add(23 * time.Hour)
	h.addResult(stage.Result{ID: ent.ID, At: ent.Due, Outcome: "paused"}) // not final
	if h.importNow(); strings.Contains(h.err.String(), "has no result") {
		t.Fatalf("23 h past due: %s", h.err.String())
	}
	h.now = ent.Due.Add(25 * time.Hour)
	if h.importNow(); !strings.Contains(h.err.String(), want) {
		t.Fatalf("import: %s", h.err.String())
	}
	h.reset()
	if code, out := h.cmdOut(runPlan); !strings.Contains(out+h.err.String(), want) {
		t.Fatalf("plan: exit %d\n%s%s", code, out, h.err.String())
	}
	h.reset()
	if code, out := h.cmdOut(func(a []string, e *env) int { return runStage(append([]string{"list"}, a...), e) }); !strings.Contains(out+h.err.String(), want) {
		t.Fatalf("stage list: exit %d\n%s%s", code, out, h.err.String())
	}
}

// I3: stage refuses a config that differs from the latest version in
// anything but the stageable PSO settings: the staged_pso version would
// record those edits as applied.
func TestStageRefusesOtherConfigEdits(t *testing.T) {
	h := oldPolicyInstalled(t)
	h.editConfig("grace_days: 14", "grace_days: 21")
	code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "new standard")
	if code != 2 || !strings.Contains(h.err.String(), "domains[0].audit.grace_days") ||
		!strings.Contains(h.err.String(), "apply the other edits first (adhibp apply), then stage") {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	h.nothingStaged()
	// Only the PSO settings differ: staged.
	h.editConfig("grace_days: 21", "grace_days: 14")
	if code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "new standard"); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
}

// I4: a rollback while a change is pending: the import records the
// latest version's YAML with the staged values written in, so the drift
// check is clean and plan proposes no revert.
func TestImportAfterRollbackWritesStagedValues(t *testing.T) {
	h := oldPolicyInstalled(t)
	// v2: an unrelated, applied edit (the YAML holds the new PSO values
	// too, so set them back for this apply).
	h.editConfig("min_length: 15", "min_length: 12")
	h.editConfig("complexity: false", "complexity: true")
	h.editConfig("replicate: nearest", "replicate: dc7.corp.contoso.com")
	if code := h.apply("replicate from dc7"); code != 0 {
		t.Fatalf("apply v2: exit %d: %s", code, h.err.String())
	}
	h.editConfig("min_length: 12", "min_length: 15")
	h.editConfig("complexity: true", "complexity: false")
	if code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "new standard"); code != 0 {
		t.Fatalf("stage: exit %d\n%s%s", code, out, h.err.String())
	}
	if code := h.rollback("", "1", "--yes", "--discard-edits", "-m", "back to v1"); code != 0 {
		t.Fatalf("rollback: exit %d: %s", code, h.err.String())
	}
	h.now = stageDue.Add(5 * time.Minute)
	if err := h.psoService(&recBus{}).RunOnce(context.Background()); err != nil {
		t.Fatalf("adhibp-pso: %v", err)
	}
	if n := h.importNow(); n != 1 {
		t.Fatalf("imported %d: %s", n, h.err.String())
	}
	if strings.Contains(h.err.String(), "warning") {
		t.Fatalf("stderr %s", h.err.String())
	}
	vs := h.versions()
	if vs[0].Kind != "staged_pso" {
		t.Fatalf("versions %+v", vs)
	}
	v, err := h.historyReg().VersionByID(vs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(v.Config)
	if err != nil {
		t.Fatal(err)
	}
	if b := cfg.Domain().Policies.Baseline; b.MinLength != 15 || b.Complexity || cfg.Domain().DC.Replicate != "nearest" || v.SHA256 != sha256Hex(v.Config) {
		t.Fatalf("staged_pso version config:\n%s", v.Config)
	}
	// adhibp.yaml was version 3 (the rollback) with no edits: it now says
	// what the staged_pso version says.
	if string(h.configBytes()) != string(v.Config) {
		t.Fatalf("adhibp.yaml not updated:\n%s", h.configBytes())
	}
	if _, err := os.Stat(h.paths().Config() + ".bak"); err != nil {
		t.Fatal(err)
	}
	if fs := h.hourlyDrift(h.now); len(fs) != 0 {
		t.Fatalf("drift: %+v", fs)
	}
	h.reset()
	if code, out := h.cmdOut(runPlan); strings.Contains(out, "update pso") {
		t.Fatalf("plan: exit %d\n%s", code, out)
	}
}

// Minor: stage prints the plan's expiry warnings, as plan does.
func TestStagePrintsExpiryWarnings(t *testing.T) {
	h := oldPolicyInstalled(t)
	u := h.addUser("alice", 1)
	u.PwdLastSet = h.now.Add(-400*24*time.Hour).UnixNano()/100 + 116444736000000000
	h.adm.AddUser(u)
	h.editConfig(`max_age: "0"`, `max_age: 4320h0m0s`)
	code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "new standard")
	if code != 0 || !strings.Contains(out, "warning: 1 passwords will expire at once when the sync first writes the baseline group") {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
}

// Minor: when due.json cannot be written, stage restores staged.json, so
// nothing is half staged, and emits nothing.
func TestStageDueFailureRestoresStaged(t *testing.T) {
	h := oldPolicyInstalled(t)
	h.e.newHost = func(string) (plan.Host, error) {
		return failDueHost{psoDiskHost{h.host, h.paths().PSODir()}, h.paths().PSODue()}, nil
	}
	code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "new standard")
	if code != 1 || !strings.Contains(h.err.String(), "nothing staged") {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	if s, err := stage.ReadStaged(h.paths().PSOStaged()); err != nil || len(s.Entries) != 0 {
		t.Fatalf("staged.json %+v %v", s, err)
	}
	if h.adminEvent("stage") != nil || h.event(events.EvWeakenStaged) != nil {
		t.Fatalf("events %v", h.ids())
	}
}

// fakeSvcState is a service manager that reports adhibp-pso's state.
type fakeSvcState struct {
	svcManager
	state string
	err   error
}

func (f fakeSvcState) State(string) (string, error) { return f.state, f.err }

// Minor: stage cancel refuses an entry already due while adhibp-pso runs
// (it may be applying it); a pending one, or a stopped adhibp-pso, is fine.
func TestStageCancelDueWhilePSORunning(t *testing.T) {
	h, _, ent := stagingInstalled(t)
	h.e.svc = fakeSvcState{state: "running"}
	h.now = ent.Due.Add(10 * time.Second)
	h.reset()
	if code := runStage(h.sargs("cancel", ent.ID, "-m", "stop"), h.e); code != 1 || !strings.Contains(h.err.String(), "adhibp-pso is running") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if s, _ := stage.ReadStaged(h.paths().PSOStaged()); len(s.Entries) != 1 || h.adminEvent("stage_cancel") != nil {
		t.Fatalf("staged.json %+v", s)
	}
	h.e.svc = fakeSvcState{state: "stopped"}
	h.reset()
	if code := runStage(h.sargs("cancel", ent.ID, "-m", "stop"), h.e); code != 0 {
		t.Fatalf("stopped: exit %d: %s", code, h.err.String())
	}
}

// A pending (not yet due) entry is cancelled whatever adhibp-pso does.
func TestStageCancelPendingWhilePSORunning(t *testing.T) {
	h, _, ent := stagingInstalled(t)
	h.e.svc = fakeSvcState{state: "running"}
	h.reset()
	if code := runStage(h.sargs("cancel", ent.ID, "-m", "stop"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}
