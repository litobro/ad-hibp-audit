package cli

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

// historyReg opens the harness's apply registry for reading history.
func (h *harness) historyReg() *plan.ApplyRegistry {
	h.t.Helper()
	reg, err := registry(h.host)
	if err != nil {
		h.t.Fatal(err)
	}
	return reg
}

func (h *harness) versions() []state.ConfigVersion {
	h.t.Helper()
	vs, err := h.historyReg().Versions(0)
	if err != nil {
		h.t.Fatalf("versions: %v", err)
	}
	return vs
}

func (h *harness) apply(reason string) int {
	h.t.Helper()
	h.reset()
	return runApply(h.args("-m", reason), h.e)
}

// editConfig replaces old with new in the config file.
func (h *harness) editConfig(old, new string) {
	h.t.Helper()
	p := h.paths().Config()
	b, err := os.ReadFile(p)
	if err != nil {
		h.t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(old)) {
		h.t.Fatalf("config has no %q:\n%s", old, b)
	}
	if err := os.WriteFile(p, bytes.Replace(b, []byte(old), []byte(new), 1), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// installed is a harness after a first-install apply.
func installed(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	if code := h.apply("first install"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	return h
}

func TestApplyRequiresReason(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	if code := runApply(h.args(), h.e); code != 2 {
		t.Fatalf("apply without -m: exit %d", code)
	}
	if !strings.Contains(h.err.String(), "-m <reason> is required") {
		t.Fatalf("stderr %q", h.err.String())
	}
}

func TestApplyFirstInstallRecordsVersion1(t *testing.T) {
	h := installed(t)
	raw, _ := os.ReadFile(h.paths().Config())
	vs := h.versions()
	if len(vs) != 1 {
		t.Fatalf("versions %d, want 1", len(vs))
	}
	v, err := h.historyReg().VersionByID(vs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.ID != 1 || v.Kind != "apply" || v.Baseline || v.Reason != "first install" || v.Caller != `CORP\tester` ||
		v.ExeVersion != version.Version || !bytes.Equal(v.Config, raw) || v.PlanSummary == "" {
		v.Config = nil
		t.Fatalf("version 1 = %+v", v)
	}
	if !strings.Contains(h.out.String(), "recorded config version 1") {
		t.Fatalf("output:\n%s", h.out.String())
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["config_version"] != "1" || ev.Fields["config_sha256"] != v.SHA256 {
		t.Fatalf("1900 = %+v", ev)
	}
	// The plan summary is the applied plan's change lines.
	if !strings.Contains(v.PlanSummary, "gmsa-hibp-sync$\n") || strings.Contains(v.PlanSummary, "[DA]") {
		t.Fatalf("plan summary:\n%s", v.PlanSummary)
	}
}

func TestApplySettingsOnlyRecordsVersion(t *testing.T) {
	h := installed(t)
	h.syncRestarts = 0
	h.editConfig("replicate: nearest", "replicate: dc7.corp.contoso.com")
	if code := h.apply("replicate from dc7"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	out := h.out.String()
	if !strings.Contains(out, "applied 0 changes") {
		t.Fatalf("plan was not settings-only:\n%s", out)
	}
	if vs := h.versions(); len(vs) != 2 || vs[0].ID != 2 || vs[0].Reason != "replicate from dc7" {
		t.Fatalf("versions %+v", vs)
	}
	if h.syncRestarts != 1 {
		t.Fatalf("sync restarts %d, want 1", h.syncRestarts)
	}
	if !strings.Contains(out, "recorded config version 2") || !strings.Contains(out, "restarted adhibp-sync (it reads: domains[0].dc.replicate)") {
		t.Fatalf("output:\n%s", out)
	}
	if !strings.Contains(out, "the audit service reads the new config at its next start") {
		t.Fatalf("dc.replicate is read by the audit too:\n%s", out)
	}

	// TestApplyIdenticalWritesNothing: a third apply with nothing changed.
	h.syncRestarts = 0
	if code := h.apply("again"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if vs := h.versions(); len(vs) != 2 {
		t.Fatalf("identical apply wrote a version: %d", len(vs))
	}
	if !strings.Contains(h.out.String(), "no changes; config matches version 2") || h.syncRestarts != 0 {
		t.Fatalf("restarts %d output:\n%s", h.syncRestarts, h.out.String())
	}
}

func TestApplyIdenticalWritesNothing(t *testing.T) {
	h := installed(t)
	h.syncRestarts = 0
	if code := h.apply("again"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if vs := h.versions(); len(vs) != 1 {
		t.Fatalf("identical apply wrote a version: %d", len(vs))
	}
	if !strings.Contains(h.out.String(), "no changes; config matches version 1") || h.syncRestarts != 0 {
		t.Fatalf("restarts %d output:\n%s", h.syncRestarts, h.out.String())
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["action"] != "apply" {
		t.Fatalf("1900 = %+v", ev)
	}
}

func TestApplyAuditKeyNoRestart(t *testing.T) {
	h := installed(t)
	h.syncRestarts = 0
	h.editConfig("grace_days: 14", "grace_days: 21")
	if code := h.apply("longer grace"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if vs := h.versions(); len(vs) != 2 {
		t.Fatalf("versions %d", len(vs))
	}
	if h.syncRestarts != 0 {
		t.Fatalf("restarted sync for an audit-only key")
	}
	out := h.out.String()
	if !strings.Contains(out, "the audit service reads the new config at its next start; a running audit finishes with the old one") ||
		strings.Contains(out, "restarted adhibp-sync") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestApplyRestartFailureStillRecords(t *testing.T) {
	h := installed(t)
	h.restartErr = errors.New("access denied")
	h.editConfig("replicate: nearest", "replicate: dc7.corp.contoso.com")
	if code := h.apply("replicate from dc7"); code != 1 {
		t.Fatalf("apply: exit %d, want 1", code)
	}
	if vs := h.versions(); len(vs) != 2 {
		t.Fatalf("versions %d", len(vs))
	}
	if !strings.Contains(h.err.String(), "start it with: sc start adhibp-sync") {
		t.Fatalf("stderr %q", h.err.String())
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["config_version"] != "2" {
		t.Fatalf("1900 = %+v", ev)
	}
}

func TestApplyRecordsBytesItApplied(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	orig, _ := os.ReadFile(h.paths().Config())
	h.e.newHost = func(string) (plan.Host, error) {
		// The administrator edits the file while apply runs.
		if err := os.WriteFile(h.paths().Config(), append(append([]byte{}, orig...), "# edited\n"...), 0o600); err != nil {
			t.Fatal(err)
		}
		return h.host, nil
	}
	if code := h.apply("first install"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	v, err := h.historyReg().LatestVersion()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(v.Config, orig) {
		t.Fatalf("recorded config is not the bytes applied:\n%s", v.Config)
	}
}

// movingHost moves the real apply.db aside along with the fake path.
type movingHost struct {
	*plan.FakeHost
	real string
}

func (m *movingHost) MoveAside(path, suffix string) error {
	if err := m.FakeHost.MoveAside(path, suffix); err != nil {
		return err
	}
	if path == plan.ApplyDBPath(m.Root()) {
		if err := os.Rename(m.real, m.real+suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func TestApplyHeldRegistryRecordsAfterRelease(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	real := plan.ApplyDBPath(h.root)
	junk := []byte("this is not a SQLite database")
	if err := os.WriteFile(real, junk, 0o600); err != nil {
		t.Fatal(err)
	}
	// admin\ is readable by Authenticated Users: apply.db is distrusted.
	h.host.Paths[h.root+`\admin`] = plan.FakePath{Dir: true, SDDL: "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;AU)"}
	h.host.Paths[real] = plan.FakePath{SDDL: "O:S-1-5-32-544D:"}
	mh := &movingHost{FakeHost: h.host, real: real}
	h.e.newHost = func(string) (plan.Host, error) { return mh, nil }
	if code := h.apply("replace distrusted registry"); code != 0 {
		t.Fatalf("apply: exit %d: %s\n%s", code, h.err.String(), h.out.String())
	}
	reg, err := registry(mh)
	if err != nil {
		t.Fatal(err)
	}
	vs, err := reg.Versions(0)
	if err != nil || len(vs) != 1 || vs[0].ID != 1 {
		t.Fatalf("versions %+v %v\n%s", vs, err, h.err.String())
	}
	// The distrusted file was moved aside unread.
	ents, _ := os.ReadDir(filepath.Dir(real))
	var aside []byte
	for _, de := range ents {
		if strings.HasPrefix(de.Name(), filepath.Base(real)+".preexisting-") {
			aside, _ = os.ReadFile(filepath.Join(filepath.Dir(real), de.Name()))
		}
	}
	if !bytes.Equal(aside, junk) {
		t.Fatalf("moved-aside apply.db = %q", aside)
	}
}

// seedRegistry writes one registry object and no versions (an install
// made before history existed).
func (h *harness) seedRegistry() {
	h.t.Helper()
	if code := h.apply("first install"); code != 0 {
		h.t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	h.dropHistory()
}

// dropHistory deletes every config version, keeping the objects.
func (h *harness) dropHistory() {
	h.t.Helper()
	db, err := sql.Open("sqlite", "file:"+plan.ApplyDBPath(h.root))
	if err != nil {
		h.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM config_versions`); err != nil {
		h.t.Fatal(err)
	}
	// Restart the id sequence, as on a registry that never had history.
	_, _ = db.Exec(`DELETE FROM sqlite_sequence WHERE name = 'config_versions'`)
}

func TestBaselineRecordedByPlan(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	h.seedRegistry()
	raw, _ := os.ReadFile(h.paths().Config())
	h.reset()
	if code := runPlan(h.args(), h.e); code != 0 {
		t.Fatalf("plan: exit %d: %s", code, h.err.String())
	}
	v, err := h.historyReg().LatestVersion()
	if err != nil {
		t.Fatalf("no baseline: %v\n%s", err, h.out.String())
	}
	if v.ID != 1 || !v.Baseline || v.Reason != "baseline (recorded at upgrade)" || v.Kind != "apply" ||
		v.Caller != `CORP\tester` || !bytes.Equal(v.Config, raw) {
		v.Config = nil
		t.Fatalf("baseline = %+v (config equal: %t)", v, bytes.Equal(v.Config, raw))
	}
	if len(h.events) != 0 {
		t.Fatalf("plan emitted %v", h.ids())
	}
}

func TestBaselineSkippedWithPendingChanges(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	h.seedRegistry()
	h.editConfig("grace_days: 14", "grace_days: 21") // the rotate PSO changes
	h.reset()
	if code := runPlan(h.args(), h.e); code != 0 {
		t.Fatalf("plan: exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.out.String(), "no history yet; the next apply records version 1") {
		t.Fatalf("output:\n%s", h.out.String())
	}
	if vs := h.versions(); len(vs) != 0 {
		t.Fatalf("baseline written with pending changes: %+v", vs)
	}
}

func TestPlanSaysConfigDiffers(t *testing.T) {
	h := installed(t)
	h.editConfig("replicate: nearest", "replicate: dc7.corp.contoso.com")
	h.reset()
	if code := runPlan(h.args(), h.e); code != 0 {
		t.Fatalf("plan: exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.out.String(), "No changes to objects; config differs from version 1 in: domains[0].dc.replicate") {
		t.Fatalf("output:\n%s", h.out.String())
	}
	// With object changes as well, the line has no "No changes" prefix.
	h.editConfig("grace_days: 14", "grace_days: 21")
	h.reset()
	if code := runPlan(h.args(), h.e); code != 0 {
		t.Fatalf("plan: exit %d: %s", code, h.err.String())
	}
	out := h.out.String()
	if !strings.Contains(out, "\nconfig differs from version 1 in: domains[0].audit.grace_days, domains[0].dc.replicate") {
		t.Fatalf("output:\n%s", out)
	}
	// Nothing differs: nothing said.
	h2 := installed(t)
	h2.reset()
	if code := runPlan(h2.args(), h2.e); code != 0 {
		t.Fatalf("plan: exit %d", code)
	}
	if strings.Contains(h2.out.String(), "differs") {
		t.Fatalf("output:\n%s", h2.out.String())
	}
}

func TestAdminActionWritesHistoryRow(t *testing.T) {
	h := installed(t)
	h.reset()
	h.e.newFlags("x").String("root", h.root, "")
	h.e.adminAction("unflag", "user asked", "user", "alice", "outcome", "partial")
	xs, err := h.historyReg().AdminActions()
	if err != nil || len(xs) != 1 {
		t.Fatalf("admin actions %+v %v", xs, err)
	}
	x := xs[0]
	if x.Action != "unflag" || x.Reason != "user asked" || x.Caller != `CORP\tester` || x.Via != "cli" ||
		x.ExeVersion != version.Version || x.Detail != "outcome=partial user=alice" {
		t.Fatalf("row %+v", x)
	}
	// No registry for the root: the event still goes out, nothing fails.
	h.e.newHost = func(string) (plan.Host, error) { return nil, errors.New("no host") }
	h.reset()
	h.e.adminAction("unflag", "again")
	if h.event(events.EvAdminAction) == nil || h.err.Len() != 0 {
		t.Fatalf("events %v stderr %q", h.ids(), h.err.String())
	}
}

// A saved zero-change plan made before history existed must not become a
// baseline when apply then refuses it as stale.
func TestStalePlanFileWritesNoBaseline(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	h.seedRegistry()
	planFile := filepath.Join(t.TempDir(), "plan.json")
	h.reset()
	if code := runPlan(h.args("-out", planFile), h.e); code != 0 {
		t.Fatalf("plan: exit %d: %s", code, h.err.String())
	}
	h.dropHistory() // plan recorded a baseline from its fresh plan; start over
	h.editConfig("grace_days: 14", "grace_days: 21")
	h.reset()
	if code := runApply(h.args(planFile, "-m", "stale"), h.e); code == 0 {
		t.Fatal("a stale plan was applied")
	}
	if !strings.Contains(h.err.String(), "run plan again") {
		t.Fatalf("stderr %q", h.err.String())
	}
	if vs := h.versions(); len(vs) != 0 {
		t.Fatalf("stale plan wrote versions %+v", vs)
	}
}

// A stopped adhibp-sync is not started: it reads the new config when it
// starts, and the apply succeeds.
func TestApplyDoesNotStartStoppedSync(t *testing.T) {
	h := newHarness(t)
	h.syncStopped = true
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	if code := h.apply("first install"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.out.String(), "adhibp-sync is not running; it reads the new config when it starts") ||
		strings.Contains(h.out.String(), "restarted adhibp-sync") {
		t.Fatalf("output:\n%s", h.out.String())
	}
	h.editConfig("replicate: nearest", "replicate: dc7.corp.contoso.com")
	if code := h.apply("replicate from dc7"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if h.syncRestarts != 0 || h.syncStarts != 0 || len(h.versions()) != 2 {
		t.Fatalf("restarts %d starts %d", h.syncRestarts, h.syncStarts)
	}
	if !strings.Contains(h.out.String(), "adhibp-sync is not running; it reads the new config when it starts") {
		t.Fatalf("output:\n%s", h.out.String())
	}
}

// apply records the baseline after a zero-change apply has been checked.
func TestBaselineRecordedByApply(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	h.seedRegistry()
	if code := h.apply("upgrade check"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	vs := h.versions()
	if len(vs) != 1 || !vs[0].Baseline || vs[0].Reason != "baseline (recorded at upgrade)" {
		t.Fatalf("versions %+v", vs)
	}
	if !strings.Contains(h.out.String(), "no changes; config matches version 1") {
		t.Fatalf("output:\n%s", h.out.String())
	}
}

// TestApplyNewChannelsRestartsSync: an upgraded host's apply registers the
// Event Log channels without changing the config. adhibp-sync decides its
// channels when it starts, so a running one is restarted to use them.
func TestApplyNewChannelsRestartsSync(t *testing.T) {
	h := installed(t)
	delete(h.host.Channels, "adhibp-Operational")
	delete(h.host.Channels, "adhibp-Admin")
	h.syncRestarts = 0
	if code := h.apply("register the channels"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if !h.host.Channels["adhibp-Operational"] || !h.host.Channels["adhibp-Admin"] {
		t.Fatalf("channels not registered: %v", h.host.Channels)
	}
	if h.syncRestarts != 1 {
		t.Fatalf("sync restarts %d, want 1", h.syncRestarts)
	}
	if out := h.out.String(); !strings.Contains(out, "restarted adhibp-sync (it writes to the new Event Log channels)") {
		t.Fatalf("output:\n%s", out)
	}
}
