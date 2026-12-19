package cli

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/stage"
)

// writeStagingConfig is writeConfig with policies.staging on and a PSO
// identity.
func (h *harness) writeStagingConfig(mut func(*initOptions)) {
	h.t.Helper()
	o := defaultInitOptions()
	o.Domain, o.Timezone, o.Host = "corp.contoso.com", "UTC", "PWAUDIT01$"
	o.IncludeOUs = []string{staffOU}
	if mut != nil {
		mut(&o)
	}
	cfg, err := buildConfig(&o)
	if err != nil {
		h.t.Fatal(err)
	}
	cfg.Domains[0].Identities.PSO = config.Identity{GMSA: config.DefaultPSOGMSA, Host: "PWAUDIT01$"}
	cfg.Domains[0].Policies.Staging = true
	b, err := marshalConfig(cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := writeNew(h.paths().Config(), b, true); err != nil {
		h.t.Fatal(err)
	}
}

// stagingInstalled is installed with policies.staging on, the live baseline
// min_length set to 12 behind apply's back (the config says 15), and
// staged.json holding one entry that stages 12 → 15 two days ahead.
func stagingInstalled(t *testing.T) (*harness, ad.PSOInfo, stage.Entry) {
	t.Helper()
	h := newHarness(t)
	h.writeStagingConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	if code := h.apply("first install"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	p := h.setBase(func(s *ad.PSOSettings) { s.MinLength = 12 })
	ent := stage.Entry{ID: "s20261204T120000-ab12", Due: h.now.Add(48 * time.Hour), Created: h.now,
		Caller: `CORP\alice`, Reason: "longer passwords", PSOs: []stage.PSOChange{{
			Role: "baseline", GUID: hex.EncodeToString(p.GUID[:]), Name: p.Name, DN: p.DN,
			Attrs:    []string{"msDS-MinimumPasswordLength"},
			Expected: ad.PSOSettings{MinLength: 12}, New: ad.PSOSettings{MinLength: 15}}}}
	h.writeStaged(ent)
	return h, p, ent
}

// writeStaged writes staged.json on disk, where the CLI reads it.
func (h *harness) writeStaged(es ...stage.Entry) {
	h.t.Helper()
	path := h.paths().PSOStaged()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	write := func(p string, b []byte) error { return os.WriteFile(p, b, 0o600) }
	if err := stage.WriteStaged(write, path, stage.Staged{Version: 1, Entries: es}); err != nil {
		h.t.Fatal(err)
	}
}

func TestApplyBeforeDueLeavesStagedSettings(t *testing.T) {
	h, p, ent := stagingInstalled(t)
	// An unrelated change: a new include OU.
	contractors := "OU=Contractors," + testDomainDN
	h.adm.AddOU(contractors)
	h.writeStagingConfig(func(o *initOptions) { o.IncludeOUs = []string{staffOU, contractors} })
	h.now = h.now.Add(time.Hour)
	if code := h.apply("contractors"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	// The version's plan holds the OU change and no PSO update.
	sum := h.versions()[0].PlanSummary
	if strings.Contains(sum, "pso") || !strings.Contains(sum, contractors) {
		t.Fatalf("applied plan:\n%s", sum)
	}
	if got := h.psoByGUID(p.GUID).Settings.MinLength; got != 12 {
		t.Fatalf("min_length %d after apply, want 12", got)
	}
	// The version records the config; desired.json wants the expected
	// value until the change is due.
	d, _ := h.desired()
	var base drift.PSOWant
	for _, w := range d.PSOs {
		if w.GUID == p.GUID {
			base = w
		}
	}
	if base.Settings.MinLength != 12 || !slices.Equal(base.Staged, []drift.StagedWant{{Attr: "min_length", Value: "15", Due: ent.Due, ID: ent.ID}}) {
		t.Fatalf("desired PSO %+v", base)
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["action"] != "apply" {
		t.Fatalf("1900 = %+v", ev)
	}
	// The drift check before due finds nothing.
	installedDriftPaths(h)
	if code, out := h.drift(); code != 0 || !strings.Contains(out, "0 differences") {
		t.Fatalf("drift: exit %d\n%s%s", code, out, h.err.String())
	}
}

// installedDriftPaths gives the fake host the config file entry
// installedDrift adds.
func installedDriftPaths(h *harness) {
	d, _ := h.desired()
	for _, p := range d.Paths {
		if _, ok := h.host.Paths[p.Path]; !ok && strings.HasSuffix(p.Path, "adhibp.yaml") {
			h.host.Paths[p.Path] = plan.FakePath{SDDL: p.SDDL}
		}
	}
}

func TestPlanIncludeStaged(t *testing.T) {
	h, p, ent := stagingInstalled(t)
	code, out := h.cmdOut(runPlan, "--include-staged")
	if code != 0 {
		t.Fatalf("plan: exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(out, "update pso "+p.Name) || !strings.Contains(out, "included in this apply ("+ent.ID+")") {
		t.Fatalf("plan output:\n%s", out)
	}
	h.reset()
	if code := runApply(h.args("--include-staged", "-m", "now"), h.e); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if got := h.psoByGUID(p.GUID).Settings.MinLength; got != 15 {
		t.Fatalf("min_length %d after apply, want 15", got)
	}
	var cancel *events.Event
	for i, ev := range h.events {
		if ev.ID == events.EvAdminAction && ev.Fields["action"] == "stage_cancel" {
			cancel = &h.events[i]
		}
	}
	if cancel == nil || cancel.Fields["id"] != ent.ID || cancel.Fields["reason"] != "included in apply" {
		t.Fatalf("stage_cancel 1900 = %+v (events %v)", cancel, h.ids())
	}
	staged, ok := h.host.Paths[h.paths().PSOStaged()]
	if !ok || !strings.Contains(staged.SDDL, "(A;;FR;;;"+h.sidOf("gmsa-hibp-pso$")+")") {
		t.Fatalf("staged.json not rewritten with its ACL: %+v", staged)
	}
	var s stage.Staged
	if err := json.Unmarshal(staged.Data, &s); err != nil || len(s.Entries) != 0 {
		t.Fatalf("staged.json %s: %v", staged.Data, err)
	}
	due, ok := h.host.Paths[h.paths().PSODue()]
	if !ok || !strings.Contains(due.SDDL, "(A;;FR;;;"+h.sidOf("gmsa-hibp-sync$")+")") {
		t.Fatalf("due.json not rewritten with its ACL: %+v", due)
	}
	var dj stage.Due
	if err := json.Unmarshal(due.Data, &dj); err != nil || len(dj.Due) != 0 {
		t.Fatalf("due.json %s: %v", due.Data, err)
	}
	// desired.json no longer carries the cancelled entry.
	d, _ := h.desired()
	for _, w := range d.PSOs {
		if len(w.Staged) != 0 || (w.GUID == p.GUID && w.Settings.MinLength != 15) {
			t.Fatalf("desired PSO %+v", w)
		}
	}
}

func TestPlanIgnoresStagedWithStagingOff(t *testing.T) {
	h := installed(t)
	p := h.setBase(func(s *ad.PSOSettings) { s.MinLength = 12 })
	h.writeStaged(stage.Entry{ID: "s20261204T120000-ab12", Due: h.now.Add(48 * time.Hour), Created: h.now,
		PSOs: []stage.PSOChange{{Role: "baseline", GUID: hex.EncodeToString(p.GUID[:]),
			Attrs: []string{"msDS-MinimumPasswordLength"}, Expected: ad.PSOSettings{MinLength: 12}, New: ad.PSOSettings{MinLength: 15}}}})
	code, out := h.cmdOut(runPlan)
	// The plan ignores the entry; one warning says it will not be applied.
	const warn = "warning: staged.json holds 1 staged change(s) but policies.staging is off: they will not be applied; cancel them (re-enable staging, then adhibp stage cancel) or delete the file"
	plan, rest, found := strings.Cut(out, warn)
	if code != 0 || !found || !strings.Contains(plan, "update pso "+p.Name) || strings.Contains(plan, "staged") || strings.Contains(rest, "staged") {
		t.Fatalf("plan: exit %d\n%s%s", code, out, h.err.String())
	}
	// No warning once staged.json is empty.
	h.writeStaged()
	if code, out := h.cmdOut(runPlan); code != 0 || strings.Contains(out, "staged") {
		t.Fatalf("plan: exit %d\n%s", code, out)
	}
}

func TestApplyRefusesEmitPS1WithIncludeStaged(t *testing.T) {
	h, _, _ := stagingInstalled(t)
	out := filepath.Join(t.TempDir(), "plan.ps1")
	code, _ := h.cmdOut(runApply, "--emit-ps1", out, "--include-staged", "-m", "x")
	if code != 2 || !strings.Contains(h.err.String(), "--emit-ps1 cannot be used with --include-staged") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("script written: %v", err)
	}
}

// failDueHost fails every write of due.json.
type failDueHost struct {
	plan.Host
	due string
}

func (h failDueHost) WriteFileAtomic(path, sddl string, b []byte) error {
	if path == h.due {
		return errors.New("disk full")
	}
	return h.Host.WriteFileAtomic(path, sddl, b)
}

// staged.json rewritten but due.json not: the messages say exactly that.
func TestCancelDueNotWrittenMessage(t *testing.T) {
	h, _, ent := stagingInstalled(t)
	inner := h.e.newHost
	h.e.newHost = func(root string) (plan.Host, error) {
		host, err := inner(root)
		return failDueHost{host, h.paths().PSODue()}, err
	}
	h.reset()
	code := runStage(h.sargs("cancel", ent.ID, "-m", "not this week"), h.e)
	out := h.out.String()
	if code != 1 || !strings.Contains(out, "staged change "+ent.ID+" cancelled") ||
		!strings.Contains(h.err.String(), "staged.json was rewritten, but due.json could not be (disk full)") ||
		strings.Contains(h.err.String(), "could not be cancelled") || h.adminEvent("stage_cancel") == nil {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	if s, _ := h.stagedFile(); len(s.Entries) != 0 {
		t.Fatalf("staged.json %+v", s)
	}

	// apply --include-staged says the changes are applied and cancelled.
	h, _, ent = stagingInstalled(t)
	inner2 := h.e.newHost
	h.e.newHost = func(root string) (plan.Host, error) {
		host, err := inner2(root)
		return failDueHost{host, h.paths().PSODue()}, err
	}
	code, _ = h.cmdOut(runApply, "--include-staged", "-m", "now")
	if code != 1 || !strings.Contains(h.err.String(), "apply: the staged changes "+ent.ID+" are applied and cancelled; staged.json was rewritten, but due.json could not be") ||
		strings.Contains(h.err.String(), "could not be cancelled") {
		t.Fatalf("exit %d\n%s", code, h.err.String())
	}
}
