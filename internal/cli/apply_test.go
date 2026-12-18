package cli

import (
	"encoding/hex"
	"encoding/json"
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
	if code != 0 || !strings.Contains(out, "update pso "+p.Name) || strings.Contains(out, "staged") {
		t.Fatalf("plan: exit %d\n%s%s", code, out, h.err.String())
	}
}
