package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

func TestStageAtParsing(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	mst := time.FixedZone("MST", -7*60*60)
	la, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	ok := []struct {
		in   string
		loc  *time.Location
		want time.Time
	}{
		{"2027-01-12T06:00:00-07:00", la, time.Date(2027, 1, 12, 13, 0, 0, 0, time.UTC)},
		{"2027-01-12T13:00:00Z", mst, time.Date(2027, 1, 12, 13, 0, 0, 0, time.UTC)},
		{"2027-01-12 06:00", mst, time.Date(2027, 1, 12, 13, 0, 0, 0, time.UTC)},
		{"2027-01-12 06:00", la, time.Date(2027, 1, 12, 14, 0, 0, 0, time.UTC)},
		// Exactly 180 days ahead is still allowed.
		{now.Add(180 * 24 * time.Hour).Format(time.RFC3339), mst, now.Add(180 * 24 * time.Hour)},
	}
	for _, c := range ok {
		got, err := parseAt(c.in, now, c.loc)
		if err != nil {
			t.Errorf("parseAt(%q): %v", c.in, err)
			continue
		}
		if !got.Equal(c.want) || got.Location() != time.UTC {
			t.Errorf("parseAt(%q) = %v, want %v in UTC", c.in, got, c.want)
		}
	}
	bad := []struct {
		in, want string
		loc      *time.Location
	}{
		{"2026-12-01T06:00:00Z", "not in the future", mst},
		{"2026-12-18 05:00", "not in the future", mst}, // 12:00 UTC: now itself
		{now.Add(181 * 24 * time.Hour).Format(time.RFC3339), "180 days", mst},
		{"2027-03-14 02:30", "does not exist", la}, // skipped by the DST change
		{"2027-02-30 06:00", "", mst},
		{"tomorrow", "", mst},
		{"2027-01-12 6:00", "", mst},
	}
	for _, c := range bad {
		got, err := parseAt(c.in, now, c.loc)
		if err == nil {
			t.Errorf("parseAt(%q) = %v, want an error", c.in, got)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("parseAt(%q): %v, want it to say %q", c.in, err, c.want)
		}
	}
}

// stageReady is a staging install whose live baseline and rotate PSOs have
// min_length 12 and complexity on, behind apply's back; the config says 15
// and off. Staging both is min_length 12→15 (stronger) and complexity
// true→false (weaker) on both PSOs.
func stageReady(t *testing.T) (*harness, ad.PSOInfo, ad.PSOInfo) {
	t.Helper()
	h := newHarness(t)
	h.writeStagingConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	if code := h.apply("first install"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	d, _ := h.desired()
	var ps []ad.PSOInfo
	for _, w := range d.PSOs {
		p := h.psoByGUID(w.GUID)
		p.Settings.MinLength, p.Settings.Complexity = 12, true
		h.adm.SetPSO(p.GUID, p)
		ps = append(ps, p)
	}
	return h, ps[0], ps[1]
}

const stageAt = "2026-12-10T06:00:00-07:00"

var stageDue = time.Date(2026, 12, 10, 13, 0, 0, 0, time.UTC)

func (h *harness) stagedFile() (stage.Staged, bool) {
	h.t.Helper()
	fp, ok := h.host.Paths[h.paths().PSOStaged()]
	if !ok {
		return stage.Staged{}, false
	}
	var s stage.Staged
	if err := json.Unmarshal(fp.Data, &s); err != nil {
		h.t.Fatalf("staged.json %s: %v", fp.Data, err)
	}
	return s, true
}

func (h *harness) adminEvent(action string) *events.Event {
	for i, ev := range h.events {
		if ev.ID == events.EvAdminAction && ev.Fields["action"] == action {
			return &h.events[i]
		}
	}
	return nil
}

func (h *harness) nothingStaged() {
	h.t.Helper()
	for _, p := range []string{h.paths().PSOStaged(), h.paths().PSODue()} {
		if _, ok := h.host.Paths[p]; ok {
			h.t.Fatalf("%s written", p)
		}
	}
	if ev := h.adminEvent("stage"); ev != nil || h.event(events.EvWeakenStaged) != nil {
		h.t.Fatalf("events %v", h.ids())
	}
}

func TestStageRefusesWeakenWithoutFlag(t *testing.T) {
	h, base, _ := stageReady(t)
	code, out := h.cmdOut(runStage, "--at", stageAt, "-m", "drop complexity")
	if code != 2 {
		t.Fatalf("exit %d, want 2\n%s%s", code, out, h.err.String())
	}
	var minLine, cxLine string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, base.Name) && strings.Contains(l, "min_length") {
			minLine = l
		}
		if strings.Contains(l, base.Name) && strings.Contains(l, "complexity") {
			cxLine = l
		}
	}
	if !strings.Contains(minLine, "12 → 15") || strings.Contains(minLine, "weakens") ||
		!strings.Contains(cxLine, "true → false") || !strings.Contains(cxLine, "weakens") {
		t.Fatalf("output:\n%s", out)
	}
	if !strings.Contains(h.err.String(), "--allow-weaken") {
		t.Fatalf("stderr %q", h.err.String())
	}
	h.nothingStaged()
}

func TestStageWeakenWithFlag(t *testing.T) {
	h, base, rot := stageReady(t)
	code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "new password standard")
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	s, ok := h.stagedFile()
	if !ok || len(s.Entries) != 1 {
		t.Fatalf("staged.json %+v", s)
	}
	fp := h.host.Paths[h.paths().PSOStaged()]
	if !strings.Contains(fp.SDDL, "(A;;FR;;;"+h.sidOf("gmsa-hibp-pso$")+")") {
		t.Fatalf("staged.json SDDL %s", fp.SDDL)
	}
	en := s.Entries[0]
	_, _, sha, err := config.Read(h.paths().Config())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(en.ID, "s20261204T120000-") || !en.Due.Equal(stageDue) || en.Due.Location() != time.UTC ||
		!en.Created.Equal(h.now) || en.Caller != `CORP\tester` || en.Reason != "new password standard" ||
		en.ConfigSHA256 != sha || !en.Weaken {
		t.Fatalf("entry %+v", en)
	}
	// Both PSOs: the rotate PSO inherits the baseline's settings, so without
	// its own change it would get them at the next apply.
	wantAttrs := []string{"msDS-MinimumPasswordLength", "msDS-PasswordComplexityEnabled"}
	if len(en.PSOs) != 2 {
		t.Fatalf("PSO changes %+v", en.PSOs)
	}
	for i, p := range []ad.PSOInfo{base, rot} {
		c := en.PSOs[i]
		if c.Role != []string{"baseline", "rotate"}[i] || c.GUID != hex.EncodeToString(p.GUID[:]) || c.Name != p.Name || c.DN != p.DN ||
			!slices.Equal(c.Attrs, wantAttrs) || c.Expected.MinLength != 12 || !c.Expected.Complexity || c.New.MinLength != 15 || c.New.Complexity {
			t.Fatalf("change %d = %+v", i, c)
		}
	}
	due, ok := h.host.Paths[h.paths().PSODue()]
	if !ok || !strings.Contains(due.SDDL, "(A;;FR;;;"+h.sidOf("gmsa-hibp-sync$")+")") {
		t.Fatalf("due.json %+v", due)
	}
	var dj stage.Due
	if err := json.Unmarshal(due.Data, &dj); err != nil || len(dj.Due) != 1 || !dj.Due[0].Equal(stageDue) {
		t.Fatalf("due.json %s: %v", due.Data, err)
	}
	ev := h.adminEvent("stage")
	if ev == nil || ev.Fields["id"] != en.ID || ev.Fields["due"] != "2026-12-10T13:00:00Z" || ev.Fields["reason"] != "new password standard" {
		t.Fatalf("1900 stage = %+v", ev)
	}
	w := h.event(events.EvWeakenStaged)
	if w == nil || w.Fields["id"] != en.ID || w.Fields["due"] != "2026-12-10T13:00:00Z" || w.Fields["caller"] != `CORP\tester` ||
		w.Fields["settings"] != "complexity: true → false" {
		t.Fatalf("1802 = %+v", w)
	}
	if !strings.Contains(out, "2026-12-10T13:00:00Z") || strings.Contains(out, "first hourly tick") {
		t.Fatalf("output:\n%s", out)
	}
	// Nothing is written to the directory now.
	if p := h.psoByGUID(base.GUID); p.Settings.MinLength != 12 || !p.Settings.Complexity {
		t.Fatalf("baseline PSO changed: %+v", p.Settings)
	}
	// With the entry on disk, plan wants the expected values: no PSO update.
	h.writeStaged(s.Entries...)
	code, out = h.cmdOut(runPlan)
	if code != 0 || strings.Contains(out, "update pso") || !strings.Contains(out, "staged  pso "+base.Name) {
		t.Fatalf("plan after stage: exit %d\n%s%s", code, out, h.err.String())
	}
}

func TestStageRefusesConfigDifferingFromPending(t *testing.T) {
	h, base, _ := stageReady(t)
	// A pending entry stages the baseline's min_length 12 → 15; nothing has
	// drifted (expected = live). The config now says 16 and complexity off.
	ent := stage.Entry{ID: "s20261204T110000-ab12", Due: h.now.Add(72 * time.Hour), Created: h.now.Add(-time.Hour),
		Caller: `CORP\alice`, Reason: "earlier", PSOs: []stage.PSOChange{{
			Role: "baseline", GUID: hex.EncodeToString(base.GUID[:]), Name: base.Name, DN: base.DN,
			Attrs:    []string{"msDS-MinimumPasswordLength"},
			Expected: ad.PSOSettings{MinLength: 12}, New: ad.PSOSettings{MinLength: 15}}}}
	h.writeStaged(ent)
	h.editConfig("min_length: 15", "min_length: 16")
	code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "x")
	want := "staged change " + ent.ID + " already sets min_length to 15, the config now says 16: cancel it first (adhibp stage cancel " + ent.ID + ")"
	if code != 2 || !strings.Contains(h.err.String(), want) {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	h.nothingStaged()

	// The config equal to the pending value and nothing else to change:
	// nothing to stage.
	h.editConfig("min_length: 16", "min_length: 15")
	for _, p := range h.allPSOs() {
		p.Settings.Complexity = false
		if p.GUID != base.GUID {
			p.Settings.MinLength = 15
		}
		h.adm.SetPSO(p.GUID, p)
	}
	code, out = h.cmdOut(runStage, "--at", stageAt, "-m", "x")
	if code != 2 || !strings.Contains(h.err.String(), "no PSO settings change to stage") {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	h.nothingStaged()
}

func (h *harness) allPSOs() []ad.PSOInfo {
	h.t.Helper()
	d, _ := h.desired()
	var ps []ad.PSOInfo
	for _, w := range d.PSOs {
		ps = append(ps, h.psoByGUID(w.GUID))
	}
	return ps
}

func TestStageStrengthen(t *testing.T) {
	h, base, rot := stageReady(t)
	for _, p := range []ad.PSOInfo{base, rot} {
		p.Settings.Complexity = false
		h.adm.SetPSO(p.GUID, p)
	}
	code, out := h.cmdOut(runStage, "--at", "2026-12-10T13:30:00Z", "-m", "longer passwords")
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	if strings.Contains(out, "weakens") || h.event(events.EvWeakenStaged) != nil || h.adminEvent("stage") == nil {
		t.Fatalf("events %v\n%s", h.ids(), out)
	}
	s, _ := h.stagedFile()
	if len(s.Entries) != 1 || s.Entries[0].Weaken || !slices.Equal(s.Entries[0].PSOs[0].Attrs, []string{"msDS-MinimumPasswordLength"}) {
		t.Fatalf("staged %+v", s)
	}
	if !strings.Contains(out, "applies at the first hourly tick at or after 2026-12-10T13:30:00Z") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestStageRefusesNonPSOChange(t *testing.T) {
	h, _, _ := stageReady(t)
	contractors := "OU=Contractors," + testDomainDN
	h.adm.AddOU(contractors)
	h.writeStagingConfig(func(o *initOptions) { o.IncludeOUs = []string{staffOU, contractors} })
	code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "x")
	// Refused by the config check (I3) before the plan check.
	if code != 2 || !strings.Contains(h.err.String(), "(adhibp apply), then stage") {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	h.nothingStaged()

	// A precedence change is a PSO update, but not a stageable one.
	h, _, _ = stageReady(t)
	h.editConfig("precedence: 20", "precedence: 25")
	code, out = h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "x")
	if code != 2 || !strings.Contains(h.err.String(), "(adhibp apply), then stage") {
		t.Fatalf("precedence: exit %d\n%s%s", code, out, h.err.String())
	}
	h.nothingStaged()
}

func TestStageNothingToStage(t *testing.T) {
	h := newHarness(t)
	h.writeStagingConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	if code := h.apply("first install"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	code, out := h.cmdOut(runStage, "--at", stageAt, "-m", "x")
	if code != 2 || !strings.Contains(h.err.String(), "no PSO settings change") {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	h.nothingStaged()
}

func TestStageRefusesAttrAlreadyStaged(t *testing.T) {
	h, base, _ := stageReady(t)
	// A pending entry for the baseline's min_length whose expected value no
	// longer reads: plan wants 13, so min_length is in the new change too.
	ent := stage.Entry{ID: "s20261204T110000-ab12", Due: h.now.Add(72 * time.Hour), Created: h.now.Add(-time.Hour),
		Caller: `CORP\alice`, Reason: "earlier", PSOs: []stage.PSOChange{{
			Role: "baseline", GUID: hex.EncodeToString(base.GUID[:]), Name: base.Name, DN: base.DN,
			Attrs:    []string{"msDS-MinimumPasswordLength"},
			Expected: ad.PSOSettings{MinLength: 13}, New: ad.PSOSettings{MinLength: 15}}}}
	h.writeStaged(ent)
	code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "x")
	want := "staged change " + ent.ID + " already sets min_length: cancel it first (adhibp stage cancel " + ent.ID + ")"
	if code != 2 || !strings.Contains(h.err.String(), want) {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	h.nothingStaged()
}

func TestStageRequiresStaging(t *testing.T) {
	h := installed(t)
	for _, args := range [][]string{
		h.args("--at", stageAt, "-m", "x"),
		h.sargs("list"),
		h.sargs("cancel", "s20261204T120000-ab12", "-m", "x"),
	} {
		h.reset()
		if code := runStage(args, h.e); code != 2 || !strings.Contains(h.err.String(), "policies.staging") {
			t.Fatalf("%v: exit %d: %s", args, code, h.err.String())
		}
	}
	h.nothingStaged()
}

func TestStageRequiresReasonAndAt(t *testing.T) {
	h, _, _ := stageReady(t)
	for _, args := range [][]string{
		h.args("--at", stageAt),
		h.args("-m", "x"),
		h.sargs("cancel", "s20261204T120000-ab12"),
	} {
		h.reset()
		if code := runStage(args, h.e); code != 2 {
			t.Fatalf("%v: exit %d: %s", args, code, h.err.String())
		}
	}
	h.nothingStaged()
}

func TestStageCancel(t *testing.T) {
	h, _, ent := stagingInstalled(t)
	h.reset()
	if code := runStage(h.sargs("cancel", "s20991231T000000-ffff", "-m", "oops"), h.e); code != 1 || !strings.Contains(h.err.String(), "no staged change s20991231T000000-ffff") {
		t.Fatalf("unknown id: exit %d: %s", code, h.err.String())
	}
	if _, ok := h.stagedFile(); ok || h.adminEvent("stage_cancel") != nil {
		t.Fatal("unknown id wrote or emitted")
	}
	h.reset()
	if code := runStage(h.sargs("cancel", ent.ID, "-m", "not this week"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	s, ok := h.stagedFile()
	if !ok || len(s.Entries) != 0 {
		t.Fatalf("staged.json %+v", s)
	}
	if _, ok := h.host.Paths[h.paths().PSODue()]; !ok {
		t.Fatal("due.json not rewritten")
	}
	ev := h.adminEvent("stage_cancel")
	if ev == nil || ev.Fields["id"] != ent.ID || ev.Fields["reason"] != "not this week" {
		t.Fatalf("1900 = %+v", ev)
	}
	if !strings.Contains(h.out.String(), ent.ID) {
		t.Fatalf("output %q", h.out.String())
	}
}

func TestStageList(t *testing.T) {
	h, p, ent := stagingInstalled(t)
	weak := stage.Entry{ID: "s20261204T120500-cd34", Due: time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC), Created: h.now,
		Caller: `CORP\bob`, Reason: "drop complexity", Weaken: true, PSOs: []stage.PSOChange{{
			Role: "baseline", GUID: hex.EncodeToString(p.GUID[:]), Name: p.Name, DN: p.DN,
			Attrs:    []string{"msDS-PasswordComplexityEnabled"},
			Expected: ad.PSOSettings{Complexity: true}, New: ad.PSOSettings{}}}}
	h.writeStaged(ent, weak)
	code, out := h.cmdOut(func(a []string, e *env) int { return runStage(append([]string{"list"}, a...), e) })
	if code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	for _, want := range []string{
		ent.ID, ent.Due.UTC().Format(time.RFC3339), ent.Due.In(time.Local).Format("2006-01-02 15:04 MST"),
		p.Name, "min_length 12 → 15", `CORP\alice`, "longer passwords",
		weak.ID, "2026-12-20T13:00:00Z", "complexity true → false", `CORP\bob`, "drop complexity",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	// Only the weakening entry and its setting are marked.
	before, after, _ := strings.Cut(out, weak.ID)
	if strings.Contains(before, "weaken") || !strings.Contains(after, "weakens") {
		t.Fatalf("output:\n%s", out)
	}

	h.writeStaged()
	code, out = h.cmdOut(func(a []string, e *env) int { return runStage(append([]string{"list"}, a...), e) })
	if code != 0 || strings.TrimSpace(out) != "no staged changes" {
		t.Fatalf("exit %d: %q", code, out)
	}
}

// staged.json on disk is what stage reads: an unreadable one stops it.
func TestStageUnreadableStaged(t *testing.T) {
	h, _, _ := stageReady(t)
	h.writeStaged()
	if err := os.WriteFile(h.paths().PSOStaged(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := h.cmdOut(runStage, "--at", stageAt, "-m", "x"); code != 1 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

// addResult appends r to results.jsonl, as adhibp-pso does.
func (h *harness) addResult(r stage.Result) {
	h.t.Helper()
	if err := stage.AppendResult(h.paths().PSOResults(), r); err != nil {
		h.t.Fatal(err)
	}
}

// applied does what adhibp-pso does when it applies ent at at: the PSOs get
// the new values (the settings the tests stage) and the result is recorded.
func (h *harness) applied(ent stage.Entry, at time.Time) {
	h.t.Helper()
	for _, pc := range ent.PSOs {
		g, err := hex.DecodeString(pc.GUID)
		if err != nil {
			h.t.Fatal(err)
		}
		p := h.psoByGUID(ad.GUID(g))
		for _, a := range pc.Attrs {
			switch a {
			case "msDS-MinimumPasswordLength":
				p.Settings.MinLength = pc.New.MinLength
			case "msDS-PasswordHistoryLength":
				p.Settings.History = pc.New.History
			case "msDS-PasswordComplexityEnabled":
				p.Settings.Complexity = pc.New.Complexity
			case "msDS-MaximumPasswordAge":
				p.Settings.MaxAge = pc.New.MaxAge
			case "msDS-MinimumPasswordAge":
				p.Settings.MinAge = pc.New.MinAge
			case "msDS-LockoutThreshold":
				p.Settings.LockoutThreshold = pc.New.LockoutThreshold
			case "msDS-LockoutDuration":
				p.Settings.LockoutDuration = pc.New.LockoutDuration
			case "msDS-LockoutObservationWindow":
				p.Settings.LockoutWindow = pc.New.LockoutWindow
			default:
				h.t.Fatalf("applied: %s", a)
			}
		}
		h.adm.SetPSO(p.GUID, p)
	}
	h.addResult(stage.Result{ID: ent.ID, At: at, Outcome: "applied"})
}

// importReady is stagingInstalled after an apply that recorded desired.json
// with the entry held back, with the clock past its due time.
func importReady(t *testing.T) (*harness, ad.PSOInfo, stage.Entry) {
	t.Helper()
	h, p, ent := stagingInstalled(t)
	if code := h.apply("hold the staged value"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if d, _ := h.desired(); len(d.PSOs) == 0 || len(d.PSOs[0].Staged) == 0 {
		t.Fatalf("desired.json holds no staged row before the import: %+v", d.PSOs)
	}
	h.now = ent.Due.Add(5 * time.Minute)
	return h, p, ent
}

func (h *harness) importNow() int {
	h.t.Helper()
	h.reset()
	n, err := h.e.importResults(context.Background(), &common{root: h.root})
	if err != nil {
		h.t.Fatalf("importResults: %v\n%s", err, h.err.String())
	}
	return n
}

// dueFile is due.json as the CLI last wrote it.
func (h *harness) dueFile() stage.Due {
	h.t.Helper()
	fp, ok := h.host.Paths[h.paths().PSODue()]
	if !ok {
		h.t.Fatal("due.json not written")
	}
	var d stage.Due
	if err := json.Unmarshal(fp.Data, &d); err != nil {
		h.t.Fatalf("due.json %s: %v", fp.Data, err)
	}
	return d
}

func TestImportAppliedRecordsVersion(t *testing.T) {
	h, p, ent := importReady(t)
	at := ent.Due.Add(2 * time.Minute)
	p.Settings.MinLength = 15 // as adhibp-pso wrote it
	h.adm.SetPSO(p.GUID, p)
	h.addResult(stage.Result{ID: ent.ID, At: at, Outcome: "applied",
		Before: map[string]string{"baseline.min_length": "12"}, After: map[string]string{"baseline.min_length": "15"}})
	if n := h.importNow(); n != 1 {
		t.Fatalf("imported %d, want 1", n)
	}
	vs := h.versions()
	if len(vs) != 2 {
		t.Fatalf("versions %+v", vs)
	}
	v := vs[0]
	if v.Kind != "staged_pso" || v.Caller != `CORP\alice` || v.Reason != "staged "+ent.ID+": longer passwords" ||
		!v.AppliedAt.Equal(at) || v.SHA256 != vs[1].SHA256 || !strings.Contains(v.PlanSummary, "min_length 12 → 15") {
		t.Fatalf("version %+v", v)
	}
	if got, _ := h.historyReg().VersionByID(v.ID); string(got.Config) != string(h.configBytes()) {
		t.Fatalf("version config:\n%s", got.Config)
	}
	if s, ok := h.stagedFile(); !ok || len(s.Entries) != 0 {
		t.Fatalf("staged.json %+v", s)
	}
	if d := h.dueFile(); len(d.Due) != 0 {
		t.Fatalf("due.json %+v", d)
	}
	d, _ := h.desired()
	if d.Version != v.ID {
		t.Fatalf("desired.json version %d, want %d", d.Version, v.ID)
	}
	for _, w := range d.PSOs {
		if len(w.Staged) != 0 || w.Settings.MinLength != 15 {
			t.Fatalf("desired.json PSO %+v", w)
		}
	}
	// adhibp-pso raised 1800; the import raises nothing.
	if len(h.events) != 0 {
		t.Fatalf("events %v", h.ids())
	}
	if !strings.Contains(h.out.String(), "staged change "+ent.ID+" applied at "+at.Format(time.RFC3339)+": recorded config version 2") {
		t.Fatalf("output %q", h.out.String())
	}
	if h.err.Len() != 0 {
		t.Fatalf("stderr %q", h.err.String())
	}
	// Idempotent: the entry is gone from staged.json.
	if n := h.importNow(); n != 0 || len(h.versions()) != 2 {
		t.Fatalf("second import: %d, versions %d", n, len(h.versions()))
	}
}

func TestImportDriftedRemovesEntryNoVersion(t *testing.T) {
	h, _, ent := importReady(t)
	// Several results for one id: the last final one wins, paused is not final.
	h.addResult(stage.Result{ID: ent.ID, At: ent.Due, Outcome: "paused"})
	h.addResult(stage.Result{ID: ent.ID, At: ent.Due.Add(time.Minute), Outcome: "late", Detail: "an older line"})
	at := ent.Due.Add(2 * time.Minute)
	h.addResult(stage.Result{ID: ent.ID, At: at, Outcome: "drifted", Detail: "baseline min_length expected 12, found 13"})
	if n := h.importNow(); n != 1 {
		t.Fatalf("imported %d, want 1", n)
	}
	if vs := h.versions(); len(vs) != 1 {
		t.Fatalf("versions %+v", vs)
	}
	if s, ok := h.stagedFile(); !ok || len(s.Entries) != 0 {
		t.Fatalf("staged.json %+v", s)
	}
	if d := h.dueFile(); len(d.Due) != 0 {
		t.Fatalf("due.json %+v", d)
	}
	xs, err := h.historyReg().AdminActions()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range xs {
		if strings.HasPrefix(x.Action, "staged_") {
			got = append(got, x.Action)
			if x.Caller != `CORP\alice` || x.Reason != "staged "+ent.ID+": longer passwords" || !x.At.Equal(at) ||
				x.Detail != "id="+ent.ID+" detail=baseline min_length expected 12, found 13" {
				t.Fatalf("admin action %+v", x)
			}
		}
	}
	if !slices.Equal(got, []string{"staged_drifted"}) {
		t.Fatalf("admin actions %v", got)
	}
	// No 1900: adhibp-pso raised 1801.
	if len(h.events) != 0 {
		t.Fatalf("events %v", h.ids())
	}
	if d, _ := h.desired(); len(d.PSOs[0].Staged) != 0 {
		t.Fatalf("desired.json still holds the entry: %+v", d.PSOs[0])
	}
	if n := h.importNow(); n != 0 {
		t.Fatalf("second import: %d", n)
	}
	if xs, _ := h.historyReg().AdminActions(); len(xs) != len(got)+countNonStaged(xs) {
		t.Fatalf("recorded twice: %+v", xs)
	}
}

func countNonStaged(xs []state.AdminAction) int {
	n := 0
	for _, x := range xs {
		if !strings.HasPrefix(x.Action, "staged_") {
			n++
		}
	}
	return n
}

func TestImportIgnoresPaused(t *testing.T) {
	h, _, ent := importReady(t)
	h.addResult(stage.Result{ID: ent.ID, At: ent.Due, Outcome: "paused"})
	writes := len(h.host.Calls)
	if n := h.importNow(); n != 0 {
		t.Fatalf("imported %d", n)
	}
	if len(h.host.Calls) != writes || len(h.versions()) != 1 {
		t.Fatalf("wrote: %v", h.host.Calls[writes:])
	}
	s, err := stage.ReadStaged(h.paths().PSOStaged())
	if err != nil || len(s.Entries) != 1 {
		t.Fatalf("staged.json %+v %v", s, err)
	}
}

// A result for an id staged.json no longer holds was imported already, and
// with policies.staging off nothing is imported.
func TestImportNoop(t *testing.T) {
	h, _, ent := importReady(t)
	h.addResult(stage.Result{ID: "s20261201T000000-0000", At: ent.Due, Outcome: "applied"})
	if n := h.importNow(); n != 0 || len(h.versions()) != 1 {
		t.Fatalf("imported %d", n)
	}
	h.applied(ent, ent.Due)
	h.editConfig("staging: true", "staging: false")
	if n := h.importNow(); n != 0 || len(h.versions()) != 1 {
		t.Fatalf("staging off: imported %d", n)
	}
}

func TestStageListImportsResults(t *testing.T) {
	h, _, ent := importReady(t)
	h.applied(ent, ent.Due)
	code, out := h.cmdOut(func(a []string, e *env) int { return runStage(append([]string{"list"}, a...), e) })
	if code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(out, "staged change "+ent.ID+" applied") || !strings.Contains(out, "no staged changes") {
		t.Fatalf("output:\n%s", out)
	}
	if vs := h.versions(); len(vs) != 2 || vs[0].Kind != "staged_pso" || vs[0].SHA256 != vs[1].SHA256 {
		t.Fatalf("versions %+v", vs)
	}
}

// An import that fails is reported; stage list still prints the list, and
// exits 1. The next import finishes it without recording twice.
func TestImportFailureWarns(t *testing.T) {
	h, _, ent := importReady(t)
	h.applied(ent, ent.Due)
	h.host.FailOn["WriteFileAtomic"] = errors.New("disk full")
	code, out := h.cmdOut(func(a []string, e *env) int { return runStage(append([]string{"list"}, a...), e) })
	if code != 1 || !strings.Contains(out, ent.ID+"  due") || !strings.Contains(h.err.String(), "stage list: warning: staged change results not imported") {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	delete(h.host.FailOn, "WriteFileAtomic")
	if n := h.importNow(); n != 1 {
		t.Fatalf("retry imported %d", n)
	}
	if vs := h.versions(); len(vs) != 2 || vs[0].Kind != "staged_pso" || vs[0].SHA256 != vs[1].SHA256 {
		t.Fatalf("versions %+v", vs)
	}
}

// plan, apply and stage cancel import first.
func TestPlanApplyImportResults(t *testing.T) {
	for name, run := range map[string]func(h *harness, ent stage.Entry) int{
		"plan":  func(h *harness, _ stage.Entry) int { code, _ := h.cmdOut(runPlan); return code },
		"apply": func(h *harness, _ stage.Entry) int { return h.apply("next") },
		"stage cancel": func(h *harness, ent stage.Entry) int {
			h.reset()
			return runStage(h.sargs("cancel", ent.ID, "-m", "x"), h.e)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, p, ent := importReady(t)
			p.Settings.MinLength = 15
			h.adm.SetPSO(p.GUID, p)
			h.applied(ent, ent.Due)
			code := run(h, ent)
			if name == "stage cancel" {
				// Imported first, so there is nothing left to cancel.
				if code != 1 || !strings.Contains(h.err.String(), "no staged change "+ent.ID) || h.adminEvent("stage_cancel") != nil {
					t.Fatalf("exit %d: %s", code, h.err.String())
				}
			} else if code != 0 {
				t.Fatalf("exit %d: %s", code, h.err.String())
			}
			vs := h.versions()
			// Newest first: version 2 is the import, before anything the
			// command itself records.
			if len(vs) < 2 || vs[len(vs)-2].ID != 2 || vs[len(vs)-2].Kind != "staged_pso" {
				t.Fatalf("versions %+v", vs)
			}
			if s, _ := stage.ReadStaged(h.paths().PSOStaged()); len(s.Entries) != 0 {
				t.Fatalf("staged.json %+v", s)
			}
		})
	}
}

// adhibp.yaml edited since staging: the version a staged change is
// recorded with is the latest one's YAML with the staged values written
// in (TestImportAfterRollbackWritesStagedValues); when they cannot be
// written without changing another setting (here the rotate PSO would
// inherit min_length 16, which the entry does not stage on it), it is the
// latest one's YAML as is, and the import says so.
func TestImportWarnsWhenVersionLacksStagedValue(t *testing.T) {
	h, _, ent := importReady(t)
	ent.PSOs[0].New.MinLength = 16 // version 1 says 15
	ent.ConfigSHA256 = sha256Hex([]byte("the adhibp.yaml staged from, since edited"))
	h.writeStaged(ent)
	h.applied(ent, ent.Due)
	if n := h.importNow(); n != 1 {
		t.Fatalf("imported %d", n)
	}
	want := "warning: staged change " + ent.ID + " set min_length of pso " + ent.PSOs[0].Name + " to 16, but config version 2 says 15: the drift check reports it until a config that says 16 is applied (adhibp apply)"
	if !strings.Contains(h.err.String(), want) {
		t.Fatalf("stderr %q", h.err.String())
	}
	if vs := h.versions(); len(vs) != 2 || vs[0].Kind != "staged_pso" || vs[0].SHA256 != vs[1].SHA256 {
		t.Fatalf("versions %+v", vs)
	}
}

// The normal flow: version N says 12, adhibp.yaml is edited to 15 and staged
// (never applied). The staged_pso version records adhibp.yaml as staged, so
// desired.json wants 15 and the live 15 is no drift.
func TestImportRecordsStagedConfig(t *testing.T) {
	h, _, ent := stagingInstalled(t)
	h.writeStaged()
	h.editConfig("min_length: 15", "min_length: 12")
	if code := h.apply("back to 12"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	h.editConfig("min_length: 12", "min_length: 15")
	staged := h.configBytes()
	ent.ConfigSHA256 = sha256Hex(staged)
	// The rotate PSO inherits min_length: the entry stages both, as stage does.
	d, _ := h.desired()
	rot := h.psoByGUID(d.PSOs[1].GUID)
	rc := ent.PSOs[0]
	rc.Role, rc.GUID, rc.Name, rc.DN = "rotate", hex.EncodeToString(rot.GUID[:]), rot.Name, rot.DN
	ent.PSOs = append(ent.PSOs, rc)
	h.writeStaged(ent)
	h.now = ent.Due.Add(5 * time.Minute)
	h.applied(ent, ent.Due)
	if n := h.importNow(); n != 1 {
		t.Fatalf("imported %d", n)
	}
	vs := h.versions()
	if len(vs) != 3 || vs[0].Kind != "staged_pso" || vs[0].SHA256 != ent.ConfigSHA256 {
		t.Fatalf("versions %+v", vs)
	}
	if v, _ := h.historyReg().VersionByID(vs[0].ID); string(v.Config) != string(staged) {
		t.Fatalf("version config:\n%s", v.Config)
	}
	if strings.Contains(h.err.String(), "warning") {
		t.Fatalf("stderr %q", h.err.String())
	}
	d, _ = h.desired()
	if d.Version != vs[0].ID || d.PSOs[0].Settings.MinLength != 15 {
		t.Fatalf("desired.json %+v", d)
	}
	h.host.Paths[h.root+`\adhibp.yaml`] = plan.FakePath{}
	if _, out := h.drift(); strings.Contains(out, "min_length") {
		t.Fatalf("drift:\n%s", out)
	}
}

// results.jsonl is untrusted: unknown outcomes, results dated before the
// change was staged or in the future, are ignored with a warning.
func TestImportIgnoresImplausibleResults(t *testing.T) {
	h, _, ent := importReady(t)
	h.addResult(stage.Result{ID: ent.ID, At: ent.Due, Outcome: "owned"})
	h.addResult(stage.Result{ID: ent.ID, At: ent.Created.Add(-time.Hour), Outcome: "late"})
	h.addResult(stage.Result{ID: ent.ID, At: h.now.Add(time.Hour), Outcome: "drifted", Detail: "\x1b]0;pwned\x07evil\nline"})
	// Forged before due (adhibp-pso handles an entry only once due): an
	// early write made to look applied, a pending entry made to look
	// finished.
	p := h.psoByGUID(h.basePSO().GUID)
	p.Settings.MinLength = 15
	h.adm.SetPSO(p.GUID, p)
	h.addResult(stage.Result{ID: ent.ID, At: ent.Due.Add(-47 * time.Hour), Outcome: "applied"})
	h.addResult(stage.Result{ID: ent.ID, At: ent.Due.Add(-2 * time.Minute), Outcome: "drifted"})
	if n := h.importNow(); n != 0 {
		t.Fatalf("imported %d", n)
	}
	if len(h.versions()) != 1 {
		t.Fatalf("versions %+v", h.versions())
	}
	if d, _ := h.desired(); len(d.PSOs[0].Staged) == 0 {
		t.Fatal("desired.json no longer holds the entry")
	}
	for _, want := range []string{"1 line(s) with an unknown outcome ignored", ": late result for " + ent.ID, ": drifted result for " + ent.ID,
		"applied result for " + ent.ID + " at " + ent.Due.Add(-47*time.Hour).Format(time.RFC3339),
		"drifted result for " + ent.ID + " at " + ent.Due.Add(-2*time.Minute).Format(time.RFC3339) + " ignored: before the change was due or in the future"} {
		if !strings.Contains(h.err.String(), want) {
			t.Fatalf("stderr lacks %q:\n%s", want, h.err.String())
		}
	}
	if s, _ := stage.ReadStaged(h.paths().PSOStaged()); len(s.Entries) != 1 {
		t.Fatalf("staged.json %+v", s)
	}
	// Control characters never reach the output or the history.
	h.addResult(stage.Result{ID: ent.ID, At: ent.Due, Outcome: "drifted", Detail: "\x1b[2Jfound\r\n13"})
	h.importNow()
	xs, _ := h.historyReg().AdminActions()
	for _, x := range xs {
		if strings.ContainsAny(x.Detail, "\x1b\r\n") {
			t.Fatalf("detail %q", x.Detail)
		}
	}
	if strings.ContainsAny(h.out.String()+h.err.String(), "\x1b\r") || !strings.Contains(h.out.String(), "[2Jfound 13") {
		t.Fatalf("output %q", h.out.String())
	}
}

// An applied result is checked against the PSOs: values that differ are a
// staged_unverified row (no version, entry removed); a PSO that cannot be
// read leaves the entry for a later import.
func TestImportVerifiesApplied(t *testing.T) {
	h, p, ent := importReady(t)
	h.addResult(stage.Result{ID: ent.ID, At: ent.Due, Outcome: "applied"}) // live still 12

	h.adm.FailOn("ReadPSOByGUID", errors.New("ldap: busy"))
	if n := h.importNow(); n != 0 || !strings.Contains(h.err.String(), "cannot be read") {
		t.Fatalf("imported %d: %s", n, h.err.String())
	}
	if s, _ := stage.ReadStaged(h.paths().PSOStaged()); len(s.Entries) != 1 || len(h.versions()) != 1 {
		t.Fatalf("staged.json %+v", s)
	}
	h.adm.FailOn("ReadPSOByGUID", nil)

	if n := h.importNow(); n != 1 {
		t.Fatalf("imported %d", n)
	}
	want := "warning: staged change " + ent.ID + ": adhibp-pso reports it applied, but baseline " + p.Name + " min_length is 12, not 15: no config version recorded; check the PSO and run adhibp plan"
	if !strings.Contains(h.err.String(), want) {
		t.Fatalf("stderr %q", h.err.String())
	}
	if len(h.versions()) != 1 {
		t.Fatalf("versions %+v", h.versions())
	}
	xs, _ := h.historyReg().AdminActions()
	if len(xs) == 0 || xs[len(xs)-1].Action != "staged_unverified" || !strings.HasPrefix(xs[len(xs)-1].Detail, "id="+ent.ID+" detail=baseline") {
		t.Fatalf("admin actions %+v", xs)
	}
	if s, _ := stage.ReadStaged(h.paths().PSOStaged()); len(s.Entries) != 0 {
		t.Fatalf("staged.json %+v", s)
	}
}

// Two applied entries set the same setting (12 → 15, then 15 → 16): the
// earlier one leaves the setting to the later one only when the later one
// verified clean.
func TestImportVerifiesChainedEntries(t *testing.T) {
	for _, tc := range []struct {
		live     int
		versions int // staged_pso versions recorded
		unver    []string
	}{
		{live: 16, versions: 2},
		{live: 13, versions: 0, unver: []string{"s1", "s2"}},
		{live: 15, versions: 1, unver: []string{"s2"}},
	} {
		h, p, ent := importReady(t)
		s1 := ent
		s1.ID = "s20261204T120000-0001"
		s2 := ent
		s2.ID, s2.Due = "s20261204T120000-0002", ent.Due.Add(time.Hour)
		s2.PSOs = []stage.PSOChange{ent.PSOs[0]}
		s2.PSOs[0].Expected, s2.PSOs[0].New = ad.PSOSettings{MinLength: 15}, ad.PSOSettings{MinLength: 16}
		h.writeStaged(s1, s2)
		h.now = s2.Due.Add(5 * time.Minute)
		p = h.psoByGUID(p.GUID)
		p.Settings.MinLength = tc.live
		h.adm.SetPSO(p.GUID, p)
		h.addResult(stage.Result{ID: s1.ID, At: s1.Due, Outcome: "applied"})
		h.addResult(stage.Result{ID: s2.ID, At: s2.Due, Outcome: "applied"})
		if n := h.importNow(); n != 2 {
			t.Fatalf("live %d: imported %d", tc.live, n)
		}
		if got := len(h.versions()) - 1; got != tc.versions {
			t.Fatalf("live %d: %d staged_pso versions, want %d\n%s", tc.live, got, tc.versions, h.err.String())
		}
		xs, _ := h.historyReg().AdminActions()
		var unver []string
		for _, x := range xs {
			if x.Action == "staged_unverified" {
				unver = append(unver, "s"+strings.TrimPrefix(strings.Fields(x.Detail)[0], "id=s20261204T120000-000"))
			}
		}
		if !slices.Equal(unver, tc.unver) {
			t.Fatalf("live %d: unverified %v, want %v", tc.live, unver, tc.unver)
		}
	}
}

// apply --emit-ps1 changes nothing: it does not import either.
func TestApplyEmitPS1DoesNotImport(t *testing.T) {
	h, _, ent := importReady(t)
	h.applied(ent, ent.Due)
	code, _ := h.cmdOut(runApply, "--emit-ps1", filepath.Join(t.TempDir(), "plan.ps1"))
	if code != 0 || len(h.versions()) != 1 {
		t.Fatalf("exit %d versions %d: %s", code, len(h.versions()), h.err.String())
	}
	if s, _ := stage.ReadStaged(h.paths().PSOStaged()); len(s.Entries) != 1 {
		t.Fatalf("staged.json %+v", s)
	}
}

// End to end through the commands: stage --allow-weaken (min_length 15,
// complexity off, both PSOs), adhibp-pso applies it, the import records it
// and the drift check is clean.
func TestStageApplyImportEndToEnd(t *testing.T) {
	h, _, _ := stageReady(t)
	h.writeStaged() // state\pso on disk, as apply makes it
	if code, out := h.cmdOut(runStage, "--at", stageAt, "--allow-weaken", "-m", "weaker but longer"); code != 0 {
		t.Fatalf("stage: exit %d\n%s%s", code, out, h.err.String())
	}
	s, err := stage.ReadStaged(h.paths().PSOStaged())
	if err != nil || len(s.Entries) != 1 || len(s.Entries[0].PSOs) != 2 {
		t.Fatalf("staged.json %+v %v", s, err)
	}
	ent := s.Entries[0]

	cfg, err := config.Load(h.paths().Config())
	if err != nil {
		t.Fatal(err)
	}
	h.now = stageDue.Add(5 * time.Minute)
	bus := &recBus{}
	svc := &service.PSOService{Cfg: cfg, Paths: h.paths(), Bus: bus, Now: func() time.Time { return h.now },
		PickDC:  func(context.Context, string, string, []string) (string, error) { return "dc1.corp.contoso.com", nil },
		OpenDir: func(context.Context, string, string) (ad.Directory, error) { return h.adm, nil }}
	if err := svc.RunOnce(context.Background()); err != nil {
		t.Fatalf("adhibp-pso: %v", err)
	}
	if rs, _ := stage.ReadResults(h.paths().PSOResults()); len(rs) != 1 || rs[0].Outcome != "applied" {
		t.Fatalf("results %+v", rs)
	}

	if n := h.importNow(); n != 1 {
		t.Fatalf("imported %d: %s", n, h.err.String())
	}
	vs := h.versions()
	if vs[0].Kind != "staged_pso" || vs[0].SHA256 != ent.ConfigSHA256 || vs[0].Reason != "staged "+ent.ID+": weaker but longer" {
		t.Fatalf("version %+v", vs[0])
	}
	if s, _ := h.stagedFile(); len(s.Entries) != 0 {
		t.Fatalf("staged.json %+v", s)
	}
	if d := h.dueFile(); len(d.Due) != 0 {
		t.Fatalf("due.json %+v", d)
	}
	d, _ := h.desired()
	for _, w := range d.PSOs {
		if w.Settings.MinLength != 15 || w.Settings.Complexity || len(w.Staged) != 0 {
			t.Fatalf("desired.json PSO %+v", w)
		}
	}
	h.host.Paths[h.root+`\adhibp.yaml`] = plan.FakePath{} // apply's path, which the fake host does not hold
	code, out := h.drift()
	if strings.Contains(out, "pso ") || !strings.Contains(out, fmt.Sprintf("version %d", vs[0].ID)) {
		t.Fatalf("drift: exit %d\n%s%s", code, out, h.err.String())
	}
	if len(bus.evs) != 2 || bus.evs[0].ID != events.EvStagedApplied {
		t.Fatalf("adhibp-pso events %+v", bus.evs)
	}
}

type recBus struct{ evs []events.Event }

func (b *recBus) Emit(e events.Event) { b.evs = append(b.evs, e) }
