package cli

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
)

func (h *harness) drift(args ...string) (int, string) {
	h.t.Helper()
	return h.cmdOut(runDrift, args...)
}

// firstPSO returns a managed PSO of the fake directory.
func (h *harness) firstPSO() ad.PSOInfo {
	h.t.Helper()
	ps, err := h.adm.ListPSOs(context.Background())
	if err != nil || len(ps) == 0 {
		h.t.Fatalf("no PSOs: %v", err)
	}
	return ps[0]
}

// installedDrift is installed plus the config file in the fake host: the
// harness keeps adhibp.yaml on disk, which the fake host does not see.
func installedDrift(t *testing.T) *harness {
	t.Helper()
	h := installed(t)
	d, _ := h.desired()
	for _, p := range d.Paths {
		if _, ok := h.host.Paths[p.Path]; !ok && strings.HasSuffix(p.Path, "adhibp.yaml") {
			h.host.Paths[p.Path] = plan.FakePath{SDDL: p.SDDL}
		}
	}
	return h
}

func TestDriftNone(t *testing.T) {
	h := installedDrift(t)
	code, out := h.drift()
	if code != 0 || !strings.Contains(out, "0 differences (version ") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if !strings.Contains(out, "desired.json: version ") {
		t.Fatalf("no desired.json line: %s", out)
	}
}

func TestDriftListsPSOSetting(t *testing.T) {
	h := installedDrift(t)
	p := h.firstPSO()
	p.Settings.MinLength = 12
	h.adm.SetPSO(p.GUID, p)
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "min_length: expected 15, found 12 [adoptable]") || !strings.Contains(out, "1 differences (version ") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if len(h.events) != 0 {
		t.Fatalf("drift emitted events: %v", h.ids())
	}
}

func TestDriftMarksAdminOnlyRows(t *testing.T) {
	h := installedDrift(t)
	for sid := range h.host.Rights {
		h.host.Rights[sid] = false
	}
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "logon-right ") || !strings.Contains(out, "(not watched hourly)") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestDriftIgnoresDesiredFile(t *testing.T) {
	h := installedDrift(t)
	p := h.firstPSO()
	p.Settings.MinLength = 12
	h.adm.SetPSO(p.GUID, p)
	d, fp := h.desired()
	for i := range d.PSOs {
		d.PSOs[i].Settings.MinLength = 12
	}
	fp.Data, _ = json.Marshal(d)
	h.host.Paths[plan.DesiredPath(h.root)] = fp
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "min_length: expected 15, found 12") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestDriftShowsStaleDesired(t *testing.T) {
	h := installedDrift(t)
	for h.versions()[0].ID < 4 {
		h.now = h.now.Add(time.Hour)
		a, b := "min_length: 15", "min_length: 16"
		if strings.Contains(string(h.configBytes()), b) {
			a, b = b, a
		}
		h.editConfig(a, b)
		if code := h.apply("again"); code != 0 {
			t.Fatalf("apply: %s", h.err.String())
		}
	}
	d, fp := h.desired()
	d.Version = 3
	fp.Data, _ = json.Marshal(d)
	h.host.Paths[plan.DesiredPath(h.root)] = fp
	_, out := h.drift()
	if !strings.Contains(out, "desired.json: version 3 is stale (latest 4); the hourly check uses it until the next apply") {
		t.Fatalf("output: %s", out)
	}
}

func TestDriftDesiredMissing(t *testing.T) {
	h := installedDrift(t)
	delete(h.host.Paths, plan.DesiredPath(h.root))
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "desired.json: missing") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestDriftNoHistory(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	code, _ := h.drift()
	if code != 4 || !strings.Contains(h.err.String(), "no applied config version yet; run adhibp apply") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

func TestDriftExitCodes(t *testing.T) {
	for _, c := range []struct{ diffs, errs, want int }{{0, 0, 0}, {1, 0, 1}, {0, 1, 3}, {2, 1, 1}} {
		if got := driftExit(c.diffs, c.errs); got != c.want {
			t.Errorf("driftExit(%d,%d) = %d, want %d", c.diffs, c.errs, got, c.want)
		}
	}
}

func TestDriftSubcommandsNotYet(t *testing.T) {
	h := installedDrift(t)
	if code, _ := h.drift("bogus"); code != 2 {
		t.Fatalf("bogus: exit %d", code)
	}
	if code, _ := h.drift("-m", "x"); code != 2 {
		t.Fatalf("-m without a subcommand: exit %d", code)
	}
}

// installedRevert is installed with adhibp.yaml visible to the fake host
// from the first apply, so it is registered as it is on a real install and
// a revert plan holds only the drift.
func installedRevert(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	h.host.Paths[h.root+`\adhibp.yaml`] = plan.FakePath{}
	if code := h.apply("first install"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	return h
}

func (h *harness) driftRevert(in string, args ...string) (int, string) {
	h.t.Helper()
	h.reset()
	h.e.in = strings.NewReader(in)
	code := runDrift(h.args(append([]string{"revert"}, args...)...), h.e)
	return code, h.out.String()
}

// addACE appends an explicit ACE to dn's DACL behind apply's back.
func (h *harness) addACE(dn string, a ad.ACE) {
	h.t.Helper()
	sd, err := h.adm.ReadSD(context.Background(), dn)
	if err != nil {
		h.t.Fatal(err)
	}
	sd.DACL.ACEs = append(sd.DACL.ACEs, a)
	h.adm.SetSD(dn, sd)
}

func (h *harness) sidOf(sam string) string {
	h.t.Helper()
	s, err := h.adm.SIDOf(context.Background(), sam)
	if err != nil {
		h.t.Fatalf("SID of %s: %v", sam, err)
	}
	return s
}

func (h *harness) psoByGUID(g ad.GUID) ad.PSOInfo {
	h.t.Helper()
	p, err := h.adm.ReadPSOByGUID(context.Background(), g)
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

// driftedPSO lowers min_length on the first PSO behind apply's back.
func driftedPSO(t *testing.T) (*harness, ad.PSOInfo) {
	t.Helper()
	h := installedRevert(t)
	p := h.firstPSO()
	p.Settings.MinLength = 12
	h.adm.SetPSO(p.GUID, p)
	return h, p
}

func TestDriftRevertRestoresPSOSetting(t *testing.T) {
	h, p := driftedPSO(t)
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if !strings.Contains(out, "update pso "+p.Name) {
		t.Fatalf("plan not rendered: %s", out)
	}
	if got := h.psoByGUID(p.GUID).Settings.MinLength; got != 15 {
		t.Fatalf("min_length %d after revert", got)
	}
	if code, out := h.drift(); code != 0 {
		t.Fatalf("drift after revert: exit %d: %s", code, out)
	}
}

func TestDriftRevertRemovesGuardACE(t *testing.T) {
	h := installedRevert(t)
	help := h.adm.AddPrincipal("HelpDesk")
	group := h.firstPSO().AppliesTo[0]
	guard := ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: ad.AttrMember, SID: help}
	h.addACE(group, guard)
	sd, _ := h.adm.ReadSD(context.Background(), group)
	sd.Owner = help
	h.adm.SetSD(group, sd)
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if !strings.Contains(out, "remove ace group ") || !strings.Contains(out, "set owner group ") {
		t.Fatalf("plan: %s", out)
	}
	sd, _ = h.adm.ReadSD(context.Background(), group)
	if sd.HasACE(guard) || sd.Owner != ad.FakeDomainSID+"-512" {
		t.Fatalf("after revert: owner %s, guard kept %t", sd.Owner, sd.HasACE(guard))
	}
}

func TestDriftRevertRevokesExtraGMSAACE(t *testing.T) {
	h := installedRevert(t)
	aud := h.sidOf("gmsa-hibp-aud$")
	deny := ad.ACE{Type: ad.AceAccessDeniedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: ad.RightReplGetChangesAll, SID: aud}
	extra := ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: ad.MustGUID("ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501"), SID: aud}
	h.addACE(testDomainDN, deny)
	h.addACE(testDomainDN, extra)
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if !strings.Contains(out, "remove ace domain head") || !strings.Contains(out, "revoke ace domain head") {
		t.Fatalf("plan: %s", out)
	}
	sd, _ := h.adm.ReadSD(context.Background(), testDomainDN)
	if slices.ContainsFunc(sd.DACL.ACEs, deny.Equal) || slices.ContainsFunc(sd.DACL.ACEs, extra.Equal) {
		t.Fatalf("ACEs kept: %+v", sd.DACL.ACEs)
	}
}

func TestDriftRevertIgnoresUnappliedEdits(t *testing.T) {
	h, p := driftedPSO(t)
	v1 := h.versions()[0]
	h.editConfig("min_length: 15", "min_length: 16")
	before := h.configBytes()
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if got := h.psoByGUID(p.GUID).Settings.MinLength; got != 15 {
		t.Fatalf("min_length %d: revert used the file, not the version", got)
	}
	if string(h.configBytes()) != string(before) {
		t.Fatal("adhibp.yaml changed")
	}
	vs := h.versions()
	if string(vs[0].Config) != string(v1.Config) || vs[0].SHA256 != v1.SHA256 {
		t.Fatal("recorded config is not the version's")
	}
}

func TestDriftRevertNothing(t *testing.T) {
	h := installedRevert(t)
	_, before := h.desired()
	writes := h.desiredWrites()
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 0 || !strings.Contains(out, "nothing to revert") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if len(h.versions()) != 1 || h.event(events.EvAdminAction) != nil {
		t.Fatal("nothing to revert recorded something")
	}
	if _, after := h.desired(); string(after.Data) != string(before.Data) || h.desiredWrites() != writes {
		t.Fatal("desired.json rewritten")
	}
}

func TestDriftRevertDeclined(t *testing.T) {
	h, p := driftedPSO(t)
	_, before := h.desired()
	writes := h.desiredWrites()
	code, out := h.driftRevert("n\n", "-m", "undo")
	if code != 1 || !strings.Contains(out, "[y/N]") {
		t.Fatalf("exit %d: %s", code, out)
	}
	if got := h.psoByGUID(p.GUID).Settings.MinLength; got != 12 {
		t.Fatalf("declined revert changed min_length to %d", got)
	}
	if len(h.versions()) != 1 || h.event(events.EvAdminAction) != nil {
		t.Fatal("declined revert recorded something")
	}
	if _, after := h.desired(); string(after.Data) != string(before.Data) || h.desiredWrites() != writes {
		t.Fatal("desired.json rewritten")
	}
}

func TestDriftRevertRequiresReason(t *testing.T) {
	h, p := driftedPSO(t)
	if code, _ := h.driftRevert("", "--yes"); code == 0 {
		t.Fatal("no reason accepted")
	}
	if got := h.psoByGUID(p.GUID).Settings.MinLength; got != 12 {
		t.Fatal("changed without a reason")
	}
}

func TestDriftRevertRecordsKind(t *testing.T) {
	h, _ := driftedPSO(t)
	v1 := h.versions()[0]
	if code, out := h.driftRevert("y\n", "-m", "undo"); code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	vs := h.versions()
	if len(vs) != 2 || vs[0].ID != 2 || vs[0].Kind != "drift_revert" || vs[0].Reason != "undo" || string(vs[0].Config) != string(v1.Config) || vs[0].SHA256 != v1.SHA256 {
		t.Fatalf("versions %+v", vs[0])
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["action"] != "drift_revert" || ev.Fields["config_version"] != "2" || ev.Fields["reason"] != "undo" {
		t.Fatalf("1900 = %+v", ev)
	}
	for _, e := range h.events {
		if e.ID == events.EvAdminAction && e.Fields["action"] != "drift_revert" {
			t.Fatalf("other 1900: %+v", e)
		}
	}
	if d, _ := h.desired(); d.Version != 2 {
		t.Fatalf("desired.json version %d", d.Version)
	}
}

func TestDriftRevertPartial(t *testing.T) {
	h, _ := driftedPSO(t)
	before := h.configBytes()
	h.e.openAdmin = func(context.Context, string, string) (ad.Admin, error) {
		return failUpdate{Admin: h.adm}, nil
	}
	if code, out := h.driftRevert("", "--yes", "-m", "undo"); code != 1 {
		t.Fatalf("exit %d: %s", code, out)
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["action"] != "drift_revert" || ev.Fields["outcome"] != "partial" {
		t.Fatalf("1900 = %+v", ev)
	}
	if len(h.versions()) != 1 || string(h.configBytes()) != string(before) {
		t.Fatal("partial revert recorded a version or touched the file")
	}
	if !strings.Contains(h.err.String(), "adhibp drift") {
		t.Fatalf("stderr %q", h.err.String())
	}
}

// A renamed group is a finding no change can fix: it is listed after the
// plan. (The administrator's compare names PSOs by their live name, so a
// PSO rename shows only in the hourly check.)
func TestDriftRevertListsRename(t *testing.T) {
	h := installedRevert(t)
	ctx := context.Background()
	dn := h.firstPSO().AppliesTo[0]
	g, err := h.adm.GUIDOf(ctx, dn)
	if err != nil {
		t.Fatal(err)
	}
	a, err := h.adm.ReadGroupAttrs(ctx, g)
	if err != nil {
		t.Fatal(err)
	}
	name := a.Name
	a.Name = "renamed"
	h.adm.SetGroupAttrs(g, a)
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 1 || !strings.Contains(out, "nothing to revert") || !strings.Contains(out, "not reverted: rename "+name+" back by hand") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if len(h.versions()) != 1 {
		t.Fatal("version recorded")
	}
}

func TestDriftRevertListsUnparsedTargetACE(t *testing.T) {
	h := installedRevert(t)
	h.addACE(testDomainDN, ad.ACE{Type: 0x0b, Raw: []byte{0x0b, 0, 8, 0, 1, 2, 3, 4}})
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 1 || !strings.Contains(out, "not reverted: remove the unparsed ACE on domain head by hand") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
}

func TestRevertHints(t *testing.T) {
	fs := []drift.Finding{
		{Kind: "pso", Object: "PSO-A", Attribute: "min_length", Found: "12"},
		{Kind: "group", Object: "G", Attribute: "guard", Found: "unparsed ACE type 0x0b 0b"},
		{Kind: "pso", Object: "PSO-A", Attribute: "applies_to", Found: "CN=G,DC=x; CN=Other,DC=x"},
		{Kind: "ace", Object: "OU=Staff", Attribute: "extra ace", Found: "(A;CIIOID;RP;;;S-1-5-21-9)"},
		{Kind: "ace", Object: "OU=Staff", Attribute: "extra ace", Found: "(A;CI;RP;;;S-1-5-21-9)"},
		{Kind: "pso", Object: "PSO-B", Attribute: "name", Found: "PSO-C"},
	}
	want := []string{
		"not reverted: pso PSO-A min_length (not fixed by the revert; check by hand)",
		"not reverted: remove the unparsed ACE on G by hand",
		"not reverted: remove the extra applies-to entries on PSO-A by hand",
		"not reverted: ace OU=Staff extra ace (A;CIIOID;RP;;;S-1-5-21-9): inherited; fixed at its source if it is listed above",
		"not reverted: ace OU=Staff extra ace (not fixed by the revert; check by hand)",
		"not reverted: rename PSO-B back by hand",
	}
	if got := revertHints(fs); !slices.Equal(got, want) {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
}

func (h *harness) renamePSO(name string) ad.PSOInfo {
	h.t.Helper()
	p := h.firstPSO()
	q := p
	q.Name = name
	h.adm.SetPSO(p.GUID, q)
	return p
}

func TestDriftListsPSORename(t *testing.T) {
	h := installedDrift(t)
	p := h.renamePSO("PSO-Renamed")
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "pso "+p.Name+" name: expected "+p.Name+", found PSO-Renamed") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestDriftRevertListsPSORename(t *testing.T) {
	h := installedRevert(t)
	p := h.renamePSO("PSO-Renamed")
	q := h.psoByGUID(p.GUID)
	q.Settings.MinLength = 12
	h.adm.SetPSO(p.GUID, q)
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 1 || !strings.Contains(out, "not reverted: rename "+p.Name+" back by hand") || !strings.Contains(out, "applied 1 changes") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if h.psoByGUID(p.GUID).Settings.MinLength != 15 {
		t.Fatal("setting not reverted")
	}
	d, _ := h.desired()
	if d.Version != 2 || !slices.ContainsFunc(d.PSOs, func(w drift.PSOWant) bool { return w.GUID == p.GUID && w.Name == p.Name }) {
		t.Fatalf("desired.json PSOs %+v (version %d)", d.PSOs, d.Version)
	}
	if code, out := h.drift(); code != 1 || !strings.Contains(out, "pso "+p.Name+" name") {
		t.Fatalf("rename hidden after revert: exit %d: %s", code, out)
	}
}

// A change on an object does not hide another difference on it: the
// findings are taken again after the revert.
func TestDriftRevertListsExtraAppliesTo(t *testing.T) {
	h, p := driftedPSO(t)
	q := h.psoByGUID(p.GUID)
	q.AppliesTo = append(q.AppliesTo, "CN=Other,"+testDomainDN)
	h.adm.SetPSO(p.GUID, q)
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 1 || !strings.Contains(out, "not reverted: remove the extra applies-to entries on "+p.Name+" by hand") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if h.psoByGUID(p.GUID).Settings.MinLength != 15 {
		t.Fatal("setting not reverted")
	}
}

func TestDriftRevertNothingShowsWarnings(t *testing.T) {
	h := installedRevert(t)
	p := h.firstPSO()
	p.AppliesTo = append(p.AppliesTo, "CN=Other,"+testDomainDN)
	h.adm.SetPSO(p.GUID, p)
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 1 || !strings.Contains(out, "nothing to revert") || !strings.Contains(out, "! PSO "+p.Name+" also applies to CN=Other,") ||
		!strings.Contains(out, "not reverted: remove the extra applies-to entries on "+p.Name+" by hand") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
}

// Findings left after an applied revert are listed and make the exit 1.
func TestDriftRevertAppliedWithLeftover(t *testing.T) {
	h, p := driftedPSO(t)
	h.addACE(testDomainDN, ad.ACE{Type: 0x0b, Raw: []byte{0x0b, 0, 8, 0, 1, 2, 3, 4}})
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 1 || !strings.Contains(out, "not reverted: remove the unparsed ACE on domain head by hand") || !strings.Contains(out, "applied 1 changes") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if h.psoByGUID(p.GUID).Settings.MinLength != 15 || h.versions()[0].Kind != "drift_revert" {
		t.Fatal("revert not applied")
	}
}

func (h *harness) driftAdopt(in string, args ...string) (int, string) {
	h.t.Helper()
	h.reset()
	h.e.in = strings.NewReader(in)
	code := runDrift(h.args(append([]string{"adopt"}, args...)...), h.e)
	return code, h.out.String()
}

// basePSO is the baseline PSO as the desired state names it.
func (h *harness) basePSO() ad.PSOInfo {
	h.t.Helper()
	d, _ := h.desired()
	if len(d.PSOs) < 2 {
		h.t.Fatal("desired.json lacks the PSOs")
	}
	return h.psoByGUID(d.PSOs[0].GUID)
}

func (h *harness) setBase(mut func(*ad.PSOSettings)) ad.PSOInfo {
	h.t.Helper()
	p := h.basePSO()
	mut(&p.Settings)
	h.adm.SetPSO(p.GUID, p)
	return p
}

func TestDriftAdoptPSOSetting(t *testing.T) {
	h := installedRevert(t)
	p := h.setBase(func(s *ad.PSOSettings) { s.MinLength = 12 })
	before := h.configBytes()
	code, out := h.driftAdopt("", "--yes", "-m", "keep the live value", p.Name, "min_length")
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	now := h.configBytes()
	if !strings.Contains(string(now), "min_length: 12") || strings.Contains(string(now), "min_length: 15") {
		t.Fatalf("config:\n%s", now)
	}
	bak, err := os.ReadFile(h.paths().Config() + ".bak")
	if err != nil || string(bak) != string(before) {
		t.Fatalf(".bak %v", err)
	}
	vs := h.versions()
	if len(vs) != 2 || vs[0].Kind != "drift_adopt" || vs[0].Reason != "keep the live value" || vs[0].SHA256 != sha256Hex(now) {
		t.Fatalf("versions %+v", vs[0])
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["action"] != "drift_adopt" || ev.Fields["config_version"] != "2" || ev.Fields["adopted"] != p.Name+":min_length" {
		t.Fatalf("1900 = %+v", ev)
	}
	if d, _ := h.desired(); d.Version != 2 {
		t.Fatalf("desired.json version %d", d.Version)
	}
	if code, out := h.drift(); code != 0 {
		t.Fatalf("drift after adopt: exit %d: %s", code, out)
	}
}

func TestDriftAdoptWritesConfigFormats(t *testing.T) {
	h := installedRevert(t)
	p := h.setBase(func(s *ad.PSOSettings) {
		s.LockoutDuration = 30 * time.Minute
		s.MaxAge = 60 * 24 * time.Hour
		s.Complexity = !s.Complexity
	})
	code, out := h.driftAdopt("", "--yes", "-m", "x", "all")
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	b := string(h.configBytes())
	for _, w := range []string{"duration: 30m", `max_age: "60d"`} {
		if !strings.Contains(b, w) {
			t.Fatalf("no %q in:\n%s", w, b)
		}
	}
	if got := h.psoByGUID(p.GUID).Settings; got.LockoutDuration != 30*time.Minute {
		t.Fatalf("live %+v", got)
	}
}

func TestDriftAdoptRefusesGuard(t *testing.T) {
	h := installedRevert(t)
	help := h.adm.AddPrincipal("HelpDesk")
	group := h.firstPSO().AppliesTo[0]
	guard := ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: ad.AttrMember, SID: help}
	h.addACE(group, guard)
	_, dout := h.drift()
	var obj string
	for _, l := range strings.Split(dout, "\n") {
		if strings.HasPrefix(l, "group ") && strings.Contains(l, " guard:") {
			obj = strings.Fields(l)[1]
		}
	}
	if obj == "" {
		t.Fatalf("no guard finding: %s", dout)
	}
	before := h.configBytes()
	code, out := h.driftAdopt("", "--yes", "-m", "x", obj, "guard")
	if code == 0 || !strings.Contains(out+h.err.String(), "cannot be adopted") || !strings.Contains(out+h.err.String(), "adhibp drift revert") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if string(h.configBytes()) != string(before) || len(h.versions()) != 1 {
		t.Fatal("something changed")
	}
}

func TestDriftAdoptUnknownItem(t *testing.T) {
	h := installedRevert(t)
	p := h.setBase(func(s *ad.PSOSettings) { s.MinLength = 12 })
	code, out := h.driftAdopt("", "--yes", "-m", "x", p.Name, "history")
	if code != 2 || !strings.Contains(h.err.String(), p.Name+" min_length") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
}

func TestDriftAdoptAll(t *testing.T) {
	h := installedRevert(t)
	p := h.setBase(func(s *ad.PSOSettings) { s.MinLength = 12; s.History = 5 })
	help := h.adm.AddPrincipal("HelpDesk")
	group := h.firstPSO().AppliesTo[0]
	h.addACE(group, ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: ad.AttrMember, SID: help})
	code, out := h.driftAdopt("", "--yes", "-m", "x", "all")
	if code != 1 {
		t.Fatalf("exit %d (a difference is left): %s\n%s", code, out, h.err.String())
	}
	b := string(h.configBytes())
	if !strings.Contains(b, "min_length: 12") || !strings.Contains(b, "history: 5") {
		t.Fatalf("config:\n%s", b)
	}
	if !strings.Contains(out, "not adopted") || !strings.Contains(out, "guard") {
		t.Fatalf("leftover not named: %s", out)
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["adopted"] != p.Name+":history,"+p.Name+":min_length" {
		t.Fatalf("1900 = %+v", ev)
	}
}

func TestDriftAdoptRefusesUnappliedEdits(t *testing.T) {
	h := installedRevert(t)
	p := h.setBase(func(s *ad.PSOSettings) { s.MinLength = 12 })
	h.editConfig("history: 24", "history: 20")
	before := h.configBytes()
	code, out := h.driftAdopt("", "--yes", "-m", "x", p.Name, "min_length")
	if code == 0 || !strings.Contains(h.err.String(), "--discard-edits") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if string(h.configBytes()) != string(before) || len(h.versions()) != 1 {
		t.Fatal("something changed")
	}
	code, out = h.driftAdopt("", "--yes", "--discard-edits", "-m", "x", p.Name, "min_length")
	if code != 0 {
		t.Fatalf("with --discard-edits: exit %d: %s\n%s", code, out, h.err.String())
	}
	b := string(h.configBytes())
	if !strings.Contains(b, "min_length: 12") || strings.Contains(b, "history: 20") {
		t.Fatalf("config:\n%s", b)
	}
}

func TestDriftAdoptInvalidValueRefused(t *testing.T) {
	h := installedRevert(t)
	p := h.setBase(func(s *ad.PSOSettings) { s.MinLength = 0 })
	before := h.configBytes()
	code, out := h.driftAdopt("", "--yes", "-m", "x", p.Name, "min_length")
	if code == 0 || !strings.Contains(h.err.String(), "min_length") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if string(h.configBytes()) != string(before) || len(h.versions()) != 1 {
		t.Fatal("something changed")
	}
	if _, err := os.Stat(h.paths().Config() + ".bak"); err == nil {
		t.Fatal(".bak written")
	}
}

func TestDriftAdoptDeclinedRestoresFile(t *testing.T) {
	h := installedRevert(t)
	p := h.setBase(func(s *ad.PSOSettings) { s.MinLength = 12 })
	before := h.configBytes()
	code, out := h.driftAdopt("n\n", "-m", "x", p.Name, "min_length")
	if code != 1 {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if string(h.configBytes()) != string(before) || len(h.versions()) != 1 || h.event(events.EvAdminAction) != nil {
		t.Fatal("not restored")
	}
}

func TestDriftAdoptRotateInheritedRefused(t *testing.T) {
	h := installedRevert(t)
	d, _ := h.desired()
	r := h.psoByGUID(d.PSOs[1].GUID)
	r.Settings.MinLength = 12
	h.adm.SetPSO(r.GUID, r)
	before := h.configBytes()
	code, out := h.driftAdopt("", "--yes", "-m", "x", r.Name, "min_length")
	if code == 0 || !strings.Contains(h.err.String(), "baseline") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if string(h.configBytes()) != string(before) {
		t.Fatal("config changed")
	}
}

func TestDriftAdoptRotatePrecedence(t *testing.T) {
	h := installedRevert(t)
	d, _ := h.desired()
	r := h.psoByGUID(d.PSOs[1].GUID)
	r.Settings.Precedence = 5
	h.adm.SetPSO(r.GUID, r)
	code, out := h.driftAdopt("", "--yes", "-m", "x", r.Name, "precedence")
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if b := string(h.configBytes()); !strings.Contains(b, "precedence: 5") {
		t.Fatalf("config:\n%s", b)
	}
}

func TestDriftAdoptRequiresReason(t *testing.T) {
	h := installedRevert(t)
	if code, _ := h.driftAdopt("", "--yes", "all"); code != 2 {
		t.Fatalf("exit %d", code)
	}
}

func TestDriftAdoptMixedRoundTrip(t *testing.T) {
	for _, c := range []struct {
		name   string
		maxAge time.Duration
		yaml   string
	}{{"never", 0, `max_age: "0"`}, {"days", 14 * 24 * time.Hour, `max_age: "14d"`}} {
		t.Run(c.name, func(t *testing.T) {
			h := installedRevert(t)
			h.setBase(func(s *ad.PSOSettings) {
				s.MaxAge = c.maxAge
				s.LockoutDuration = 0
				s.MinAge = 36 * time.Hour
				s.LockoutWindow = 90 * time.Minute
				s.History = 14
			})
			code, out := h.driftAdopt("", "--yes", "-m", "x", "all")
			if code != 0 {
				t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
			}
			b := string(h.configBytes())
			for _, w := range []string{c.yaml, `min_age: "36h"`, "window: 90m", "history: 14"} {
				if !strings.Contains(b, w) {
					t.Fatalf("no %q in:\n%s", w, b)
				}
			}
			if code, out := h.drift(); code != 0 {
				t.Fatalf("drift after adopt: exit %d: %s", code, out)
			}
			cfg, _, sha, err := h.cfgOf()
			if err != nil {
				t.Fatal(err)
			}
			p, err := plan.BuildWith(context.Background(), cfg, sha, h.adm, h.historyReg(), h.host, plan.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Changes) != 0 {
				t.Fatalf("fresh plan has %d changes: %+v", len(p.Changes), p.Changes)
			}
		})
	}
}

// cfgOf loads the config file as plan would.
func (h *harness) cfgOf() (*config.Config, []byte, string, error) {
	c := common{root: h.root}
	return c.loadConfig()
}

func TestDriftAdoptNamesInheritingPSO(t *testing.T) {
	h := installedRevert(t)
	p := h.setBase(func(s *ad.PSOSettings) { s.MinLength = 12 })
	d, _ := h.desired()
	rot := h.psoByGUID(d.PSOs[1].GUID)
	code, out := h.driftAdopt("y\n", "-m", "x", p.Name, "min_length")
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	want := "also changes " + rot.Name + " (inherits min_length from baseline)"
	if !strings.Contains(out, want) || strings.Index(out, want) > strings.Index(out, "apply these changes?") {
		t.Fatalf("no %q before the prompt: %s", want, out)
	}
	if got := h.psoByGUID(rot.GUID).Settings.MinLength; got != 12 {
		t.Fatalf("rotate min_length %d", got)
	}
}

// A PSO setting a pending staged change sets cannot be adopted: the entry
// is named, with the way to cancel it.
func TestDriftAdoptRefusesStagedSetting(t *testing.T) {
	h, p, ent := stagingInstalled(t)
	h.host.Paths[h.root+`\adhibp.yaml`] = plan.FakePath{}
	// The entry expects 12; the PSO drifted to 13.
	p = h.setBase(func(s *ad.PSOSettings) { s.MinLength = 13 })
	before := h.configBytes()
	code, out := h.driftAdopt("", "--yes", "-m", "keep it", p.Name, "min_length")
	want := "drift adopt: staged change " + ent.ID + " sets min_length of pso " + p.Name + ": cancel it first (adhibp stage cancel " + ent.ID + " -m <reason>), then adopt"
	if code != 2 || !strings.Contains(h.err.String(), want) {
		t.Fatalf("exit %d\n%s%s", code, out, h.err.String())
	}
	if string(h.configBytes()) != string(before) || len(h.versions()) != 1 {
		t.Fatal("config or history changed")
	}
}
