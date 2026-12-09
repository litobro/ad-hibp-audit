package cli

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/plan"
)

// installedScopeOnly is installedRevert with an extra audit scope group
// the config does not manage; it carries a non-tier-0 owner and an explicit
// member-write delegation.
func installedScopeOnly(t *testing.T) (*harness, string) {
	t.Helper()
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	h.adm.AddGroupNamed("Tier0-Ops", "CN=Users,"+testDomainDN)
	raw := string(h.configBytes())
	k := strings.Index(raw, "scope:\n")
	line := raw[k+len("scope:\n"):]
	line = line[:strings.Index(line, "\n")+1] // "<indent>- PSO-Baseline\n"
	h.editConfig("scope:\n"+line, "scope:\n"+line+strings.Replace(line, "PSO-Baseline", "Tier0-Ops", 1))
	h.host.Paths[h.root+`\adhibp.yaml`] = plan.FakePath{}
	if code := h.apply("first install"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	dn := "CN=Tier0-Ops,CN=Users," + testDomainDN
	help := h.adm.AddPrincipal("HelpDesk")
	h.addACE(dn, ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: ad.AttrMember, SID: help})
	sd, _ := h.adm.ReadSD(context.Background(), dn)
	sd.Owner = help
	h.adm.SetSD(dn, sd)
	return h, dn
}

// C1: drift and drift revert leave an audit-scope-only group alone.
func TestDriftRevertLeavesScopeOnlyGroup(t *testing.T) {
	h, dn := installedScopeOnly(t)
	if code, out := h.drift(); code != 0 || !strings.Contains(out, "0 differences") {
		t.Fatalf("drift: exit %d: %s\n%s", code, out, h.err.String())
	}
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 0 || !strings.Contains(out, "nothing to revert") {
		t.Fatalf("revert: exit %d: %s\n%s", code, out, h.err.String())
	}
	sd, _ := h.adm.ReadSD(context.Background(), dn)
	if sd.Owner == ad.FakeDomainSID+"-512" || len(sd.DACL.ACEs) != 1 {
		t.Fatalf("scope-only group changed: owner %s, ACEs %+v", sd.Owner, sd.DACL.ACEs)
	}
}

// C1 safety net: a revert change no finding calls for is refused.
func TestUnmatchedChanges(t *testing.T) {
	findings := []drift.Finding{
		{Kind: "pso", Object: "PSO-Baseline", Attribute: "min_length"},
		{Kind: "group", Object: "PSO-Rotate", Attribute: "owner"},
		{Kind: "group", Object: "PSO-Rotate", Attribute: "guard"},
		{Kind: "ace", Object: "domain head", Attribute: "extra ace"},
		{Kind: "logon-right", Object: "S-1-5-21-9", Attribute: "SeServiceLogonRight"},
	}
	changes := []plan.Change{
		{Kind: "pso", Action: "update", Target: "PSO-Baseline"},
		{Kind: "owner", Action: "set", Target: "group PSO-Rotate"},
		{Kind: "ace", Action: "remove", Target: "group PSO-Rotate"},
		{Kind: "ace", Action: "revoke", Target: "domain head"},
		{Kind: "logon-right", Action: "grant", Target: "gmsa-hibp-sync$"},
		{Kind: "ace", Action: "forget", Target: "read PSO on CN=x for y"},
		// Unmatched: a scope-only group, a PSO with nothing drifted.
		{Kind: "owner", Action: "set", Target: "group Tier0-Ops"},
		{Kind: "pso", Action: "update", Target: "PSO-Rotate"},
	}
	alias := func(c plan.Change) []string {
		if c.Kind == "logon-right" {
			return []string{"S-1-5-21-9"}
		}
		return nil
	}
	got := unmatchedChanges(&plan.Plan{Changes: changes}, findings, alias)
	if len(got) != 2 || got[0].Target != "group Tier0-Ops" || got[1].Target != "PSO-Rotate" {
		t.Fatalf("unmatched %+v", got)
	}
}

// C1 safety net, end to end: a revert plan change with no finding (a
// service description, which drift does not compare) refuses the revert.
func TestDriftRevertRefusesUnmatchedChange(t *testing.T) {
	h, p := driftedPSO(t)
	for name, s := range h.host.Services {
		s.Description = "edited by hand"
		h.host.Services[name] = s
		break
	}
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 1 || !strings.Contains(h.err.String(), "match no difference drift reports") ||
		!strings.Contains(h.err.String(), "update service ") || !strings.Contains(h.err.String(), "nothing applied") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if got := h.psoByGUID(p.GUID).Settings.MinLength; got != 12 {
		t.Fatalf("refused revert changed min_length to %d", got)
	}
	if len(h.versions()) != 1 {
		t.Fatal("refused revert recorded a version")
	}
}

// I3: a managed PSO deleted by hand is an exists difference, not an abort.
func TestDriftDeletedPSO(t *testing.T) {
	h := installedDrift(t)
	p := h.firstPSO()
	h.adm.RemovePSO(p.GUID)
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "pso "+p.Name+" exists: expected present, found missing") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
}

// I3: a managed group renamed by hand is a name difference on the old name.
func TestDriftRenamedGroup(t *testing.T) {
	h := installedDrift(t)
	h.adm.RenameGroup("CN=PSO-Rotate,CN=Users,"+testDomainDN, "PSO-Rotate-Old")
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "group PSO-Rotate name: expected PSO-Rotate, found PSO-Rotate-Old") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
}

// I3: drift that cannot run (no connection) exits 4, not 1.
func TestDriftConnectFailureExit4(t *testing.T) {
	h := installedDrift(t)
	h.e.openAdmin = func(context.Context, string, string) (ad.Admin, error) {
		return nil, errors.New("no DC answered")
	}
	code, out := h.drift()
	if code != 4 || !strings.Contains(h.err.String(), "no DC answered") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
}

// I3 / minor (a): a plan-level refusal that leaves nothing to compare is
// "not compared: <reason>" and exit 4, never "0 differences".
func TestDriftPlanErrorNotCompared(t *testing.T) {
	h := installedDrift(t)
	h.adm.AddPSO("Other", ad.PSOSettings{Precedence: 20})
	code, out := h.drift()
	if code != 4 || !strings.Contains(out, "not compared: plan: ") || strings.Contains(out, "differences") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
}

// Minor: a declined drift adopt never writes adhibp.yaml or its .bak.
func TestDriftAdoptDeclinedWritesNothing(t *testing.T) {
	h := installedRevert(t)
	p := h.setBase(func(s *ad.PSOSettings) { s.MinLength = 12 })
	before := h.configBytes()
	st, _ := os.Stat(h.paths().Config())
	code, out := h.driftAdopt("n\n", "-m", "x", p.Name, "min_length")
	if code != 1 || !strings.Contains(out, "[y/N]") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if _, err := os.Stat(h.paths().Config() + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("adhibp.yaml.bak written on decline: %v", err)
	}
	st2, _ := os.Stat(h.paths().Config())
	if string(h.configBytes()) != string(before) || !st2.ModTime().Equal(st.ModTime()) {
		t.Fatal("adhibp.yaml written on decline")
	}
}

// Review item: with the baseline PSO missing, adopting the rotate PSO's
// precedence never writes policies.baseline; adopt refuses outright.
func TestDriftAdoptRefusesWithMissingPSO(t *testing.T) {
	h := installedRevert(t)
	base := h.basePSO()
	var rot ad.PSOInfo
	ps, _ := h.adm.ListPSOs(context.Background())
	for _, p := range ps {
		if p.GUID != base.GUID {
			rot = p
		}
	}
	rot.Settings.Precedence = 7
	h.adm.SetPSO(rot.GUID, rot)
	h.adm.RemovePSO(base.GUID)
	before := h.configBytes()
	code, out := h.driftAdopt("", "--yes", "-m", "x", rot.Name, "precedence")
	if code != 1 || !strings.Contains(h.err.String(), "a managed PSO is missing") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if string(h.configBytes()) != string(before) || len(h.versions()) != 1 {
		t.Fatal("adopt wrote the config or recorded a version")
	}
	if _, err := os.Stat(h.paths().Config() + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".bak written: %v", err)
	}
}

// Review item: pickAdopt takes the role from the desired state, not the
// PSO's position: a rotate PSO listed first is still the rotate policy.
func TestPickAdoptUsesRole(t *testing.T) {
	want := drift.Desired{PSOs: []drift.PSOWant{{Role: "rotate", Name: "PSO-Rotate"}}}
	f := []drift.Finding{{Kind: "pso", Object: "PSO-Rotate", Attribute: "precedence", Adoptable: true}}
	items, _, err := pickAdopt([]string{"PSO-Rotate", "precedence"}, f, want)
	if err != nil || len(items) != 1 || items[0].path != "domains[0].policies.rotate.precedence" || items[0].inherited {
		t.Fatalf("items %+v err %v", items, err)
	}
}

// N1: revert restores a managed object deleted by hand, and drift is clean
// afterwards.
func TestDriftRevertRestoresDeleted(t *testing.T) {
	for _, c := range []struct {
		name string
		del  func(h *harness)
	}{
		{"pso", func(h *harness) { h.adm.RemovePSO(h.basePSO().GUID) }},
		{"group", func(h *harness) { h.adm.RemoveGroup("CN=PSO-Rotate,CN=Users," + testDomainDN) }},
		{"gmsa", func(h *harness) { h.adm.RemoveGMSA("gmsa-hibp-aud$") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := installedRevert(t)
			c.del(h)
			if code, out := h.drift(); code != 1 || !strings.Contains(out, " exists: expected present, found missing") {
				t.Fatalf("drift before: exit %d: %s\n%s", code, out, h.err.String())
			}
			code, out := h.driftRevert("", "--yes", "-m", "restore")
			if code != 0 {
				t.Fatalf("revert: exit %d: %s\n%s", code, out, h.err.String())
			}
			if code, out := h.drift(); code != 0 {
				t.Fatalf("drift after: exit %d: %s\n%s", code, out, h.err.String())
			}
		})
	}
}

// N1: a PSO adopted under a name other than its group's (registry name
// Legacy-Rotate, group PSO-Rotate), deleted by hand, is restored by revert:
// the create is matched to the finding through the role's group.
func TestDriftRevertRestoresAdoptedNamePSO(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	gdn := "CN=PSO-Rotate,CN=Users," + testDomainDN
	h.adm.AddGroupNamed("PSO-Rotate", "CN=Users,"+testDomainDN)
	legacy := h.adm.AddPSO("Legacy-Rotate", ad.PSOSettings{Precedence: 10}, gdn)
	h.host.Paths[h.root+`\adhibp.yaml`] = plan.FakePath{}
	if code := h.apply("first install"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if code, out := h.drift(); code != 0 {
		t.Fatalf("drift after install: exit %d: %s", code, out)
	}
	h.adm.RemovePSO(legacy)
	if code, out := h.drift(); code != 1 || !strings.Contains(out, "pso Legacy-Rotate exists") {
		t.Fatalf("drift: exit %d: %s\n%s", code, out, h.err.String())
	}
	code, out := h.driftRevert("", "--yes", "-m", "restore")
	if code != 0 || !strings.Contains(out, "create pso PSO-Rotate") {
		t.Fatalf("revert: exit %d: %s\n%s", code, out, h.err.String())
	}
	if code, out := h.drift(); code != 0 {
		t.Fatalf("drift after revert: exit %d: %s\n%s", code, out, h.err.String())
	}
}
