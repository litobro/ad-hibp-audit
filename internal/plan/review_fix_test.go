package plan

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/drift"
)

// scopeOnlyEnv is installed with an audit scope group the config does not
// manage (adopted into the registry as a group), which carries a
// non-tier-0 owner and an explicit member-write delegation.
func scopeOnlyEnv(t *testing.T) (*env, string) {
	t.Helper()
	e := newEnv(t)
	dn := "CN=Tier0-Ops," + usersCN
	e.ad.AddGroupNamed("Tier0-Ops", usersCN)
	b, _ := os.ReadFile(e.cfgPath)
	os.WriteFile(e.cfgPath, []byte(strings.Replace(string(b), "scope: [PSO-Baseline]", "scope: [PSO-Baseline, Tier0-Ops]", 1)), 0o600)
	e.load(t)
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if objs, _ := e.reg.Registry(); !func() bool {
		for _, o := range objs {
			if o.Kind == KindGroup && o.Name == "Tier0-Ops" {
				return true
			}
		}
		return false
	}() {
		t.Fatal("scope-only group not registered")
	}
	help := e.sidOf(t, "HelpDesk")
	e.addACE(t, dn, ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: ad.AttrMember, SID: help})
	sd, _ := e.ad.ReadSD(context.Background(), dn)
	sd.Owner = help
	e.ad.SetSD(dn, sd)
	return e, dn
}

// C1: an audit-scope-only group is not desired state: neither drift nor
// drift revert (RevertGuards) touches its owner or delegations.
func TestGuardsSkipScopeOnlyGroup(t *testing.T) {
	e, _ := scopeOnlyEnv(t)
	if p := e.buildWith(t, Options{RevertGuards: true}); len(p.Changes) != 0 {
		t.Fatalf("revert plan changes a scope-only group:\n%s", render(p))
	}
	p := e.build(t)
	for _, w := range p.Warnings {
		if strings.Contains(w, "Tier0-Ops") && strings.Contains(w, "drift revert") {
			t.Fatalf("guard warning on a scope-only group: %q", w)
		}
	}
	d := e.desired(t)
	if f, errs := drift.Compare(context.Background(), d, ad.AdminReader(e.ad), nil, true); len(f) != 0 || len(errs) != 0 {
		t.Fatalf("drift on a scope-only group: %+v %+v", f, errs)
	}
}

// I5: an include OU spelled differently in the config than in AD (an
// escaped comma as \2C, a space after a comma) is one revoke target, and
// the ACEs wanted on it are never revoked.
func TestRevokeMatchesTargetsByGUID(t *testing.T) {
	e := newEnv(t)
	adDN := `OU=Staff\, East,` + domainDN
	cfgDN := `OU=Staff\2C East,DC=corp, DC=contoso,DC=com`
	e.ad.AddOU(adDN)
	e.ad.AddUser(ad.User{GUID: userGUID(9), SAM: "carol", DN: "CN=carol," + adDN, Enabled: true})
	b, _ := os.ReadFile(e.cfgPath)
	cfg := strings.Replace(string(b), `include: [ { ou: "OU=Staff,DC=corp,DC=contoso,DC=com" } ]`,
		`include: [ { ou: "OU=Staff,DC=corp,DC=contoso,DC=com" }, { ou: '`+cfgDN+`' } ]`, 1)
	if cfg == string(b) {
		t.Fatal("config not edited")
	}
	os.WriteFile(e.cfgPath, []byte(cfg), 0o600)
	e.load(t)
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatalf("apply: %v", err)
	}
	p := e.build(t)
	if len(p.Changes) != 0 {
		t.Fatalf("plan after apply:\n%s", render(p))
	}
	_, df := e.differ(t)
	g, _ := e.ad.GUIDOf(context.Background(), adDN)
	n := 0
	for _, tg := range df.targets {
		if tg.GUID == g {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("OU is %d revoke targets: %+v", n, df.targets)
	}
}

// I1a/N2: the sync gMSA gets List Contents and Read Control on the Password Settings Container
// (a [DA] grant), tracked by desired state and revoke like other wanted ACEs.
func TestPlanGrantsPSCListContents(t *testing.T) {
	e := newEnv(t)
	psc := ad.PSOContainer(domainDN)
	p := e.build(t)
	c := find(p, "ace", "grant", "Password Settings Container")
	if c == nil || !c.NeedsDA || c.Op.ACE.TargetDN != psc || c.Op.ACE.Mask != 0x20004 || c.Op.ACE.Trustee != syncSAM ||
		c.Op.ACE.ObjectType != (ad.GUID{}) || c.Op.ACE.InheritUsers || !strings.Contains(c.Detail, "(A;;0x20004;;;<"+syncSAM+">)") {
		t.Fatalf("grant %+v\n%s", c, render(p))
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	sync := e.sidOf(t, syncSAM)
	list := ad.ACE{Type: ad.AceAccessAllowed, Mask: 0x20004, SID: sync}
	sd, _ := e.ad.ReadSD(context.Background(), psc)
	if !sd.HasACE(list) {
		t.Fatalf("PSC lacks List Contents: %+v", sd.DACL.ACEs)
	}
	if p := e.build(t); len(p.Changes) != 0 {
		t.Fatalf("plan after apply:\n%s", render(p))
	}
	d := e.desired(t)
	if g, _ := e.ad.GUIDOf(context.Background(), psc); d.PSOContainer != g || g == (ad.GUID{}) {
		t.Fatalf("desired PSOContainer %s, want %s", d.PSOContainer, g)
	}
	if tg := targetNamed(d, "Password Settings Container"); tg == nil || len(tg.ACEs) != 1 || tg.ACEs[0] != list.SDDL() {
		t.Fatalf("desired target %+v", tg)
	}
	// A broader ACE for the sync gMSA there is revoked ([DA]); the wanted
	// one is kept.
	e.addACE(t, psc, ad.ACE{Type: ad.AceAccessAllowed, Mask: ad.RightGenericRead, SID: sync})
	p = e.build(t)
	rv := changesOf(p, "ace", "revoke")
	if len(rv) != 1 || !strings.Contains(rv[0].Target, "Password Settings Container") || !rv[0].NeedsDA || !strings.Contains(rv[0].Detail, "0x20094") {
		t.Fatalf("revokes:\n%s", render(p))
	}
}

// I4: a managed group moved to another OU keeps its objectGUID, and the PSO
// link follows it: no applies_to drift, and plan stays empty.
func TestMovedGroupIsNotAppliesToDrift(t *testing.T) {
	e := installed(t)
	d := e.desired(t)
	other := "OU=Groups," + domainDN
	e.ad.AddOU(other)
	e.ad.MoveGroup("CN=PSO-Rotate,"+usersCN, other)
	if f, errs := drift.Compare(context.Background(), d, ad.AdminReader(e.ad), nil, true); len(f) != 0 || len(errs) != 0 {
		t.Fatalf("drift after a group move: %+v %+v", f, errs)
	}
	if p := e.build(t); len(p.Changes) != 0 {
		t.Fatalf("plan after a group move:\n%s", render(p))
	}
}

// I3: DesiredStateAdmin reports a plan-level refusal as a check error
// instead of failing, and DesiredState still fails.
func TestDesiredStateAdminPlanErrorIsCheckError(t *testing.T) {
	e := installed(t)
	e.ad.AddPSO("Other", ad.PSOSettings{Precedence: 20}) // ties with baseline
	ctx := context.Background()
	if _, err := DesiredState(ctx, e.cfg, e.ad, e.reg, e.host, 1, "x", Options{}); err == nil {
		t.Fatal("DesiredState accepted a precedence tie")
	}
	_, cerrs, err := DesiredStateAdmin(ctx, e.cfg, e.ad, e.reg, e.host, 1, "x", Options{})
	if err != nil || len(cerrs) != 1 || cerrs[0].Row != "plan" || !strings.Contains(cerrs[0].Detail, "precedence") {
		t.Fatalf("err %v, check errors %+v", err, cerrs)
	}
}

// N3: Add-AdhibpAce counts only an explicit exact ACE as already present
// (an inherited copy from a parent include OU must not skip the grant).
func TestPS1AddAceNeedsExplicit(t *testing.T) {
	i := strings.Index(ps1Helpers, "function Add-AdhibpAce")
	j := strings.Index(ps1Helpers[i:], "$dacl.InsertAce")
	body := ps1Helpers[i : i+j]
	if !strings.Contains(body, "if (-not $explicit) { continue }") {
		t.Fatalf("Add-AdhibpAce matches inherited ACEs:\n%s", body)
	}
	if strings.Contains(ps1Helpers, "(explicit or inherited), as adhibp apply does") {
		t.Fatal("comment still says explicit or inherited")
	}
}
