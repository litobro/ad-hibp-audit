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
