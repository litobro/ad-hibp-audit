package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/drift"
)

// I1: clearing PrincipalsAllowedToRetrieveManagedPassword removes
// msDS-GroupMSAMembership. To an administrator that is no retrievers:
// drift lists it, plan rewrites it and apply (or drift revert) fixes it.
func TestClearedRetrieversDriftAndRevert(t *testing.T) {
	h := installedRevert(t)
	h.adm.ClearGMSAMembership("gmsa-hibp-aud$")
	// The hourly check (sync identity) cannot tell cleared from unreadable.
	want, _ := h.desired()
	fs, errs := drift.Compare(context.Background(), want, h.adm, nil, false)
	if len(errs) != 1 || errs[0].Row != "gmsa gmsa-hibp-aud$ state" || errs[0].Detail != drift.DetailNotReadable {
		t.Fatalf("hourly: %+v %+v", fs, errs)
	}
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "gmsa gmsa-hibp-aud$ retrievers: expected ") || strings.Contains(out, "could not check") {
		t.Fatalf("drift: exit %d: %s\n%s", code, out, h.err.String())
	}
	code, out = h.driftRevert("", "--yes", "-m", "undo")
	if code != 0 || !strings.Contains(out, "PrincipalsAllowedToRetrieveManagedPassword (none) → ") {
		t.Fatalf("revert: exit %d: %s\n%s", code, out, h.err.String())
	}
	if code, out := h.drift(); code != 0 {
		t.Fatalf("drift after revert: exit %d: %s", code, out)
	}
}

func TestClearedRetrieversPlanAndApply(t *testing.T) {
	h := installedRevert(t)
	h.adm.ClearGMSAMembership("gmsa-hibp-aud$")
	code, out := h.cmdOut(runPlan)
	if code != 0 || !strings.Contains(out, "PrincipalsAllowedToRetrieveManagedPassword (none) → ") {
		t.Fatalf("plan: exit %d: %s\n%s", code, out, h.err.String())
	}
	if code := h.apply("fix retrievers"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	st, err := h.adm.ReadGMSAState(context.Background(), mustGMSA(h, "gmsa-hibp-aud$").GUID)
	if err != nil || len(st.Retrievers) == 0 {
		t.Fatalf("after apply: %+v %v", st, err)
	}
	if code, out := h.drift(); code != 0 {
		t.Fatalf("drift after apply: exit %d: %s", code, out)
	}
}

func mustGMSA(h *harness, sam string) ad.GMSAInfo {
	h.t.Helper()
	g, err := h.adm.FindGMSA(context.Background(), sam)
	if err != nil {
		h.t.Fatal(err)
	}
	return g
}

// I2: drift revert never removes an ACE it cannot parse (here a callback
// deny ACE, type 0x0C) on a managed group: it stays, the plan warns, and
// the revert reports it as one to remove by hand.
func TestDriftRevertKeepsUnparsedGroupACE(t *testing.T) {
	h := installedRevert(t)
	want, _ := h.desired()
	rotate, _ := h.adm.ResolveGUID(context.Background(), want.PSOs[1].AppliesTo[0].GUID)
	raw := ad.ACE{Type: 0x0c, Raw: []byte{0x0c, 0, 0x0c, 0, 1, 2, 3, 4, 5, 6, 7, 8}}
	h.addACE(rotate, raw)
	code, out := h.driftRevert("", "--yes", "-m", "undo")
	if code != 1 || strings.Contains(out, "remove ace group") ||
		!strings.Contains(out, "not reverted: remove the unparsed ACE on ") || !strings.Contains(out, "remove it by hand") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	sd, err := h.adm.ReadSD(context.Background(), rotate)
	if err != nil {
		t.Fatal(err)
	}
	kept := false
	for _, e := range sd.DACL.ACEs {
		if e.Raw != nil && e.Type == 0x0c {
			kept = true
		}
	}
	if !kept {
		t.Fatalf("unparsed ACE removed: %+v", sd.DACL.ACEs)
	}
}

// I3: every managed group is expected to be a global security group (PSOs
// apply only to those), whatever its live groupType when desired.json is
// written.
func TestGroupTypeExpectedGlobalSecurity(t *testing.T) {
	h := installedDrift(t)
	want, _ := h.desired()
	var rot drift.GroupWant
	for _, g := range want.Groups {
		if g.Name == "PSO-Rotate" {
			rot = g
		}
	}
	if rot.Name == "" {
		t.Fatalf("no rotate group in %+v", want.Groups)
	}
	a, err := h.adm.ReadGroupAttrs(context.Background(), rot.GUID)
	if err != nil {
		t.Fatal(err)
	}
	a.GroupType = -2147483644 // domain local security
	h.adm.SetGroupAttrs(rot.GUID, a)

	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "group PSO-Rotate group_type: expected -2147483646, found -2147483644") {
		t.Fatalf("drift: exit %d: %s\n%s", code, out, h.err.String())
	}
	code, out = h.cmdOut(runPlan)
	if code != 0 || !strings.Contains(out, "group PSO-Rotate is not a global security group (PSOs apply only to global security groups)") {
		t.Fatalf("plan: exit %d: %s\n%s", code, out, h.err.String())
	}
	h.editConfig("min_length: 15", "min_length: 16")
	if code := h.apply("second"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	want, _ = h.desired()
	for _, g := range want.Groups {
		if g.GroupType != ad.GroupTypeGlobalSecurity {
			t.Fatalf("desired.json group %s group_type %d", g.Name, g.GroupType)
		}
	}
	if code, out := h.drift(); code != 1 || !strings.Contains(out, "group_type") {
		t.Fatalf("drift after apply: exit %d: %s", code, out)
	}
}
