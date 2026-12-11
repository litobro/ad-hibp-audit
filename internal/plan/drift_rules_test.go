package plan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// unexpirePassword is the Unexpire-Password extended right core granted on
// the domain head before Reset Password replaced it.
var unexpirePassword = ad.MustGUID("ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501")

const (
	syncSAM  = "gmsa-hibp-sync$"
	auditSAM = "gmsa-hibp-aud$"
)

// installed returns an environment after a full apply, with an empty plan.
func installed(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if p := e.build(t); len(p.Changes) != 0 {
		t.Fatalf("plan after first apply not empty: %+v", p.Changes)
	}
	return e
}

func (e *env) sidOf(t *testing.T, sam string) string {
	t.Helper()
	s, err := e.ad.SIDOf(context.Background(), sam)
	if err != nil {
		t.Fatalf("SID of %s: %v", sam, err)
	}
	return s
}

// addACE appends an explicit ACE to dn's DACL behind apply's back.
func (e *env) addACE(t *testing.T, dn string, a ad.ACE) {
	t.Helper()
	sd, err := e.ad.ReadSD(context.Background(), dn)
	if err != nil {
		t.Fatal(err)
	}
	sd.DACL.ACEs = append(sd.DACL.ACEs, a)
	e.ad.SetSD(dn, sd)
}

func (e *env) buildWith(t *testing.T, o Options) *Plan {
	t.Helper()
	p, err := BuildWith(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host, o)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return p
}

func changesOf(p *Plan, kind, action string) []Change {
	var out []Change
	for _, c := range p.Changes {
		if c.Kind == kind && c.Action == action {
			out = append(out, c)
		}
	}
	return out
}

func render(p *Plan) string {
	var b bytes.Buffer
	p.Render(&b)
	return b.String()
}

func unexpireACE(sid string) ad.ACE {
	return ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: unexpirePassword, SID: sid}
}

func TestPlanGrantsPSORead(t *testing.T) {
	e := newEnv(t)
	p := e.build(t)
	for _, name := range []string{"PSO-Baseline", "PSO-Rotate"} {
		c := find(p, "ace", "grant", "PSO "+name)
		if c == nil {
			t.Fatalf("no read grant on PSO %s:\n%s", name, render(p))
		}
		a := c.Op.ACE
		if a.Trustee != syncSAM || a.Right != "read PSO" || a.Mask != ad.RightGenericRead || a.ObjectType != (ad.GUID{}) || a.InheritUsers ||
			a.TargetDN != "CN="+name+","+ad.PSOContainer(domainDN) || c.NeedsDA {
			t.Fatalf("read grant %+v %+v", c, a)
		}
		if !strings.Contains(c.Detail, "(A;;0x20094;;;<"+syncSAM+">)") {
			t.Fatalf("detail %q", c.Detail)
		}
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	sync := e.sidOf(t, syncSAM)
	sd, _ := e.ad.ReadSD(context.Background(), "CN=PSO-Rotate,"+ad.PSOContainer(domainDN))
	if !sd.HasACE(ad.ACE{Type: ad.AceAccessAllowed, Mask: ad.RightGenericRead, SID: sync}) {
		t.Fatalf("PSO lacks the read ACE: %+v", sd.DACL.ACEs)
	}
	if p := e.build(t); len(p.Changes) != 0 {
		t.Fatalf("plan after apply: %s", render(p))
	}
	objs, _ := e.reg.Registry()
	var regd bool
	for _, o := range objs {
		regd = regd || (o.Kind == KindACE && o.Name == "read PSO on CN=PSO-Rotate,"+ad.PSOContainer(domainDN)+" for "+syncSAM)
	}
	if !regd {
		t.Fatalf("read grant not registered: %+v", objs)
	}
}

func TestPlanRevokesUnwantedGMSAACE(t *testing.T) {
	e := installed(t)
	aud := e.sidOf(t, auditSAM)
	e.addACE(t, domainDN, unexpireACE(aud))
	p := e.build(t)
	rv := changesOf(p, "ace", "revoke")
	if len(rv) != 1 {
		t.Fatalf("want one revoke, got:\n%s", render(p))
	}
	c := rv[0]
	if c.Target != "domain head" || !c.NeedsDA || c.Op.Type != opRevokeACE || c.Op.DN != domainDN {
		t.Fatalf("revoke %+v", c)
	}
	if want := unexpireACE(aud).SDDL(); !strings.Contains(c.Detail, want) || !strings.Contains(c.Detail, auditSAM) {
		t.Fatalf("detail %q lacks the SDDL or the trustee", c.Detail)
	}
	if !strings.Contains(render(p), "revoke ace domain head [DA]") {
		t.Fatalf("render:\n%s", render(p))
	}
	// The replication grants are wanted and stay.
	if len(p.Changes) != 1 {
		t.Fatalf("other changes:\n%s", render(p))
	}
}

func TestApplyRevokeRegistersRemoval(t *testing.T) {
	e := installed(t)
	aud := e.sidOf(t, auditSAM)
	e.addACE(t, domainDN, unexpireACE(aud))
	head, _ := e.ad.GUIDOf(context.Background(), domainDN)
	row := "Unexpire-Password on " + domainDN + " for " + auditSAM
	e.reg.Register(KindACE, row, head, false)
	p := e.build(t)
	if len(changesOf(p, "ace", "revoke")) != 1 {
		t.Fatalf("plan:\n%s", render(p))
	}
	if err := e.apply(t, p); err != nil {
		t.Fatalf("apply: %v", err)
	}
	sd, _ := e.ad.ReadSD(context.Background(), domainDN)
	if sd.HasACE(unexpireACE(aud)) {
		t.Fatal("ACE still present")
	}
	for _, r := range []ad.GUID{ad.RightReplGetChanges, ad.RightReplGetChangesAll} {
		if !sd.HasACE(ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent, ObjectType: r, SID: aud}) {
			t.Fatalf("wanted ACE %s removed", r)
		}
	}
	objs, _ := e.reg.Registry()
	for _, o := range objs {
		if o.Kind == KindACE && o.Name == row {
			t.Fatal("registry row of the revoked ACE kept")
		}
	}
	if p := e.build(t); len(p.Changes) != 0 {
		t.Fatalf("plan after revoke:\n%s", render(p))
	}
}

func TestApplyRevokeRefusesWhenACEChanged(t *testing.T) {
	e := installed(t)
	aud := e.sidOf(t, auditSAM)
	e.addACE(t, domainDN, unexpireACE(aud))
	p := e.build(t)
	// The ACE is removed by hand between plan and apply.
	sd, _ := e.ad.ReadSD(context.Background(), domainDN)
	sd.DACL.ACEs = slices.DeleteFunc(sd.DACL.ACEs, func(a ad.ACE) bool { return a.ObjectType == unexpirePassword })
	e.ad.SetSD(domainDN, sd)
	if err := e.apply(t, p); !errors.Is(err, ErrStalePlan) {
		t.Fatalf("err = %v, want ErrStalePlan", err)
	}
}

func TestPlanFingerprintCoversRevokeTargets(t *testing.T) {
	e := installed(t)
	p := e.build(t)
	// An include OU is not in the registry by whenChanged alone: a hand edit
	// to its DACL must still make the plan stale.
	help := e.sidOf(t, "HelpDesk")
	e.addACE(t, staffOU, unexpireACE(help))
	if err := e.apply(t, p); !errors.Is(err, ErrStalePlan) {
		t.Fatalf("err = %v, want ErrStalePlan", err)
	}
}

func TestPlanRevokeOnRemovedIncludeOU(t *testing.T) {
	e := installed(t)
	people := "OU=People," + domainDN
	e.ad.AddOU(people)
	e.ad.AddOU("OU=Service Accounts," + people)
	b, _ := os.ReadFile(e.cfgPath)
	os.WriteFile(e.cfgPath, []byte(strings.ReplaceAll(string(b), "OU=Staff,", "OU=People,")), 0o600)
	e.load(t)
	// Forget the OU row so only the KindACE names lead plan to the old OU.
	m := e.reg.(*memReg)
	m.objs = slices.DeleteFunc(m.objs, func(o state.Object) bool { return o.Kind == KindOU })
	p := e.build(t)
	var onStaff []Change
	for _, c := range changesOf(p, "ace", "revoke") {
		if c.Op.DN == staffOU {
			onStaff = append(onStaff, c)
		}
	}
	if len(onStaff) != 2 {
		t.Fatalf("want the pwdLastSet and Reset Password ACEs revoked on %s:\n%s", staffOU, render(p))
	}
	var pwd bool
	for _, c := range onStaff {
		pwd = pwd || (c.Op.Entry.ObjectType == ad.AttrPwdLastSet && c.Op.Name == "write pwdLastSet on descendant users on "+staffOU+" for "+auditSAM)
		if c.NeedsDA {
			t.Errorf("OU revoke marked DA: %+v", c)
		}
	}
	if !pwd {
		t.Fatalf("pwdLastSet revoke missing or without its registry row: %+v", onStaff)
	}
	g := index(p, func(c Change) bool { return c.Action == "grant" && c.Target == people })
	r := index(p, func(c Change) bool { return c.Action == "revoke" && c.Op.DN == staffOU })
	if g < 0 || r < 0 || g > r {
		t.Fatalf("new include OU not granted before the old one is revoked (grant %d, revoke %d):\n%s", g, r, render(p))
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	if p := e.build(t); len(p.Changes) != 0 {
		t.Fatalf("plan after apply:\n%s", render(p))
	}
}

func TestPlanForgetsACERowOfDeletedObject(t *testing.T) {
	e := installed(t)
	gone := "OU=Gone," + domainDN
	g := e.ad.AddOU(gone)
	row := "write pwdLastSet on descendant users on " + gone + " for " + auditSAM
	e.reg.Register(KindACE, row, g, false)
	e.ad.RemoveOU(gone)
	p := e.build(t)
	c := find(p, "ace", "forget", row)
	if c == nil || len(p.Changes) != 1 || c.NeedsDA || c.Op.Type != opForgetACE {
		t.Fatalf("plan:\n%s", render(p))
	}
	for _, w := range p.Warnings {
		if strings.Contains(w, gone) {
			t.Errorf("warned instead of forgetting: %s", w)
		}
	}
	calls := len(e.ad.AdminCalls)
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	if len(e.ad.AdminCalls) != calls {
		t.Fatalf("forget wrote to the directory: %v", e.ad.AdminCalls[calls:])
	}
	objs, _ := e.reg.Registry()
	for _, o := range objs {
		if o.Name == row {
			t.Fatal("row kept")
		}
	}
	if p := e.build(t); len(p.Changes) != 0 || len(p.Warnings) != 2 { // the missing config file and the legacy Application log notice
		t.Fatalf("plan after forget:\n%s", render(p))
	}
}

func TestPlanRevokeOnMovedOU(t *testing.T) {
	e := installed(t)
	moved := "OU=Archive," + domainDN
	g := e.ad.AddOU(moved)
	aud := e.sidOf(t, auditSAM)
	pwd := ad.ACE{Type: ad.AceAccessAllowedObject, Flags: ad.AceContainerInherit | ad.AceInheritOnly, Mask: ad.RightDSWriteProperty,
		ObjectFlags: ad.AceObjectTypePresent | ad.AceInheritedObjectTypePresent, ObjectType: ad.AttrPwdLastSet,
		InheritedObjectType: ad.ClassUser, SID: aud}
	e.addACE(t, moved, pwd)
	// The row names the OU's old DN; its objectGUID still finds it.
	row := "write pwdLastSet on descendant users on OU=Former,DC=corp,DC=contoso,DC=com for " + auditSAM
	e.reg.Register(KindACE, row, g, false)
	p := e.build(t)
	rv := changesOf(p, "ace", "revoke")
	if len(rv) != 1 || rv[0].Op.DN != moved || rv[0].Op.Name != row {
		t.Fatalf("plan:\n%s", render(p))
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	if p := e.build(t); len(p.Changes) != 0 {
		t.Fatalf("plan after apply:\n%s", render(p))
	}
}

func index(p *Plan, pred func(Change) bool) int {
	for i, c := range p.Changes {
		if pred(c) {
			return i
		}
	}
	return -1
}

func TestGrantsRunBeforeRevokes(t *testing.T) {
	e := installed(t)
	aud := e.sidOf(t, auditSAM)
	exact := ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: ad.RightReplGetChanges, SID: aud}
	broader := exact
	broader.Mask |= ad.RightDSReadProperty
	sd, _ := e.ad.ReadSD(context.Background(), domainDN)
	for i, a := range sd.DACL.ACEs {
		if a.Equal(exact) {
			sd.DACL.ACEs[i] = broader
		}
	}
	e.ad.SetSD(domainDN, sd)
	p := e.build(t)
	g := index(p, func(c Change) bool {
		return c.Action == "grant" && c.Target == "domain head" && c.Op.ACE.Right == "DS-Replication-Get-Changes"
	})
	r := index(p, func(c Change) bool { return c.Action == "revoke" && c.Target == "domain head" })
	if g < 0 || r < 0 || g > r || len(p.Changes) != 2 {
		t.Fatalf("grant %d, revoke %d:\n%s", g, r, render(p))
	}
	// The script runs the revoke first: ObjectSecurity would merge the
	// exact ACE into the broader one (see ps1RevokeFirstNote).
	var ps bytes.Buffer
	if err := EmitPS1(p, &ps); err != nil {
		t.Fatal(err)
	}
	script := ps.String()
	ri := strings.Index(script, fmt.Sprintf("# --- %d. revoke ace domain head [DA]", r+1))
	gi := strings.Index(script, fmt.Sprintf("# --- %d. grant ace domain head [DA]", g+1))
	ni := strings.Index(script, "# Revoke before grant.")
	if ri < 0 || gi < 0 || ni < 0 || !(ni < ri && ri < gi) || !strings.Contains(script[ri:gi], "Remove-AdhibpAce") ||
		!strings.Contains(script, "$ErrorActionPreference = 'Stop'") {
		t.Fatalf("note %d, revoke %d, grant %d in script:\n%s", ni, ri, gi, script)
	}
	if strings.Count(script, "Remove-AdhibpAce -Path") != 1 || strings.Count(script, "# --- ") != len(p.Changes) {
		t.Fatal("a change is missing or repeated in the script")
	}
	// An apply interrupted after the grant leaves the right held.
	x := &executor{ctx: context.Background(), d: e.ad, reg: e.reg, host: e.host, syncSAM: syncSAM, auditSAM: auditSAM, now: time.Now}
	if err := x.run(p.Changes[g]); err != nil {
		t.Fatal(err)
	}
	if sd, _ := e.ad.ReadSD(context.Background(), domainDN); !hasExact(sd, exact) {
		t.Fatal("exact ACE missing after the grant")
	}
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatal(err)
	}
	sd, _ = e.ad.ReadSD(context.Background(), domainDN)
	if !hasExact(sd, exact) || sd.HasACE(broader) {
		t.Fatalf("after apply: %+v", sd.DACL.ACEs)
	}
	if p := e.build(t); len(p.Changes) != 0 {
		t.Fatalf("plan after apply:\n%s", render(p))
	}
}

func TestPlanDenyForGMSA(t *testing.T) {
	e := installed(t)
	aud := e.sidOf(t, auditSAM)
	deny := ad.ACE{Type: ad.AceAccessDeniedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: ad.RightReplGetChangesAll, SID: aud}
	e.addACE(t, domainDN, deny)
	p := e.build(t)
	if len(p.Changes) != 0 {
		t.Fatalf("a normal plan changed a deny:\n%s", render(p))
	}
	want := "domain head: explicit deny for " + auditSAM + " (" + deny.SDDL() + "); adhibp drift revert removes it"
	if !slices.Contains(p.Warnings, want) {
		t.Fatalf("warnings %q lack %q", p.Warnings, want)
	}
	o := Options{RevertGuards: true}
	p = e.buildWith(t, o)
	c := find(p, "ace", "remove", "domain head")
	if c == nil || len(p.Changes) != 1 || !c.NeedsDA || c.Op.Type != opRemoveACE || !c.Op.Entry.Equal(deny) {
		t.Fatalf("plan:\n%s", render(p))
	}
	if err := ApplyWith(context.Background(), p, e.cfg, e.hash, e.ad, e.reg, e.host, o); err != nil {
		t.Fatal(err)
	}
	if sd, _ := e.ad.ReadSD(context.Background(), domainDN); slices.ContainsFunc(sd.DACL.ACEs, deny.Equal) {
		t.Fatal("deny kept")
	}
	if p := e.buildWith(t, o); len(p.Changes) != 0 {
		t.Fatalf("plan after apply:\n%s", render(p))
	}
}

func TestPlanNeverRevokesOtherTrustee(t *testing.T) {
	e := installed(t)
	help := e.sidOf(t, "HelpDesk")
	e.addACE(t, domainDN, unexpireACE(help))
	e.addACE(t, staffOU, ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: ad.AttrPwdLastSet, SID: help})
	// An inherited adhibp ACE is removed at its source, never on the child.
	aud := e.sidOf(t, auditSAM)
	inh := unexpireACE(aud)
	inh.Flags = ad.AceInherited
	e.addACE(t, staffOU, inh)
	// An ACE this package cannot decode cannot be attributed: never revoked.
	e.addACE(t, staffOU, ad.ACE{Type: 0x0B, Raw: []byte{0x0B, 0, 8, 0, 0, 0, 0, 0}})
	p := e.build(t)
	if rv := changesOf(p, "ace", "revoke"); len(rv) != 0 {
		t.Fatalf("revoked: %+v", rv)
	}
}

func TestPlanEnablesDisabledGMSA(t *testing.T) {
	e := installed(t)
	info, _ := e.ad.FindGMSA(context.Background(), syncSAM)
	if err := e.ad.SetEnabled(context.Background(), info.DN, false); err != nil {
		t.Fatal(err)
	}
	p := e.build(t)
	c := find(p, "gmsa", "enable", syncSAM)
	if c == nil || len(p.Changes) != 1 || c.Op.Type != opGMSAEnable || c.Op.DN != info.DN {
		t.Fatalf("plan:\n%s", render(p))
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	st, _ := e.ad.ReadGMSAState(context.Background(), info.GUID)
	if !st.Enabled {
		t.Fatal("still disabled")
	}
	if p := e.build(t); len(p.Changes) != 0 {
		t.Fatalf("plan after apply:\n%s", render(p))
	}
}

func TestPlanClearsGMSASPN(t *testing.T) {
	e := installed(t)
	ctx := context.Background()
	info, _ := e.ad.FindGMSA(ctx, auditSAM)
	st, _ := e.ad.ReadGMSAState(ctx, info.GUID)
	st.SPNs = []string{"HTTP/pwaudit01.corp.contoso.com"}
	e.ad.SetGMSAState(info.GUID, st)
	p := e.build(t)
	c := find(p, "spn", "clear", auditSAM)
	if c == nil || len(p.Changes) != 1 || c.Op.Type != opClearSPN || !strings.Contains(c.Detail, "HTTP/pwaudit01.corp.contoso.com") {
		t.Fatalf("plan:\n%s", render(p))
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.ad.ReadGMSAState(ctx, info.GUID); len(st.SPNs) != 0 {
		t.Fatalf("SPNs %v", st.SPNs)
	}
	if p := e.build(t); len(p.Changes) != 0 {
		t.Fatalf("plan after apply:\n%s", render(p))
	}
}

func TestPlanRewritesInexactRetrievers(t *testing.T) {
	e := installed(t)
	e.ad.SetGMSAInexact(syncSAM)
	p := e.build(t)
	if c := find(p, "gmsa", "update", syncSAM); c == nil || c.Op.Type != opGMSARetrievers {
		t.Fatalf("plan:\n%s", render(p))
	}
}

// guarded sets up a managed group with a non-tier-0 owner and an explicit
// member-write delegation.
func guarded(t *testing.T) (e *env, help string, guard ad.ACE) {
	e = installed(t)
	help = e.sidOf(t, "HelpDesk")
	dn := "CN=PSO-Rotate," + usersCN
	guard = ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent,
		ObjectType: ad.AttrMember, SID: help}
	e.addACE(t, dn, guard)
	// An inherited delegation is never a guard finding.
	inh := ad.ACE{Type: ad.AceAccessAllowed, Flags: ad.AceInherited, Mask: ad.RightWriteDAC, SID: help}
	e.addACE(t, dn, inh)
	sd, _ := e.ad.ReadSD(context.Background(), dn)
	sd.Owner = help
	e.ad.SetSD(dn, sd)
	return e, help, guard
}

func TestPlanGuardIsWarningByDefault(t *testing.T) {
	e, help, _ := guarded(t)
	p := e.build(t)
	if len(p.Changes) != 0 {
		t.Fatalf("a normal plan changed guards:\n%s", render(p))
	}
	want := "group PSO-Rotate: " + help + " can write member (explicit ACE, not tier 0); adhibp drift revert removes it"
	if !slices.Contains(p.Warnings, want) {
		t.Fatalf("warnings %q lack %q", p.Warnings, want)
	}
	var owner, inherited bool
	for _, w := range p.Warnings {
		owner = owner || (strings.Contains(w, "group PSO-Rotate: owner "+help) && strings.Contains(w, "drift revert"))
		inherited = inherited || strings.Contains(w, "WriteDACL")
	}
	if !owner || inherited {
		t.Fatalf("owner warning %t, inherited ACE warned %t: %q", owner, inherited, p.Warnings)
	}
}

func TestPlanRevertGuardsRemovesGuardAndOwner(t *testing.T) {
	e, help, guard := guarded(t)
	ctx := context.Background()
	o := Options{RevertGuards: true}
	p := e.buildWith(t, o)
	if !p.RevertGuards {
		t.Fatal("plan does not record revert-guards")
	}
	own := find(p, "owner", "set", "group PSO-Rotate")
	rm := find(p, "ace", "remove", "group PSO-Rotate")
	if own == nil || rm == nil || len(p.Changes) != 2 || !own.NeedsDA {
		t.Fatalf("plan:\n%s", render(p))
	}
	if own.Op.SID != "S-1-5-21-1000-2000-3000-512" || !strings.Contains(rm.Detail, guard.SDDL()) {
		t.Fatalf("owner %+v remove %+v", own.Op, rm)
	}
	// apply must be given the same option.
	if err := e.apply(t, p); !errors.Is(err, ErrStalePlan) {
		t.Fatalf("apply without revert-guards: %v", err)
	}
	if err := ApplyWith(ctx, p, e.cfg, e.hash, e.ad, e.reg, e.host, o); err != nil {
		t.Fatalf("apply: %v", err)
	}
	sd, _ := e.ad.ReadSD(ctx, "CN=PSO-Rotate,"+usersCN)
	if sd.Owner != "S-1-5-21-1000-2000-3000-512" || sd.HasACE(guard) {
		t.Fatalf("after revert: owner %s, guard present %t", sd.Owner, sd.HasACE(guard))
	}
	_ = help
	if p := e.buildWith(t, o); len(p.Changes) != 0 {
		t.Fatalf("plan after revert:\n%s", render(p))
	}
}

func TestEmitPS1NewOps(t *testing.T) {
	e, _, _ := guarded(t)
	aud := e.sidOf(t, auditSAM)
	e.addACE(t, domainDN, unexpireACE(aud))
	info, _ := e.ad.FindGMSA(context.Background(), syncSAM)
	e.ad.SetEnabled(context.Background(), info.DN, false)
	st, _ := e.ad.ReadGMSAState(context.Background(), info.GUID)
	st.SPNs = []string{"HTTP/x"}
	e.ad.SetGMSAState(info.GUID, st)
	p := e.buildWith(t, Options{RevertGuards: true})
	var b bytes.Buffer
	if err := EmitPS1(p, &b); err != nil {
		t.Fatalf("EmitPS1: %v", err)
	}
	for _, s := range []string{"Remove-AdhibpAce", "Enable-ADAccount", "servicePrincipalName", "Set-AdhibpOwner"} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("script lacks %s", s)
		}
	}
	if pwsh, err := exec.LookPath("pwsh"); err == nil {
		f := filepath.Join(t.TempDir(), "revert.ps1")
		os.WriteFile(f, b.Bytes(), 0o600)
		cmd := `$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('` + f + `', [ref]$null, [ref]$e); if ($e) { $e | ForEach-Object { $_.ToString() }; exit 1 }`
		if out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", cmd).CombinedOutput(); err != nil {
			t.Fatalf("parse errors: %v\n%s", err, out)
		}
	}
	// The PSO read grant renders too.
	var s bytes.Buffer
	if err := EmitPS1(newEnv(t).build(t), &s); err != nil || !strings.Contains(s.String(), "-Mask 131220 ") {
		t.Fatalf("scratch script: %v", err)
	}
}

func TestParseACEName(t *testing.T) {
	for _, c := range []struct{ in, right, target, trustee string }{
		{"reset password on descendant users on OU=Staff,DC=corp,DC=contoso,DC=com for gmsa-hibp-aud$",
			"reset password on descendant users", "OU=Staff,DC=corp,DC=contoso,DC=com", "gmsa-hibp-aud$"},
		{"write member on CN=Hands on Lab\\, East,OU=Groups,DC=corp,DC=contoso,DC=com for gmsa-hibp-sync$",
			"write member", "CN=Hands on Lab\\, East,OU=Groups,DC=corp,DC=contoso,DC=com", "gmsa-hibp-sync$"},
		{"Unexpire-Password on DC=corp,DC=contoso,DC=com for gmsa-hibp-aud$", "Unexpire-Password", "DC=corp,DC=contoso,DC=com", "gmsa-hibp-aud$"},
	} {
		r, tg, tr, ok := parseACEName(c.in)
		if !ok || r != c.right || tg != c.target || tr != c.trustee {
			t.Errorf("parseACEName(%q) = %q, %q, %q, %t", c.in, r, tg, tr, ok)
		}
	}
	for _, bad := range []string{"no target here", "write member on for x", "read on nothing for x"} {
		if _, _, _, ok := parseACEName(bad); ok {
			t.Errorf("parseACEName(%q) ok", bad)
		}
	}
	// Every right WantedACEs grants is in the catalog under its own name.
	e := newEnv(t)
	_, m, err := build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range WantedACEs(m) {
		if c, ok := rightCatalog[a.Right]; !ok || c.Mask != a.Mask || c.ObjectType != a.ObjectType || c.InheritUsers != a.InheritUsers {
			t.Errorf("right %q not in the catalog as granted", a.Right)
		}
	}
}

func TestApplyRegistryUnregister(t *testing.T) {
	h := NewFakeHost()
	root := realRoot(t, h)
	h.Paths[adminDir(root)] = FakePath{Dir: true, SDDL: adminSDDL}
	r, _ := NewApplyRegistry(applyDBPath(root), h)
	g := ad.GUID{1}
	if err := r.Register(KindACE, "a on DC=x for s$", g, false); err != nil {
		t.Fatal(err)
	}
	h.Paths[applyDBPath(root)] = FakePath{SDDL: "O:S-1-5-32-544D:"}
	if err := r.Register(KindACE, "b on DC=x for s$", g, false); err != nil {
		t.Fatal(err)
	}
	if err := r.Unregister(KindACE, "a on DC=x for s$"); err != nil {
		t.Fatal(err)
	}
	if err := r.Unregister(KindACE, "never recorded"); err != nil {
		t.Fatal(err)
	}
	objs, err := r.Registry()
	if err != nil || len(objs) != 1 || objs[0].Name != "b on DC=x for s$" {
		t.Fatalf("registry %+v %v", objs, err)
	}
}

// An explicit ACE on a managed group that cannot be parsed (a callback deny,
// type 0x0C) is a warning, never a remove ace change, even with
// RevertGuards.
func TestPlanRevertGuardsKeepsUnparsedACE(t *testing.T) {
	e := installed(t)
	e.addACE(t, "CN=PSO-Rotate,"+usersCN, ad.ACE{Type: 0x0C, Raw: []byte{0x0C, 0, 0x0C, 0, 1, 2, 3, 4, 5, 6, 7, 8}})
	for _, o := range []Options{{}, {RevertGuards: true}} {
		p := e.buildWith(t, o)
		if len(p.Changes) != 0 {
			t.Fatalf("%+v: plan:\n%s", o, render(p))
		}
		ok := false
		for _, w := range p.Warnings {
			ok = ok || (strings.HasPrefix(w, "group PSO-Rotate: explicit ACE adhibp cannot parse (unparsed ACE type 0x0c") &&
				strings.HasSuffix(w, "remove it by hand"))
		}
		if !ok {
			t.Fatalf("%+v: warnings %q", o, p.Warnings)
		}
	}
}
