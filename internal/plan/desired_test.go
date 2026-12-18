package plan

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/drift"
)

func (e *env) desired(t *testing.T) drift.Desired {
	t.Helper()
	d, err := DesiredState(context.Background(), e.cfg, e.ad, e.reg, e.host, 7, "cafe01", Options{})
	if err != nil {
		t.Fatalf("DesiredState: %v", err)
	}
	return d
}

func targetNamed(d drift.Desired, name string) *drift.TargetWant {
	for i := range d.Targets {
		if d.Targets[i].Name == name {
			return &d.Targets[i]
		}
	}
	return nil
}

func TestDesiredStateFromConfig(t *testing.T) {
	e := installed(t)
	ctx := context.Background()
	before := time.Now().UTC().Add(-time.Second)
	d := e.desired(t)
	syncSID, auditSID, hostSID := e.sidOf(t, syncSAM), e.sidOf(t, auditSAM), e.sidOf(t, "PWAUDIT01$")

	if d.Format != drift.FormatVersion || d.Version != 7 || d.ConfigSHA256 != "cafe01" {
		t.Fatalf("header %d %d %q", d.Format, d.Version, d.ConfigSHA256)
	}
	if d.Written.Before(before) || d.Written.Location() != time.UTC {
		t.Fatalf("written %v", d.Written)
	}
	if d.SyncSID != syncSID || d.AuditSID != auditSID || d.DomainAdminsSID != ad.FakeDomainSID+"-512" {
		t.Fatalf("SIDs %q %q %q", d.SyncSID, d.AuditSID, d.DomainAdminsSID)
	}

	// PSOs: settings as the config resolves them, every setting compared,
	// applied to the role's group only.
	base, rot := e.cfg.Domain().ResolvedPolicies()
	if len(d.PSOs) != 2 {
		t.Fatalf("PSOs %+v", d.PSOs)
	}
	for _, c := range []struct {
		name string
		want ad.PSOSettings
	}{{"PSO-Baseline", psoSettings(base)}, {"PSO-Rotate", psoSettings(rot)}} {
		i := slices.IndexFunc(d.PSOs, func(p drift.PSOWant) bool { return p.Name == c.name })
		if i < 0 {
			t.Fatalf("no PSO %s: %+v", c.name, d.PSOs)
		}
		p := d.PSOs[i]
		dn := "CN=" + c.name + "," + ad.PSOContainer(domainDN)
		g, _ := e.ad.GUIDOf(ctx, dn)
		if p.GUID != g || p.Settings != c.want {
			t.Errorf("PSO %s: %+v", c.name, p)
		}
		for _, f := range drift.PSOFields {
			if !slices.Contains(p.Fields, f) {
				t.Errorf("PSO %s: field %s not compared (%v)", c.name, f, p.Fields)
			}
		}
		gdn, _ := e.ad.FindGroup(ctx, c.name)
		gg, _ := e.ad.GUIDOf(ctx, gdn)
		if !slices.Equal(p.AppliesTo, []drift.GroupRef{{GUID: gg, Name: c.name}}) {
			t.Errorf("PSO %s applies to %v, want %s", c.name, p.AppliesTo, gdn)
		}
	}

	// Groups: the live groupType, read when the desired state is derived.
	if len(d.Groups) != 2 {
		t.Fatalf("groups %+v", d.Groups)
	}
	for _, g := range d.Groups {
		dn, _ := e.ad.FindGroup(ctx, g.Name)
		guid, _ := e.ad.GUIDOf(ctx, dn)
		if g.GUID != guid || g.GroupType != -2147483646 {
			t.Errorf("group %+v", g)
		}
	}

	// Targets: every WantedACEs target with all its ACEs, as plan grants them.
	m, df := e.differ(t)
	want := map[string][]string{}
	names := map[string]string{}
	for _, a := range WantedACEs(m) {
		want[a.TargetName] = append(want[a.TargetName], a.ace(df.sids[strings.ToLower(a.Trustee)]).SDDL())
		names[a.TargetName] = a.TargetDN
	}
	if len(d.Targets) != len(want) {
		t.Fatalf("targets %+v, want %v", d.Targets, want)
	}
	for name, aces := range want {
		tw := targetNamed(d, name)
		if tw == nil {
			t.Fatalf("no target %s: %+v", name, d.Targets)
		}
		g, _ := e.ad.GUIDOf(ctx, names[name])
		if tw.GUID != g || !sameSet(tw.ACEs, aces) {
			t.Errorf("target %s: %+v, want %v", name, tw, aces)
		}
	}
	head := targetNamed(d, "domain head")
	if head == nil || len(head.ACEs) != 2 {
		t.Fatalf("domain head %+v", head)
	}
	if pso := targetNamed(d, "PSO PSO-Rotate"); pso == nil || !slices.Equal(pso.ACEs, []string{"(A;;0x20094;;;" + syncSID + ")"}) {
		t.Fatalf("PSO read grant %+v", pso)
	}

	// gMSAs with retriever SIDs.
	if len(d.GMSAs) != 2 {
		t.Fatalf("gMSAs %+v", d.GMSAs)
	}
	for _, g := range d.GMSAs {
		info, _ := e.ad.FindGMSA(ctx, g.SAM)
		want := []string{hostSID}
		if g.SAM == auditSAM {
			want = append(want, auditSID)
		}
		if g.GUID != info.GUID || !sameSet(g.Retrievers, want) {
			t.Errorf("gMSA %+v, want retrievers %v", g, want)
		}
	}

	// Services from the plan's ServiceSpecs, SDDL resolved.
	if len(d.Services) != 2 {
		t.Fatalf("services %+v", d.Services)
	}
	for _, s := range d.Services {
		spec := m.Services[slices.IndexFunc(m.Services, func(x ServiceSpec) bool { return x.Name == s.Name })]
		if s.Account != spec.Account || s.StartType != string(spec.StartType) || s.Command != spec.Command {
			t.Errorf("service %+v, want %+v", s, spec)
		}
		wantSDDL := ""
		if spec.SDDL != "" {
			wantSDDL, _ = substituteSIDs(spec.SDDL, syncSID, auditSID, "")
		}
		if s.SDDL != wantSDDL {
			t.Errorf("service %s sddl %q, want %q", s.Name, s.SDDL, wantSDDL)
		}
	}
	if !strings.Contains(d.Services[slices.IndexFunc(d.Services, func(s drift.ServiceWant) bool { return s.Name == SyncService })].Command, "--status-group") {
		t.Errorf("sync command lacks the status group: %+v", d.Services)
	}

	// Paths: every layout path, desired.json among them, resolved; hourly
	// where the sync gMSA can read the ACL.
	root := e.host.Root()
	lay := layout(root)
	if len(d.Paths) != len(lay) {
		t.Fatalf("paths %d, want %d", len(d.Paths), len(lay))
	}
	for _, p := range lay {
		i := slices.IndexFunc(d.Paths, func(w drift.PathWant) bool { return w.Path == p.Path })
		if i < 0 {
			t.Fatalf("no path %s", p.Path)
		}
		w := d.Paths[i]
		res, _ := substituteSIDs(p.SDDL, syncSID, auditSID, "")
		if w.SDDL != res || w.Hourly != drift.HourlyReadable(p.SDDL) || strings.Contains(w.SDDL, "{") {
			t.Errorf("path %+v, want sddl %q", w, res)
		}
	}
	dj := d.Paths[slices.IndexFunc(d.Paths, func(w drift.PathWant) bool { return w.Path == root+`\state\desired.json` })]
	if !dj.Hourly || dj.SDDL != "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;"+syncSID+")" {
		t.Errorf("desired.json path %+v", dj)
	}
	if a := d.Paths[slices.IndexFunc(d.Paths, func(w drift.PathWant) bool { return w.Path == root+`\admin` })]; a.Hourly {
		t.Errorf("admin folder marked hourly")
	}

	if !sameSet(d.LogonRights, []string{syncSID, auditSID}) || d.EventSource != EventSourceName {
		t.Fatalf("logon rights %v, event source %q", d.LogonRights, d.EventSource)
	}

	// The live directory and host, just applied, match it: the host rows
	// too, read as the administrator's drift command reads them.
	if f, errs := drift.Compare(ctx, d, e.ad, nil, false); len(f) != 0 || len(errs) != 0 {
		t.Fatalf("drift right after apply: %+v %+v", f, errs)
	}
	// On a real install adhibp.yaml exists before apply, and apply writes
	// desired.json.
	e.host.Paths[root+`\adhibp.yaml`] = FakePath{}
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatal(err)
	}
	if err := WriteDesired(e.host, e.reg, root+`\state\desired.json`, d); err != nil {
		t.Fatal(err)
	}
	if f, errs := drift.Compare(ctx, d, ad.AdminReader(e.ad), AdminHostReader(e.host), true); len(f) != 0 || len(errs) != 0 {
		t.Fatalf("drift with host rows right after apply: %+v %+v", f, errs)
	}
	if _, err := d.Marshal(); err != nil {
		t.Fatal(err)
	}
}

// differ builds the plan's model and differ for the current state.
func (e *env) differ(t *testing.T) (*model, *differ) {
	t.Helper()
	df, err := runDiffer(context.Background(), e.cfg, e.ad, e.reg, e.host, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return df.m, df
}

// A registry OU no longer included stays a target with no wanted ACE, so a
// leftover gMSA ACE there is reported.
func TestDesiredStateKeepsRevokeTargets(t *testing.T) {
	e := installed(t)
	people := "OU=People," + domainDN
	e.ad.AddOU(people)
	e.ad.AddOU("OU=Service Accounts," + people)
	b, _ := os.ReadFile(e.cfgPath)
	os.WriteFile(e.cfgPath, []byte(strings.ReplaceAll(string(b), "OU=Staff,", "OU=People,")), 0o600)
	e.load(t)
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatal(err)
	}
	d := e.desired(t)
	staff := targetNamed(d, staffOU)
	g, _ := e.ad.GUIDOf(context.Background(), staffOU)
	if staff == nil || staff.GUID != g || len(staff.ACEs) != 0 {
		t.Fatalf("old include OU target %+v in %+v", staff, d.Targets)
	}
	if p := targetNamed(d, people); p == nil || len(p.ACEs) != 2 {
		t.Fatalf("new include OU target %+v", p)
	}
	if f, errs := drift.Compare(context.Background(), d, e.ad, nil, false); len(f) != 0 || len(errs) != 0 {
		t.Fatalf("drift after apply: %+v %+v", f, errs)
	}
	// A gMSA ACE put back on the old OU is drift.
	e.addACE(t, staffOU, ad.ACE{Type: ad.AceAccessAllowed, Mask: ad.RightGenericRead, SID: e.sidOf(t, auditSAM)})
	if f, _ := drift.Compare(context.Background(), d, e.ad, nil, false); len(f) != 1 || f[0].Attribute != "extra ace" {
		t.Fatalf("leftover ACE not reported: %+v", f)
	}
}

// Before apply has created the objects there is no desired state.
func TestDesiredStateRefusesUncreatedObjects(t *testing.T) {
	e := newEnv(t)
	if _, err := DesiredState(context.Background(), e.cfg, e.ad, e.reg, e.host, 1, "x", Options{}); err == nil {
		t.Fatal("desired state derived before apply")
	}
}

func TestLayoutHasDesiredJSON(t *testing.T) {
	root := `C:\ProgramData\adhibp`
	i := slices.IndexFunc(layout(root), func(p PathSpec) bool { return p.Path == root+`\state\desired.json` })
	if i < 0 {
		t.Fatal("no desired.json in layout")
	}
	p := layout(root)[i]
	if p.Init != InitNone || p.SDDL != DesiredSDDL || DesiredSDDL != "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sync})" {
		t.Fatalf("%+v", p)
	}
}

func TestFakeHostWriteFileAtomic(t *testing.T) {
	h := NewFakeHost()
	p := h.Root() + `\state\desired.json`
	if err := h.WriteFileAtomic(p, "O:BAD:PAI(A;;FR;;;{sync})", []byte("x")); err == nil {
		t.Fatal("unresolved token accepted")
	}
	if err := h.WriteFileAtomic(p, "O:BAD:P(A;;FA;;;SY)", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteFileAtomic(p, "O:BAD:P(A;;FA;;;BA)", []byte("two")); err != nil {
		t.Fatal(err)
	}
	if got := h.Paths[p]; string(got.Data) != "two" || got.SDDL != "O:BAD:P(A;;FA;;;BA)" || got.Dir {
		t.Fatalf("%+v", got)
	}
	h.Paths[p] = FakePath{Reparse: true}
	if err := h.WriteFileAtomic(p, "O:BAD:P(A;;FA;;;SY)", []byte("x")); !errors.Is(err, ErrUntrustedPath) {
		t.Fatalf("reparse point: %v", err)
	}
	h.FailOn["WriteFileAtomic"] = errors.New("disk full")
	if err := h.WriteFileAtomic(h.Root()+`\other`, "O:BAD:P(A;;FA;;;SY)", nil); err == nil {
		t.Fatal("FailOn ignored")
	}
}

func TestWriteDesiredResolvesACL(t *testing.T) {
	h := NewFakeHost()
	d := drift.Desired{Format: drift.FormatVersion, Version: 3, SyncSID: "S-1-5-21-1-2-3-1101", AuditSID: "S-1-5-21-1-2-3-1102"}
	p := h.Root() + `\state\desired.json`
	if err := WriteDesired(h, nil, p, d); err != nil {
		t.Fatal(err)
	}
	got := h.Paths[p]
	if got.SDDL != "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;S-1-5-21-1-2-3-1101)" {
		t.Fatalf("sddl %q", got.SDDL)
	}
	if !strings.Contains(string(got.Data), `"version": 3`) {
		t.Fatalf("data %s", got.Data)
	}
	if err := WriteDesired(h, nil, p, drift.Desired{Format: drift.FormatVersion}); err == nil {
		t.Fatal("written without the sync SID")
	}
}

// desired.json written after apply is apply's own: the next plan is empty.
func TestPlanAfterDesiredWriteIsEmpty(t *testing.T) {
	e := installed(t)
	p := e.host.Root() + `\state\desired.json`
	if err := WriteDesired(e.host, e.reg, p, e.desired(t)); err != nil {
		t.Fatal(err)
	}
	if pl := e.build(t); len(pl.Changes) != 0 {
		t.Fatalf("plan after writing desired.json:\n%s", render(pl))
	}
	// A changed ACL on it is planned back.
	fp := e.host.Paths[p]
	fp.SDDL = "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)"
	e.host.Paths[p] = fp
	if c := find(e.build(t), "path", "set-acl", p); c == nil {
		t.Fatal("changed desired.json ACL not planned")
	}
}

// layout and the CLI's writer name desired.json through one function, so
// the registered path always matches the layout entry, whatever the root.
func TestDesiredPathMatchesLayout(t *testing.T) {
	for _, root := range []string{`C:\ProgramData\adhibp`, `C:\odd\\root\`, `D:/mixed\sep`} {
		p := DesiredPath(root)
		if slices.IndexFunc(layout(root), func(s PathSpec) bool { return s.Path == p }) < 0 {
			t.Fatalf("root %q: %q not in layout", root, p)
		}
	}
}

// drift.json is a sync service data file: adopting an unrecorded
// state\sync folder trust-checks it like relay.cursor (a planted one
// could hide open drift).
func TestLayoutSyncDirListsDriftState(t *testing.T) {
	root := `C:\ProgramData\adhibp`
	i := slices.IndexFunc(layout(root), func(p PathSpec) bool { return p.Path == root+`\state\sync` })
	if i < 0 || !slices.Contains(layout(root)[i].Contents, "drift.json") {
		t.Fatalf("state\\sync contents: %+v", layout(root)[i])
	}
}

func TestLedgerLossDriftState(t *testing.T) {
	if got := ledgerLoss(`C:\ProgramData\adhibp\state\sync\drift.json`); got != "the open drift findings; each is raised again as 1400 at the next check" {
		t.Fatalf("%q", got)
	}
}

// A renamed PSO keeps the name its registry row records, so drift sees the
// rename and writing desired.json again does not clear it.
func TestDesiredStateNamesPSOFromRegistry(t *testing.T) {
	e := installed(t)
	ctx := context.Background()
	ps, err := e.ad.ListPSOs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var p ad.PSOInfo
	for _, x := range ps {
		if x.Name == "PSO-Rotate" {
			p = x
		}
	}
	p.Name = "PSO-Renamed"
	e.ad.SetPSO(p.GUID, p)
	d := e.desired(t)
	var names []string
	for _, w := range d.PSOs {
		names = append(names, w.Name)
	}
	if !slices.Contains(names, "PSO-Rotate") || slices.Contains(names, "PSO-Renamed") {
		t.Fatalf("PSO names %q", names)
	}
}
