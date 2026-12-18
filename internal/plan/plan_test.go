package plan

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

var update = flag.Bool("update", false, "rewrite golden files")

const (
	domainDN = "DC=corp,DC=contoso,DC=com"
	staffOU  = "OU=Staff," + domainDN
	usersCN  = "CN=Users," + domainDN
)

// memReg is an in-memory registry that keeps insertion order.
type memReg struct{ objs []state.Object }

func (r *memReg) Registry() ([]state.Object, error) { return slices.Clone(r.objs), nil }

func (r *memReg) Register(kind, name string, g ad.GUID, adopted bool) error {
	for i, o := range r.objs {
		if o.Kind == kind && o.Name == name {
			r.objs[i].GUID, r.objs[i].Adopted = g, adopted
			return nil
		}
	}
	r.objs = append(r.objs, state.Object{Kind: kind, Name: name, GUID: g, Adopted: adopted})
	return nil
}

func (r *memReg) Unregister(kind, name string) error {
	r.objs = slices.DeleteFunc(r.objs, func(o state.Object) bool { return o.Kind == kind && o.Name == name })
	return nil
}

type env struct {
	cfgPath string
	cfg     *config.Config
	hash    string
	ad      *ad.FakeAdmin
	reg     Registry
	host    *FakeHost
}

func userGUID(n byte) ad.GUID { return ad.GUID{0xC0, n} }

func newEnv(t *testing.T) *env {
	t.Helper()
	src, err := os.ReadFile("testdata/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "adhibp.yaml")
	if err := os.WriteFile(p, src, 0o600); err != nil {
		t.Fatal(err)
	}
	e := &env{cfgPath: p, reg: &memReg{}, host: NewFakeHost()}
	e.load(t)
	f := ad.NewFakeAdmin(domainDN)
	f.AddPrincipal("PWAUDIT01$")
	f.AddPrincipal("HelpDesk")
	f.AddOU(staffOU)
	f.AddOU("OU=Service Accounts," + staffOU)
	f.AddOU(usersCN)
	f.AddUser(ad.User{GUID: userGUID(1), SAM: "alice", DN: "CN=alice," + staffOU, Enabled: true})
	f.AddUser(ad.User{GUID: userGUID(2), SAM: "bob", DN: "CN=bob,OU=Sales," + staffOU, Enabled: true})
	f.AddUser(ad.User{GUID: userGUID(3), SAM: "svc-app", DN: "CN=svc-app,OU=Service Accounts," + staffOU, Enabled: true})
	f.SetKDSKeys(ad.KDSKey{Created: time.Now().Add(-30 * 24 * time.Hour), UseStart: time.Now().Add(-30 * 24 * time.Hour)})
	e.ad = f
	return e
}

// trustRegistry makes the registry count: admin\ exists with its
// admin-only ACL and apply.db has a trusted owner (as after a first apply).
func (e *env) trustRegistry() {
	root := e.host.Root()
	e.host.Paths[adminDir(root)] = FakePath{Dir: true, SDDL: adminSDDL}
	e.host.Paths[applyDBPath(root)] = FakePath{SDDL: "O:S-1-5-32-544D:"}
	e.reg.Register(KindPath, adminDir(root), ad.GUID{}, false)
}

func (e *env) load(t *testing.T) {
	t.Helper()
	c, err := config.Load(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	h, err := config.Hash(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	e.cfg, e.hash = c, h
}

func (e *env) build(t *testing.T) *Plan {
	t.Helper()
	p, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return p
}

func (e *env) apply(t *testing.T, p *Plan) error {
	t.Helper()
	return Apply(context.Background(), p, e.cfg, e.hash, e.ad, e.reg, e.host)
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from golden (run with -update to accept):\n%s", name, got)
	}
}

func find(p *Plan, kind, action, target string) *Change {
	for i, c := range p.Changes {
		if c.Kind == kind && c.Action == action && c.Target == target {
			return &p.Changes[i]
		}
	}
	return nil
}

func TestPlanFromScratchGolden(t *testing.T) {
	e := newEnv(t)
	p := e.build(t)
	var out bytes.Buffer
	if err := p.Render(&out); err != nil {
		t.Fatal(err)
	}
	golden(t, "scratch.golden", out.Bytes())

	aud := find(p, "gmsa", "create", "gmsa-hibp-aud$")
	if aud == nil || !slices.Equal(aud.Op.Retrievers, []string{"PWAUDIT01$", "gmsa-hibp-aud$"}) || !aud.NeedsDA {
		t.Fatalf("audit gMSA change: %+v", aud)
	}
	if s := find(p, "gmsa", "create", "gmsa-hibp-sync$"); s == nil || !slices.Equal(s.Op.Retrievers, []string{"PWAUDIT01$"}) {
		t.Fatalf("sync gMSA change: %+v", s)
	}
	var repl int
	for _, c := range p.Changes {
		if c.Kind == "ace" && c.Target == "domain head" {
			repl++
			if !c.NeedsDA || c.Op.ACE.Trustee != "gmsa-hibp-aud$" || c.Op.ACE.Mask != ad.RightDSControlAccess {
				t.Errorf("replication ACE %+v", c)
			}
		}
	}
	if repl != 2 { // Get-Changes, Get-Changes-All; Reset Password is on the scope OUs
		t.Errorf("want 2 domain-head ACEs, got %d", repl)
	}
	// DCs refuse pwdLastSet writes without Reset Password on the user, so it
	// is inherited to users on the scope OUs.
	var unexp *Change
	for i := range p.Changes {
		c := &p.Changes[i]
		if c.Kind == "ace" && c.Target == staffOU && c.Op.ACE != nil && c.Op.ACE.ObjectType == ad.RightResetPassword {
			unexp = c
		}
	}
	if unexp == nil || !unexp.Op.ACE.InheritUsers || unexp.Op.ACE.Mask != ad.RightDSControlAccess || unexp.Op.ACE.Trustee != "gmsa-hibp-aud$" {
		t.Fatalf("Reset Password ACE on the scope OU: %+v", unexp)
	}
	pwd := find(p, "ace", "grant", staffOU)
	if pwd == nil || !pwd.Op.ACE.InheritUsers || pwd.Op.ACE.ObjectType != ad.AttrPwdLastSet || pwd.Op.ACE.Trustee != "gmsa-hibp-aud$" {
		t.Fatalf("pwdLastSet ACE %+v", pwd)
	}
	rot := find(p, "pso", "create", "PSO-Rotate")
	if rot == nil || rot.Op.PSO.MaxAge != 14*24*time.Hour || rot.Op.PSO.MinAge != 0 || rot.Op.PSO.MinLength != 15 || rot.Op.PSO.Precedence != 10 {
		t.Fatalf("rotate PSO %+v", rot)
	}
	sync := find(p, "service", "create", SyncService)
	if sync == nil || !strings.Contains(sync.Op.Service.Command, "--status-group S-1-5-21-") || sync.Op.Service.StartType != StartAutoDelayed ||
		sync.Op.Service.Account != `CORP\gmsa-hibp-sync$` {
		t.Fatalf("sync service %+v", sync)
	}
	audit := find(p, "service", "create", AuditService)
	if audit == nil || audit.Op.Service.StartType != StartDemand || !strings.Contains(audit.Op.Service.SDDL, "(A;;LCRP;;;{sync})") {
		t.Fatalf("audit service %+v", audit)
	}
	var ps bytes.Buffer
	if err := EmitPS1(p, &ps); err != nil {
		t.Fatal(err)
	}
	golden(t, "scratch.ps1.golden", ps.Bytes())
}

func TestApplyFromScratchThenPlanIsEmpty(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	st, err := state.OpenApply(filepath.Join(dir, "apply.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e.reg = st
	p := e.build(t)
	if err := e.apply(t, p); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	again := e.build(t)
	if len(again.Changes) != 0 {
		var b bytes.Buffer
		again.Render(&b)
		t.Fatalf("second plan not empty:\n%s", b.String())
	}

	ctx := context.Background()
	aud, err := e.ad.FindGMSA(ctx, "gmsa-hibp-aud$")
	if err != nil {
		t.Fatal(err)
	}
	host, _ := e.ad.SIDOf(ctx, "PWAUDIT01$")
	if !slices.Equal(aud.Retrievers, []string{host, aud.SID}) {
		t.Fatalf("audit retrievers %v, want host and self", aud.Retrievers)
	}
	syn, _ := e.ad.FindGMSA(ctx, "gmsa-hibp-sync$")
	if !slices.Equal(syn.Retrievers, []string{host}) {
		t.Fatalf("sync retrievers %v", syn.Retrievers)
	}
	head, _ := e.ad.ReadSD(ctx, domainDN)
	for _, r := range []ad.GUID{ad.RightReplGetChanges, ad.RightReplGetChangesAll} {
		if !head.HasACE(ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent, ObjectType: r, SID: aud.SID}) {
			t.Errorf("domain head lacks %s for audit", r)
		}
		if head.HasACE(ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent, ObjectType: r, SID: syn.SID}) {
			t.Errorf("sync gMSA got replication right %s", r)
		}
	}
	rot, _ := e.ad.ReadSD(ctx, "CN=PSO-Rotate,"+usersCN)
	member := ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent, ObjectType: ad.AttrMember}
	if a := member; true {
		a.SID = aud.SID
		if !rot.HasACE(a) {
			t.Error("rotate group: audit cannot write member")
		}
		a.SID = syn.SID
		if rot.HasACE(a) {
			t.Error("rotate group: sync can write member")
		}
	}
	base, _ := e.ad.ReadSD(ctx, "CN=PSO-Baseline,"+usersCN)
	if a := member; true {
		a.SID = syn.SID
		if !base.HasACE(a) {
			t.Error("shadow group: sync cannot write member")
		}
	}
	svc := e.host.Services[AuditService]
	if !strings.Contains(svc.SDDL, "(A;;LCRP;;;"+syn.SID+")") || strings.Contains(svc.SDDL, "{") {
		t.Fatalf("audit service SDDL %q", svc.SDDL)
	}
	syncDirACL := e.host.Paths[`C:\ProgramData\adhibp\state\sync`].SDDL
	auditDirACL := e.host.Paths[`C:\ProgramData\adhibp\state\audit`].SDDL
	if !strings.Contains(syncDirACL, "(A;OICI;0x1301bf;;;"+syn.SID+")") || strings.Contains(syncDirACL, aud.SID) {
		t.Fatalf("state\\sync ACL %q: audit must have no access", syncDirACL)
	}
	if !strings.Contains(auditDirACL, "(A;OICI;0x1301bf;;;"+aud.SID+")") || !strings.Contains(auditDirACL, "(A;;0x100020;;;"+syn.SID+")") ||
		strings.Contains(auditDirACL, "OICI;0x1200a9;;;"+syn.SID) {
		t.Fatalf("state\\audit ACL %q: sync may only traverse", auditDirACL)
	}
	if a := e.host.Paths[`C:\ProgramData\adhibp\admin`].SDDL; a != adminSDDL {
		t.Fatalf("admin ACL %q", a)
	}
	for _, db := range []string{`C:\ProgramData\adhibp\state\sync\state.db`, `C:\ProgramData\adhibp\state\audit\audit.db`} {
		if _, ok := e.host.Paths[db]; !ok || !slices.Contains(e.host.Calls, "init-db:"+db) {
			t.Fatalf("%s not created by apply", db)
		}
	}
	if k := e.host.Paths[`C:\ProgramData\adhibp\state\names.key`]; k.Generation != 1 || !strings.Contains(k.SDDL, "(A;;0x120080;;;BA)") ||
		strings.Contains(k.SDDL, "FR;;;BA)") || strings.Contains(k.SDDL, "FA;;;BA)") { // Administrators: metadata only, never the contents
		t.Fatalf("names.key %+v", k)
	}
	if !e.host.Rights[syn.SID] || !e.host.Rights[aud.SID] || !e.host.Sources[EventSourceName] {
		t.Fatal("logon rights or event source missing")
	}
	objs, _ := st.Registry()
	kinds := map[string]int{}
	for _, o := range objs {
		kinds[o.Kind]++
	}
	if kinds[KindGroup] != 2 || kinds[KindPSO] != 2 || kinds[KindGMSA] != 2 || kinds[KindOU] != 1 || kinds[KindService] != 2 {
		t.Fatalf("registry kinds %v", kinds)
	}
}

func TestPlanAdoptsExisting(t *testing.T) {
	e := newEnv(t)
	f := e.ad
	bg := f.AddGroupNamed("PSO-Baseline", usersCN)
	rg := f.AddGroupNamed("PSO-Rotate", usersCN)
	base, rot := e.cfg.Domain().ResolvedPolicies()
	bs, rs := psoSettings(base), psoSettings(rot)
	rs.MaxAge = 15 * 24 * time.Hour
	bp := f.AddPSO("PSO-Baseline", bs, "CN=PSO-Baseline,"+usersCN)
	rp := f.AddPSO("PSO-Rotate", rs, "CN=PSO-Rotate,"+usersCN)
	for _, r := range []struct {
		kind, name string
		g          ad.GUID
	}{{KindGroup, "PSO-Baseline", bg}, {KindGroup, "PSO-Rotate", rg}, {KindPSO, "PSO-Baseline", bp}, {KindPSO, "PSO-Rotate", rp}} {
		e.reg.Register(r.kind, r.name, r.g, true)
	}
	e.trustRegistry()
	p := e.build(t)
	var psoChanges []Change
	for _, c := range p.Changes {
		if c.Kind == "group" || c.Kind == "pso" {
			psoChanges = append(psoChanges, c)
		}
	}
	if len(psoChanges) != 1 {
		t.Fatalf("want exactly one group/PSO change, got %+v", psoChanges)
	}
	c := psoChanges[0]
	if c.Action != "update" || c.Target != "PSO-Rotate" || c.Detail != "msDS-MaximumPasswordAge 15d → 14d" {
		t.Fatalf("change %+v", c)
	}
	if got := c.Target + " " + c.Detail; got != "PSO-Rotate msDS-MaximumPasswordAge 15d → 14d" {
		t.Fatal(got)
	}
	for _, w := range p.Warnings {
		if strings.Contains(w, "not in the registry") {
			t.Errorf("registered objects reported as unregistered: %s", w)
		}
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	if got := e.build(t); len(got.Changes) != 0 {
		t.Fatalf("plan after apply: %+v", got.Changes)
	}
	pso, _ := f.ListPSOs(context.Background())
	for _, x := range pso {
		if x.Name == "PSO-Rotate" && (x.Settings.MaxAge != 14*24*time.Hour || x.Settings.MinAge != 0) {
			t.Fatalf("rotate PSO after apply %+v", x.Settings)
		}
	}
	if slices.Contains(f.AdminCalls, "create-group:PSO-Rotate") || slices.Contains(f.AdminCalls, "create-pso:PSO-Rotate") {
		t.Fatalf("adopted objects were recreated: %v", f.AdminCalls)
	}
}

func TestPlanAdoptsUnregisteredWithWarning(t *testing.T) {
	e := newEnv(t)
	e.ad.AddGroupNamed("PSO-Rotate", usersCN)
	p := e.build(t)
	if c := find(p, "group", "adopt", "PSO-Rotate"); c == nil {
		t.Fatalf("no adopt change: %+v", p.Changes)
	}
	var warned bool
	for _, w := range p.Warnings {
		warned = warned || strings.Contains(w, "group PSO-Rotate exists but is not in the registry")
	}
	if !warned {
		t.Fatal("no warning for unregistered group")
	}
}

func TestPlanRejectsPrecedenceTie(t *testing.T) {
	t.Run("other PSO", func(t *testing.T) {
		e := newEnv(t)
		e.ad.AddPSO("Legacy-Admins", ad.PSOSettings{Precedence: 10, MinLength: 20, LockoutWindow: time.Minute})
		_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
		if !errors.Is(err, ErrPrecedenceTie) || !strings.Contains(err.Error(), "Legacy-Admins") {
			t.Fatalf("err = %v", err)
		}
	})
	for name, prec := range map[string]string{"equal": "precedence: 20, inherit", "rotate weaker": "precedence: 30, inherit"} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			b, _ := os.ReadFile(e.cfgPath)
			os.WriteFile(e.cfgPath, []byte(strings.Replace(string(b), "precedence: 10, inherit", prec, 1)), 0o600)
			e.load(t)
			_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
			if !errors.Is(err, ErrPrecedenceTie) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestPlanWarnsUnreachablePwdLastSet(t *testing.T) {
	e := newEnv(t)
	locked := "OU=Locked," + staffOU
	e.ad.AddOU(locked)
	e.ad.SetProtected(locked)
	e.ad.AddUser(ad.User{GUID: userGUID(4), SAM: "carol", DN: "CN=carol," + locked, Enabled: true})
	e.ad.AddUser(ad.User{GUID: userGUID(5), SAM: "dave", DN: "CN=dave," + staffOU, Enabled: true, AdminCount: true})
	// A scope-group member outside every include OU gets no ACE: it is listed.
	g := e.ad.AddGroupNamed("PSO-Baseline", usersCN)
	e.reg.Register(KindGroup, "PSO-Baseline", g, true)
	e.ad.AddUser(ad.User{GUID: userGUID(6), SAM: "erin", DN: "CN=erin,OU=Contractors," + domainDN, Enabled: true})
	e.ad.AddMember("CN=PSO-Baseline,"+usersCN, userGUID(6))
	p := e.build(t)
	var w, out string
	for _, x := range p.Warnings {
		if strings.Contains(x, "pwdLastSet ACE cannot reach") {
			w = x
		}
		if strings.Contains(x, "outside every include OU") {
			out = x
		}
	}
	if !strings.Contains(w, "carol (inheritance blocked at "+strings.ToLower(locked)+")") || !strings.Contains(w, "dave (adminCount=1") ||
		!strings.Contains(w, "cannot reach 2 scope member(s)") {
		t.Fatalf("warning %q", w)
	}
	if strings.Contains(w, "svc-app") || strings.Contains(w, "alice") {
		t.Fatalf("reachable or excluded users listed: %q", w)
	}
	if !strings.Contains(out, "1 scope member(s)") || !strings.Contains(out, "erin (CN=erin,OU=Contractors,") {
		t.Fatalf("outside warning %q", out)
	}
	for _, c := range p.Changes {
		if c.Kind == "ace" && c.Op.ACE.InheritUsers && c.Target != staffOU {
			t.Fatalf("pwdLastSet ACE outside the include OUs: %+v", c)
		}
	}
}

func TestPlanRefusesPwdLastSetOnDefaultContainers(t *testing.T) {
	for _, ou := range []string{domainDN, usersCN, "CN=Computers," + domainDN, "OU=Domain Controllers," + domainDN} {
		e := newEnv(t)
		e.ad.AddOU(ou)
		e.cfg.Domains[0].Shadow[0].Include = []config.OURef{{OU: ou}}
		_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
		if err == nil || !strings.Contains(err.Error(), "default container") {
			t.Errorf("%s: err = %v", ou, err)
		}
	}
}

func TestApplyRefusesStalePlan(t *testing.T) {
	t.Run("config changed", func(t *testing.T) {
		e := newEnv(t)
		p := e.build(t)
		b, _ := os.ReadFile(e.cfgPath)
		os.WriteFile(e.cfgPath, append(b, []byte("# edited\n")...), 0o600)
		e.load(t)
		if err := e.apply(t, p); !errors.Is(err, ErrStalePlan) {
			t.Fatalf("err = %v", err)
		}
		if len(e.ad.AdminCalls) != 0 || len(e.host.Calls) != 0 {
			t.Fatal("changes made")
		}
	})
	t.Run("domain head ACL changed", func(t *testing.T) {
		e := newEnv(t)
		p := e.build(t)
		ctx := context.Background()
		sd, _ := e.ad.ReadSD(ctx, domainDN)
		nsd, _ := sd.WithAddedACE(ad.ACE{Type: ad.AceAccessAllowed, Mask: 1, SID: "S-1-5-11"})
		e.ad.WriteDACL(ctx, domainDN, nsd)
		e.ad.AdminCalls = nil
		if err := e.apply(t, p); !errors.Is(err, ErrStalePlan) {
			t.Fatalf("err = %v", err)
		}
		if len(e.ad.AdminCalls) != 0 {
			t.Fatal("changes made")
		}
	})
	t.Run("registered object changed", func(t *testing.T) {
		e := newEnv(t)
		g := e.ad.AddGroupNamed("PSO-Rotate", usersCN)
		e.reg.Register(KindGroup, "PSO-Rotate", g, true)
		e.trustRegistry()
		p := e.build(t)
		e.ad.Touch(g)
		if err := e.apply(t, p); !errors.Is(err, ErrStalePlan) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("host changed", func(t *testing.T) {
		e := newEnv(t)
		p := e.build(t)
		e.host.Services[SyncService] = ServiceSpec{Name: SyncService, Command: "other.exe"}
		if err := e.apply(t, p); !errors.Is(err, ErrStalePlan) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("edited plan file", func(t *testing.T) {
		e := newEnv(t)
		p := e.build(t)
		path := filepath.Join(t.TempDir(), "plan.json")
		if err := p.WriteFile(path); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(path)
		os.WriteFile(path, bytes.Replace(b, []byte(`"trustee": "gmsa-hibp-aud$"`), []byte(`"trustee": "attacker"`), 1), 0o600)
		q, err := ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.apply(t, q); !errors.Is(err, ErrStalePlan) {
			t.Fatalf("err = %v", err)
		}
		if len(e.ad.AdminCalls) != 0 {
			t.Fatal("changes made")
		}
	})
	t.Run("other DC", func(t *testing.T) {
		e := newEnv(t)
		p := e.build(t)
		if p.DC != "dc1.corp.contoso.com" {
			t.Fatalf("plan DC %q", p.DC)
		}
		e.ad.ServerName = "dc2.corp.contoso.com"
		if err := e.apply(t, p); !errors.Is(err, ErrStalePlan) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("new warning", func(t *testing.T) {
		e := newEnv(t)
		p := e.build(t)
		e.host.Others = []string{"SomeAgent"}
		if err := e.apply(t, p); !errors.Is(err, ErrStalePlan) || !strings.Contains(err.Error(), "new warning") {
			t.Fatalf("err = %v", err)
		}
		if len(e.ad.AdminCalls) != 0 || len(e.host.Calls) != 0 {
			t.Fatal("changes made")
		}
	})
	t.Run("force-adopt mismatch", func(t *testing.T) {
		e := newEnv(t)
		p := e.build(t)
		if err := ApplyWith(context.Background(), p, e.cfg, e.hash, e.ad, e.reg, e.host, Options{ForceAdopt: true}); !errors.Is(err, ErrStalePlan) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("fresh plan file applies", func(t *testing.T) {
		e := newEnv(t)
		path := filepath.Join(t.TempDir(), "plan.json")
		if err := e.build(t).WriteFile(path); err != nil {
			t.Fatal(err)
		}
		q, err := ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.apply(t, q); err != nil {
			t.Fatal(err)
		}
	})
}

func TestApplyStopsWithoutKDSRootKey(t *testing.T) {
	e := newEnv(t)
	e.ad.SetKDSKeys()
	p := e.build(t)
	if p.Changes[0].Kind != "kds-root-key" {
		t.Fatalf("first change %+v", p.Changes[0])
	}
	if err := e.apply(t, p); !errors.Is(err, ErrKDSMissing) {
		t.Fatalf("err = %v", err)
	}
	if len(e.ad.AdminCalls) != 0 || len(e.host.Calls) != 0 {
		t.Fatal("changes made")
	}
}

func TestPlanWarnsYoungKDSKeyAndGPORight(t *testing.T) {
	e := newEnv(t)
	e.ad.SetKDSKeys(ad.KDSKey{Created: time.Now().Add(-2 * time.Hour), UseStart: time.Now().Add(-12 * time.Hour)})
	e.host.GPORight = true
	e.host.Others = []string{"SomeAgent"}
	p := e.build(t)
	all := strings.Join(p.Warnings, "\n")
	for _, want := range []string{"less than 10 hours ago", "a GPO defines Log on as a service", "also runs other services: SomeAgent"} {
		if !strings.Contains(all, want) {
			t.Errorf("warnings lack %q:\n%s", want, all)
		}
	}
}

func TestEmitPS1Idempotent(t *testing.T) {
	e := newEnv(t)
	e.ad.SetKDSKeys()
	p := e.build(t)
	var b bytes.Buffer
	if err := EmitPS1(p, &b); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	lines := strings.Split(s, "\n")
	guards := map[string]string{
		"New-ADGroup ":          "if (-not (Get-ADGroup -Filter 'sAMAccountName -eq $n')) {",
		"New-ADServiceAccount ": "if (-not (Get-ADServiceAccount -Filter 'sAMAccountName -eq $sam')) {",
		"New-ADObject ":         "if (-not (Get-ADObject -Filter 'distinguishedName -eq $dn')) {",
		"New-EventLog ":         "[System.Diagnostics.EventLog]::SourceExists('adhibp",
		"Add-KdsRootKey ":       "if (-not (Get-KdsRootKey)) {",
		"CreateDirectory(":      "if (-not (Test-Path -LiteralPath $Path)) {",
	}
	for create, guard := range guards {
		n := 0
		for i, l := range lines {
			if !strings.Contains(l, create) || strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			n++
			ok := false
			for j := i - 1; j >= 0 && j >= i-4; j-- {
				ok = ok || strings.Contains(lines[j], guard)
			}
			if !ok {
				t.Errorf("line %d %q is not guarded by %q", i+1, l, guard)
			}
		}
		if n == 0 {
			t.Errorf("script never calls %q", create)
		}
	}
	if c := strings.Count(s, "if (-not (Get-ADGroup -Filter 'sAMAccountName -eq $n'))"); c != 2 {
		t.Errorf("want 2 Get-ADGroup guards (baseline, rotate), got %d", c)
	}
	b64 := func(v string) string { return "(D '" + base64.StdEncoding.EncodeToString([]byte(v)) + "')" }
	for _, want := range []string{
		"Set-ADServiceAccount -Identity $n -PrincipalsAllowedToRetrieveManagedPassword @(" + b64("PWAUDIT01$") + ", " + b64("gmsa-hibp-aud$") + ")",
		"Add-AdhibpAce -Path " + b64(domainDN) + " -Sam " + b64("gmsa-hibp-aud$") + " -Mask 256 -ObjectType '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'",
		"'msDS-MaximumPasswordAge' = [long]-12096000000000",
		"[AdhibpLsa]::Grant((Get-AdhibpSid " + b64("gmsa-hibp-sync$") + "), 'SeServiceLogonRight')",
		"-Sddl " + b64(auditServiceSDDL),
		"$a.AccessMask -ne $Mask) { continue }",                                        // ACE helper checks for the exact ACE before adding
		"if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw", // existing paths: reparse refused
		"($TrustedOwners -notcontains $owner) -and -not $ForceAdopt",                   // and owner checked
		"[System.IO.FileMode]::CreateNew",                                              // files created with their ACL
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	// No directory-derived value appears unencoded outside comments.
	for _, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		if strings.Contains(l, "DC=corp") || strings.Contains(l, "gmsa-hibp") {
			t.Errorf("raw directory value in script line %q", l)
		}
	}
}

// TestEmitPS1HostileValues: quotes (including U+2019), $() and newlines in
// names or DNs can never change the script.
func TestEmitPS1HostileValues(t *testing.T) {
	evil := "Evil\u2019 $(Remove-Item C:\\ -Recurse)'; x"
	p := &Plan{Format: planFormat, CfgHash: "ab", SyncGMSA: "s$", AuditGMSA: "a$", Changes: []Change{
		{Kind: "group", Action: "create", Target: "Evil", Op: &Op{Type: opGroupCreate, Name: evil, ParentDN: "OU=" + evil + "," + domainDN}},
	}}
	var b bytes.Buffer
	if err := EmitPS1(p, &b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "Remove-Item") || strings.Contains(b.String(), "\u2019") {
		t.Fatalf("hostile value emitted raw:\n%s", b.String())
	}
	for _, bad := range []string{"line\nbreak", "cr\rhere", "nul\x00", "nel\u0085", "ls\u2028"} {
		for _, place := range []string{"name", "target"} {
			q := *p
			c := Change{Kind: "group", Action: "create", Target: "ok", Op: &Op{Type: opGroupCreate, Name: "ok", ParentDN: domainDN}}
			if place == "name" {
				c.Op.ParentDN = "OU=" + bad + "," + domainDN
			} else {
				c.Target = bad
			}
			q.Changes = []Change{c}
			if err := EmitPS1(&q, &bytes.Buffer{}); err == nil {
				t.Errorf("%s %q accepted", place, bad)
			}
		}
	}
	if got := psq("a'b\u2018c\u2019d\u201ae\u201bf"); got != "'a''b\u2018\u2018c\u2019\u2019d\u201a\u201ae\u201b\u201bf'" {
		t.Fatalf("psq = %q", got)
	}
}

func TestUninstallReverseOrder(t *testing.T) {
	e := newEnv(t)
	st, err := state.OpenApply(filepath.Join(t.TempDir(), "apply.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e.reg = st
	g := e.ad.AddGroupNamed("PSO-Rotate", usersCN)
	if err := st.Register(KindGroup, "PSO-Rotate", g, true); err != nil {
		t.Fatal(err)
	}
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatal(err)
	}
	objs, _ := st.Registry()
	cs, err := Uninstall(st, e.host)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != len(objs) {
		t.Fatalf("%d changes for %d objects", len(cs), len(objs))
	}
	for i, c := range cs {
		o := objs[len(objs)-1-i]
		if c.Kind != o.Kind || c.Target != o.Name {
			t.Fatalf("change %d = %s %s, want %s %s", i, c.Kind, c.Target, o.Kind, o.Name)
		}
	}
	if cs[0].Kind != KindService || cs[0].Target != AuditService || cs[0].Action != "delete" {
		t.Fatalf("first removal %+v", cs[0])
	}
	if last := cs[len(cs)-1]; last.Kind != KindGroup || last.Target != "PSO-Rotate" || last.Action != "keep" {
		t.Fatalf("last %+v: the adopted group was registered first and is kept", last)
	}
	for _, c := range cs {
		if c.Kind == KindOU && c.Action != "keep" {
			t.Fatalf("OU not kept: %+v", c)
		}
		if c.Kind == KindGMSA && c.Action != "delete" {
			t.Fatalf("created gMSA not deleted: %+v", c)
		}
	}
	var b bytes.Buffer
	RenderChanges(&b, cs)
	golden(t, "uninstall.golden", b.Bytes())
}

func TestPlanFileRoundTrip(t *testing.T) {
	e := newEnv(t)
	p := e.build(t)
	path := filepath.Join(t.TempDir(), "p.json")
	if err := p.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	q, err := ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if i, ok := sameChanges(p.Changes, q.Changes); !ok || q.CfgHash != p.CfgHash || q.ADFingerprint != p.ADFingerprint {
		t.Fatalf("round trip differs at %d", i)
	}
	os.WriteFile(path, []byte(`{"format":1,"bogus":true}`), 0o600)
	if _, err := ReadFile(path); err == nil {
		t.Fatal("unknown field accepted")
	}
}

// TestApplySeedsTheLedgerModeOnCreateOnly: the config's enforcement.mode is
// written into audit.db when apply creates it, and never again; afterwards
// only `adhibp enforce` (or auto) changes the ledger's mode.
func TestApplySeedsTheLedgerModeOnCreateOnly(t *testing.T) {
	e := newEnv(t)
	e.cfg.Domains[0].Enforcement.Mode = "enforced"
	auditDB := `C:\ProgramData\adhibp\state\audit\audit.db`
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := e.host.Seeds[auditDB]; got != "enforced" {
		t.Fatalf("audit.db seeded with %q, want enforced", got)
	}
	if got, ok := e.host.Seeds[`C:\ProgramData\adhibp\state\sync\state.db`]; ok {
		t.Fatalf("state.db seeded with %q", got)
	}
	// A later config change re-plans nothing for audit.db: no reseed.
	e.cfg.Domains[0].Enforcement.Mode = "report-only"
	delete(e.host.Seeds, auditDB)
	p := e.build(t)
	if c := find(p, "path", "create", auditDB); c != nil {
		t.Fatalf("audit.db planned again: %+v", c)
	}
	if err := e.apply(t, p); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if got, ok := e.host.Seeds[auditDB]; ok {
		t.Fatalf("audit.db reseeded with %q", got)
	}
}

func TestSeedAuditMode(t *testing.T) {
	for _, m := range []string{"report-only", "auto", "enforced"} {
		t.Run(m, func(t *testing.T) {
			db, err := state.OpenAudit(filepath.Join(t.TempDir(), "audit.db"), false)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := seedAuditMode(db, m); err != nil {
				t.Fatal(err)
			}
			if got, _, _ := db.Mode(); string(got) != m {
				t.Fatalf("mode %s, want %s", got, m)
			}
		})
	}
	db, err := state.OpenAudit(filepath.Join(t.TempDir(), "audit.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := seedAuditMode(db, "bogus"); err == nil {
		t.Fatal("an invalid mode was seeded")
	}
}

// TestLayoutHasAdminOnlyCLIFolders: the CLI spools undelivered syslog
// events in spool\cli and writes its JSON lines to events\cli, both
// SYSTEM and Administrators only.
func TestLayoutHasAdminOnlyCLIFolders(t *testing.T) {
	for _, want := range []string{`C:\ProgramData\adhibp\spool\cli`, `C:\ProgramData\adhibp\events\cli`} {
		var got *PathSpec
		for _, p := range layout(`C:\ProgramData\adhibp`) {
			if p.Path == want {
				p := p
				got = &p
			}
		}
		if got == nil || got.Init != InitDir {
			t.Fatalf("%s: %+v", want, got)
		}
		if got.SDDL != "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" {
			t.Fatalf("%s SDDL %q", want, got.SDDL)
		}
	}
}

func TestCheckAdminFolder(t *testing.T) {
	h := NewFakeHost()
	root := h.Root()
	dir := root + `\events\cli`
	h.Paths[root] = FakePath{Dir: true}
	h.Paths[root+`\events`] = FakePath{Dir: true}
	if err := CheckAdminFolder(h, dir); err == nil {
		t.Fatal("a missing folder passed")
	}
	h.Paths[dir] = FakePath{Dir: true}
	if err := CheckAdminFolder(h, dir); err != nil {
		t.Fatalf("trusted folder: %v", err)
	}
	for name, fp := range map[string]FakePath{
		"writer":    {Dir: true, Writers: []string{"S-1-5-21-1-2-3-1105"}},
		"reparse":   {Dir: true, Reparse: true},
		"owner":     {Dir: true, Owner: "S-1-5-21-1-2-3-1105"},
		"null dacl": {Dir: true, NullDACL: true},
		"file":      {},
	} {
		h.Paths[dir] = fp
		if err := CheckAdminFolder(h, dir); err == nil {
			t.Errorf("%s passed", name)
		}
	}
	// A reparse point higher up redirects the folder too.
	h.Paths[dir] = FakePath{Dir: true}
	h.Paths[root+`\events`] = FakePath{Dir: true, Reparse: true}
	if err := CheckAdminFolder(h, dir); err == nil {
		t.Error("reparse parent passed")
	}
}

// A v1 install names its PSOs freely (import-v1 reports "adopt pso <name>"):
// an unregistered PSO that already applies to the role's group is adopted,
// whatever its name, instead of a second PSO being created beside it.
func TestPlanAdoptsUnregisteredPSOAppliedToGroup(t *testing.T) {
	e := newEnv(t)
	f := e.ad
	f.AddGroupNamed("PSO-Rotate", usersCN)
	_, rot := e.cfg.Domain().ResolvedPolicies()
	f.AddPSO("Legacy-Rotate", psoSettings(rot), "CN=PSO-Rotate,"+usersCN)
	p := e.build(t)
	if c := find(p, "pso", "adopt", "Legacy-Rotate"); c == nil {
		t.Fatalf("Legacy-Rotate not adopted: %+v", p.Changes)
	}
	if c := find(p, "pso", "create", "PSO-Rotate"); c != nil {
		t.Fatalf("a second rotate PSO would be created: %+v", c)
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(f.AdminCalls, "create-pso:PSO-Rotate") {
		t.Fatalf("rotate PSO recreated: %v", f.AdminCalls)
	}
	if got := e.build(t); len(got.Changes) != 0 {
		t.Fatalf("plan after apply: %+v", got.Changes)
	}
}

func TestPlanRefusesTwoUnregisteredPSOsOnGroup(t *testing.T) {
	e := newEnv(t)
	f := e.ad
	f.AddGroupNamed("PSO-Rotate", usersCN)
	_, rot := e.cfg.Domain().ResolvedPolicies()
	s := psoSettings(rot)
	f.AddPSO("Old-A", s, "CN=PSO-Rotate,"+usersCN)
	s.Precedence++
	f.AddPSO("Old-B", s, "CN=PSO-Rotate,"+usersCN)
	_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
	if err == nil || !strings.Contains(err.Error(), "Old-A") || !strings.Contains(err.Error(), "Old-B") {
		t.Fatalf("err = %v, want both PSOs named", err)
	}
}

// Summary is Render's change lines without numbers, marks or details.
func TestSummaryMatchesRender(t *testing.T) {
	p := &Plan{Changes: []Change{
		{Kind: "gmsa", Action: "create", Target: "gmsa-hibp-sync$", NeedsDA: true, Detail: "KDS key ok"},
		{Kind: "path", Action: "ensure", Target: `C:\ProgramData\adhibp\admin`},
	}}
	if got, want := p.Summary(), "create gmsa gmsa-hibp-sync$\nensure path C:\\ProgramData\\adhibp\\admin\n"; got != want {
		t.Fatalf("Summary = %q, want %q", got, want)
	}
	var b strings.Builder
	if err := p.Render(&b); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(p.Summary()), "\n") {
		if !strings.Contains(b.String(), ". "+l) {
			t.Fatalf("Render lacks %q:\n%s", l, b.String())
		}
	}
	if (&Plan{}).Summary() != "" {
		t.Fatal("empty plan has a summary")
	}
}

// failReg fails every registration with err, as a distrusted registry would
// after earlier changes ran.
type failReg struct {
	*memReg
	err error
}

func (r failReg) Register(string, string, ad.GUID, bool) error { return r.err }

func TestApplyExecErrorMarksMidRunFailures(t *testing.T) {
	e := newEnv(t)
	p := e.build(t)
	reg := failReg{e.reg.(*memReg), ErrStalePlan}
	err := Apply(context.Background(), p, e.cfg, e.hash, e.ad, reg, e.host)
	if !errors.Is(err, ErrStalePlan) {
		t.Fatalf("err = %v", err)
	}
	var xe *ExecError
	if !errors.As(err, &xe) {
		t.Fatalf("mid-run stale error is not an *ExecError: %v", err)
	}

	// Refused before any change: not an ExecError.
	e2 := newEnv(t)
	p2 := e2.build(t)
	err = Apply(context.Background(), p2, e2.cfg, "different-hash", e2.ad, e2.reg, e2.host)
	if !errors.Is(err, ErrStalePlan) || errors.As(err, &xe) {
		t.Fatalf("pre-run err = %v (ExecError=%v)", err, errors.As(err, &xe))
	}
}

func TestPlanCreatesChannels(t *testing.T) {
	e := newEnv(t)
	p := e.build(t)
	for _, log := range []string{"adhibp-Operational", "adhibp-Admin"} {
		c := find(p, "eventlog", "create", log)
		if c == nil || c.Op.Type != opEventChannel || c.Op.Name != log {
			t.Fatalf("no create change for %s: %+v", log, c)
		}
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	if !e.host.Channels["adhibp-Operational"] || !e.host.Channels["adhibp-Admin"] {
		t.Fatalf("channels not registered: %v", e.host.Channels)
	}
	objs, _ := e.reg.Registry()
	var rows int
	for _, o := range objs {
		if o.Kind == KindEventChannel {
			rows++
		}
	}
	if rows != 2 {
		t.Fatalf("%d registry rows of kind eventchannel, want 2", rows)
	}
	if p2 := e.build(t); find(p2, "eventlog", "create", "adhibp-Operational") != nil || find(p2, "eventlog", "create", "adhibp-Admin") != nil {
		t.Fatalf("re-plan still creates channels:\n%s", render(p2))
	}
}

func TestPlanWarnsLegacy(t *testing.T) {
	const warn = "outputs.eventlog.legacy_application_log is true: events are written to both the Application log and adhibp-Operational; set it to false once SIEM collection reads adhibp-Operational"
	e := newEnv(t)
	if p := e.build(t); !hasWarning(p.Warnings, warn) {
		t.Fatalf("legacy on: warning missing: %v", p.Warnings)
	}
	src, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	off := strings.Replace(string(src), "eventlog: true", "eventlog: {enabled: true, legacy_application_log: false}", 1)
	if off == string(src) {
		t.Fatal("test config has no eventlog: true")
	}
	if err := os.WriteFile(e.cfgPath, []byte(off), 0o600); err != nil {
		t.Fatal(err)
	}
	e.load(t)
	if p := e.build(t); hasWarning(p.Warnings, "legacy_application_log") {
		t.Fatalf("legacy off: warning present: %v", p.Warnings)
	}
}

func TestUninstallRemovesChannels(t *testing.T) {
	e := newEnv(t)
	st, err := state.OpenApply(filepath.Join(t.TempDir(), "apply.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e.reg = st
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatal(err)
	}
	cs, err := Uninstall(st, e.host)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"adhibp-Operational": KindEventChannel, "adhibp-Admin": KindEventChannel, "adhibp": KindEventSource}
	for _, c := range cs {
		if k, ok := want[c.Target]; ok && c.Kind == k {
			if c.Action != "remove" {
				t.Errorf("%s: action %s, want remove", c.Target, c.Action)
			}
			delete(want, c.Target)
		}
	}
	if len(want) != 0 {
		t.Fatalf("uninstall plan does not list %v", want)
	}
}

// stagedAt is the reference time of the staged-change tests.
var stagedAt = time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)

// installedStaged applies the staging config (baseline min_length 15),
// then sets the live baseline PSO's min_length to 12 and returns a pending
// entry that stages 12 → 15 for two days after stagedAt.
func installedStaged(t *testing.T) (*env, ad.PSOInfo, stage.Entry) {
	t.Helper()
	e := newStagingEnv(t)
	withApplyDB(t, e)
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	p := e.setBaselineMinLength(t, 12)
	return e, p, stage.Entry{ID: "s20270110T090000-ab12", Due: stagedAt.Add(48 * time.Hour), Created: stagedAt,
		Caller: `CORP\alice`, Reason: "longer passwords", PSOs: []stage.PSOChange{{
			Role: "baseline", GUID: hex.EncodeToString(p.GUID[:]), Name: p.Name, DN: p.DN,
			Attrs:    []string{"msDS-MinimumPasswordLength"},
			Expected: ad.PSOSettings{MinLength: 12}, New: ad.PSOSettings{MinLength: 15}}}}
}

// setBaselineMinLength sets the live baseline PSO's min_length.
func (e *env) setBaselineMinLength(t *testing.T, n int) ad.PSOInfo {
	t.Helper()
	ctx := context.Background()
	all, err := e.ad.ListPSOs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range all {
		if p.Name == "PSO-Baseline" {
			p.Settings.MinLength = n
			if err := e.ad.UpdatePSO(ctx, p.DN, p.Settings); err != nil {
				t.Fatal(err)
			}
			return p
		}
	}
	t.Fatal("no PSO-Baseline")
	return ad.PSOInfo{}
}

func (e *env) buildOpts(t *testing.T, opts Options) *Plan {
	t.Helper()
	p, err := BuildWith(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host, opts)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return p
}

func TestPlanShowsStagedNotChange(t *testing.T) {
	e, pso, ent := installedStaged(t)
	opts := Options{Staged: []stage.Entry{ent}, Now: stagedAt}
	p := e.buildOpts(t, opts)
	if c := find(p, "pso", "update", pso.Name); c != nil {
		t.Fatalf("pending staged setting planned as a change: %+v", c)
	}
	want := "staged  pso PSO-Baseline  min_length 12 → 15 for " + ent.Due.Local().Format("2006-01-02 15:04 MST") + " (s20270110T090000-ab12)"
	if !slices.Equal(p.Staged, []string{want}) {
		t.Fatalf("staged lines %q, want %q", p.Staged, want)
	}
	var b bytes.Buffer
	p.Render(&b)
	if !strings.Contains(b.String(), want+"\n") {
		t.Fatalf("render lacks the staged line:\n%s", b.String())
	}
	for _, w := range p.Warnings {
		if strings.Contains(w, "staged") {
			t.Fatalf("warning %q", w)
		}
	}
	// apply re-plans with the same entries and time: no change, no write.
	if err := ApplyWith(context.Background(), p, e.cfg, e.hash, e.ad, e.reg, e.host, opts); err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if got, _ := e.ad.ReadPSOByGUID(context.Background(), pso.GUID); got.Settings.MinLength != 12 {
		t.Fatalf("min_length %d after apply, want 12", got.Settings.MinLength)
	}
	// Without staged entries the same state is an ordinary change.
	if find(e.build(t), "pso", "update", pso.Name) == nil {
		t.Fatal("no pso update without staged entries")
	}
}

// TestPlanStagedDueNotReverted: once due, until the result is imported, a
// live value equal to the expected or the staged value is no change; any
// other is planned against the config as usual.
func TestPlanStagedDueNotReverted(t *testing.T) {
	for _, c := range []struct {
		live   int
		change bool
	}{{15, false}, {12, false}, {13, true}} {
		e, pso, ent := installedStaged(t)
		e.setBaselineMinLength(t, c.live)
		p := e.buildOpts(t, Options{Staged: []stage.Entry{ent}, Now: ent.Due.Add(time.Minute)})
		ch := find(p, "pso", "update", pso.Name)
		if (ch != nil) != c.change {
			t.Fatalf("live %d: change %+v, want one: %t", c.live, ch, c.change)
		}
		if ch != nil && ch.Op.PSO.MinLength != 15 {
			t.Fatalf("live %d: planned min_length %d, want the config's 15", c.live, ch.Op.PSO.MinLength)
		}
		want := "staged  pso PSO-Baseline  min_length 12 → 15 (s20270110T090000-ab12) due, awaiting adhibp-pso"
		if !slices.Equal(p.Staged, []string{want}) {
			t.Fatalf("live %d: staged lines %q, want %q", c.live, p.Staged, want)
		}
	}
}

func TestPlanWarnsYAMLDiffersFromStaged(t *testing.T) {
	e, pso, ent := installedStaged(t)
	ent.PSOs[0].New.MinLength = 16
	p := e.buildOpts(t, Options{Staged: []stage.Entry{ent}, Now: stagedAt})
	want := "staged change s20270110T090000-ab12 sets min_length to 16, the config now says 15: cancel and re-stage to change it"
	if !slices.Contains(p.Warnings, want) {
		t.Fatalf("warnings %q, want %q", p.Warnings, want)
	}
	if find(p, "pso", "update", pso.Name) != nil {
		t.Fatal("the warning must not turn into a change")
	}
}

func TestPlanIncludeStaged(t *testing.T) {
	e, pso, ent := installedStaged(t)
	opts := Options{Staged: []stage.Entry{ent}, IncludeStaged: true, Now: stagedAt}
	p := e.buildOpts(t, opts)
	c := find(p, "pso", "update", pso.Name)
	if c == nil || c.Op.PSO.MinLength != 15 {
		t.Fatalf("no pso update to 15: %+v", c)
	}
	if !p.IncludeStaged || !slices.Equal(p.IncludedStaged, []string{ent.ID}) {
		t.Fatalf("included %t %q", p.IncludeStaged, p.IncludedStaged)
	}
	if !slices.Equal(p.Staged, []string{"staged  pso PSO-Baseline  min_length 12 → 15 included in this apply (s20270110T090000-ab12)"}) {
		t.Fatalf("staged lines %q", p.Staged)
	}
	// apply must be given the same choice.
	if err := ApplyWith(context.Background(), p, e.cfg, e.hash, e.ad, e.reg, e.host, Options{Staged: opts.Staged, Now: stagedAt}); !errors.Is(err, ErrStalePlan) {
		t.Fatalf("apply without include-staged: %v", err)
	}
	if err := ApplyWith(context.Background(), p, e.cfg, e.hash, e.ad, e.reg, e.host, opts); err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if got, _ := e.ad.ReadPSOByGUID(context.Background(), pso.GUID); got.Settings.MinLength != 15 {
		t.Fatalf("min_length %d after apply, want 15", got.Settings.MinLength)
	}
}

func TestDesiredCarriesStaged(t *testing.T) {
	e, _, ent := installedStaged(t)
	ctx := context.Background()
	d, err := DesiredState(ctx, e.cfg, e.ad, e.reg, e.host, 2, "cafe", Options{Staged: []stage.Entry{ent}, Now: stagedAt})
	if err != nil {
		t.Fatal(err)
	}
	var base drift.PSOWant
	for _, w := range d.PSOs {
		if w.Role == "baseline" {
			base = w
		} else if len(w.Staged) != 0 {
			t.Fatalf("rotate PSO has staged rows %+v", w.Staged)
		}
	}
	if base.Settings.MinLength != 12 {
		t.Fatalf("desired min_length %d, want the expected 12", base.Settings.MinLength)
	}
	if want := []drift.StagedWant{{Attr: "min_length", Value: "15", Due: ent.Due, ID: ent.ID}}; !slices.Equal(base.Staged, want) {
		t.Fatalf("staged rows %+v, want %+v", base.Staged, want)
	}
	// With no staged entries desired.json is what it was before staging.
	e.setBaselineMinLength(t, 15)
	marshal := func(opts Options) []byte {
		d, err := DesiredState(ctx, e.cfg, e.ad, e.reg, e.host, 2, "cafe", opts)
		if err != nil {
			t.Fatal(err)
		}
		d.Written = time.Time{}
		b, err := d.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	plain := marshal(Options{})
	if !bytes.Equal(plain, marshal(Options{Staged: nil, Now: stagedAt})) || bytes.Contains(plain, []byte(`"staged"`)) {
		t.Fatalf("desired.json changed without staged entries:\n%s", plain)
	}
}

// TestPlanWarnsStagedForRecreatedPSO: an entry staged for a PSO since
// deleted and recreated (another objectGUID) is ignored, with a warning.
func TestPlanWarnsStagedForRecreatedPSO(t *testing.T) {
	e, pso, ent := installedStaged(t)
	old := ad.GUID{0xAB, 0xCD}
	ent.PSOs[0].GUID = hex.EncodeToString(old[:])
	p := e.buildOpts(t, Options{Staged: []stage.Entry{ent}, Now: stagedAt})
	want := "staged change s20270110T090000-ab12 was staged for PSO PSO-Baseline (objectGUID " + old.String() +
		"), which no longer exists: it is ignored here and adhibp-pso will refuse it as drifted; cancel it (adhibp stage cancel s20270110T090000-ab12) and re-stage"
	if !slices.Contains(p.Warnings, want) {
		t.Fatalf("warnings %q, want %q", p.Warnings, want)
	}
	if c := find(p, "pso", "update", pso.Name); c == nil || c.Op.PSO.MinLength != 15 || len(p.Staged) != 0 {
		t.Fatalf("the entry was not ignored: change %+v, staged %q", c, p.Staged)
	}
	// The matching entry raises no such warning.
	ent.PSOs[0].GUID = hex.EncodeToString(pso.GUID[:])
	for _, w := range e.buildOpts(t, Options{Staged: []stage.Entry{ent}, Now: stagedAt}).Warnings {
		if strings.Contains(w, "no longer exists") {
			t.Fatalf("warning %q", w)
		}
	}
}
