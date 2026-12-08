package plan

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

func TestPlanRefusesShadowRotateAndPrivilegedGroups(t *testing.T) {
	t.Run("shadow is rotate", func(t *testing.T) {
		e := newEnv(t)
		e.cfg.Domains[0].Shadow[0].Group = "pso-rotate"
		_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
		if err == nil || !strings.Contains(err.Error(), "is the rotate group") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("adminCount", func(t *testing.T) {
		e := newEnv(t)
		e.ad.AddGroupNamed("PSO-Baseline", usersCN)
		e.ad.SetAdminCount("CN=PSO-Baseline," + usersCN)
		_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
		if err == nil || !strings.Contains(err.Error(), "privileged") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("privileged RID, registered", func(t *testing.T) {
		e := newEnv(t)
		g := e.ad.AddGroupNamed("PSO-Rotate", usersCN)
		e.ad.SetSIDFor("PSO-Rotate", "S-1-5-21-1000-2000-3000-512")
		e.reg.Register(KindGroup, "PSO-Rotate", g, true)
		e.trustRegistry()
		_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
		if err == nil || !strings.Contains(err.Error(), "privileged") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestNullDACLRefused(t *testing.T) {
	e := newEnv(t)
	dn := "CN=PSO-Rotate," + usersCN
	g := e.ad.AddGroupNamed("PSO-Rotate", usersCN)
	e.reg.Register(KindGroup, "PSO-Rotate", g, true)
	e.trustRegistry()
	e.ad.AddGMSA("gmsa-hibp-aud", nil)
	e.ad.SetSD(dn, &ad.SecurityDescriptor{Owner: "S-1-5-32-544"}) // NULL DACL
	if _, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host); !errors.Is(err, ad.ErrNilDACL) {
		t.Fatalf("plan: err = %v", err)
	}
	x := &executor{ctx: context.Background(), d: e.ad, reg: e.reg, host: e.host}
	c := Change{Kind: "ace", Action: "grant", Op: &Op{Type: opACE, ACE: &ACESpec{TargetDN: dn, Trustee: "gmsa-hibp-aud$",
		Right: "write member", Mask: ad.RightDSWriteProperty, ObjectType: ad.AttrMember}}}
	if err := x.run(c); !errors.Is(err, ad.ErrNilDACL) {
		t.Fatalf("apply: err = %v", err)
	}
	if len(e.ad.AdminCalls) != 0 {
		t.Fatalf("wrote: %v", e.ad.AdminCalls)
	}
}

func TestExecutorRegistersPresentACEAsAdopted(t *testing.T) {
	e := newEnv(t)
	aud := e.ad.AddGMSA("gmsa-hibp-aud", nil)
	spec := &ACESpec{TargetDN: staffOU, Trustee: "gmsa-hibp-aud$", Right: "write pwdLastSet on descendant users",
		Mask: ad.RightDSWriteProperty, ObjectType: ad.AttrPwdLastSet, InheritUsers: true}
	sd, _ := e.ad.ReadSD(context.Background(), staffOU)
	nsd, _ := sd.WithAddedACE(spec.ace(aud.SID))
	e.ad.WriteDACL(context.Background(), staffOU, nsd)
	e.ad.AdminCalls = nil
	x := &executor{ctx: context.Background(), d: e.ad, reg: e.reg, host: e.host}
	if err := x.run(Change{Kind: "ace", Op: &Op{Type: opACE, ACE: spec}}); err != nil {
		t.Fatal(err)
	}
	objs, _ := e.reg.Registry()
	if len(objs) != 1 || objs[0].Kind != KindACE || !objs[0].Adopted || len(e.ad.AdminCalls) != 0 {
		t.Fatalf("registry %+v, writes %v", objs, e.ad.AdminCalls)
	}
	cs, _ := Uninstall(e.reg, e.host)
	if cs[0].Action != "keep" {
		t.Fatalf("uninstall would remove a pre-existing ACE: %+v", cs[0])
	}
}

func TestGMSARetrieverDriftRewritten(t *testing.T) {
	e := newEnv(t)
	host, _ := e.ad.SIDOf(context.Background(), "PWAUDIT01$")
	syn := e.ad.AddGMSA("gmsa-hibp-sync", []string{host})
	e.ad.SetGMSAInexact("gmsa-hibp-sync$")
	p := e.build(t)
	c := find(p, "gmsa", "update", "gmsa-hibp-sync$")
	if c == nil || !strings.Contains(c.Detail, "rewritten in full") {
		t.Fatalf("no drift rewrite: %+v", c)
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	got, _ := e.ad.FindGMSA(context.Background(), syn.SAM)
	if !got.RetrieversExact {
		t.Fatal("membership not rewritten")
	}
	if find(e.build(t), "gmsa", "update", "gmsa-hibp-sync$") != nil {
		t.Fatal("drift reported again after rewrite")
	}
}

func TestPathsUntrustedOwnerAndReparse(t *testing.T) {
	root := `C:\ProgramData\adhibp`
	t.Run("untrusted owner refused", func(t *testing.T) {
		e := newEnv(t)
		e.host.Paths[root] = FakePath{Dir: true, Owner: "S-1-5-21-1000-2000-3000-1500"}
		_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
		if !errors.Is(err, ErrUntrustedPath) || !strings.Contains(err.Error(), "--force-adopt") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("force-adopt", func(t *testing.T) {
		e := newEnv(t)
		e.host.Paths[root] = FakePath{Dir: true, Owner: "S-1-5-21-1000-2000-3000-1500"}
		opts := Options{ForceAdopt: true}
		p, err := BuildWith(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host, opts)
		if err != nil {
			t.Fatal(err)
		}
		c := find(p, "path", "adopt", root)
		if c == nil || !c.Op.ForceAdopt || !strings.Contains(c.Detail, "FORCED") || !p.ForceAdopt {
			t.Fatalf("change %+v", c)
		}
		if err := ApplyWith(context.Background(), p, e.cfg, e.hash, e.ad, e.reg, e.host, opts); err != nil {
			t.Fatal(err)
		}
		if e.host.Paths[root].Owner != "S-1-5-32-544" {
			t.Fatal("owner not reset")
		}
	})
	t.Run("reparse point refused even with force", func(t *testing.T) {
		e := newEnv(t)
		e.host.Paths[root+`\state`] = FakePath{Dir: true, Reparse: true}
		_, err := BuildWith(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host, Options{ForceAdopt: true})
		if !errors.Is(err, ErrUntrustedPath) || !strings.Contains(err.Error(), "reparse") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("host re-checks at apply", func(t *testing.T) {
		h := NewFakeHost()
		h.Paths[root] = FakePath{Dir: true, Reparse: true}
		if err := h.EnsurePath(PathOp{Spec: PathSpec{Path: root, Init: InitDir}, ForceAdopt: true}, "O:BAD:P"); !errors.Is(err, ErrUntrustedPath) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestAdoptedFolderContentsMovedAsideAndKeyRegenerated(t *testing.T) {
	e := newEnv(t)
	root := e.host.Root()
	sync := root + `\state\sync`
	e.host.Paths[root] = FakePath{Dir: true}
	e.host.Paths[root+`\state`] = FakePath{Dir: true}
	e.host.Paths[sync] = FakePath{Dir: true}
	e.host.Paths[sync+`\state.db`] = FakePath{}
	e.host.Paths[sync+`\state.db-journal`] = FakePath{}
	e.host.Paths[sync+`\relay.cursor`] = FakePath{}
	e.host.Paths[root+`\state\names.key`] = FakePath{Generation: 1}
	// state.db and relay.cursor fail the trust checks (explicit entries):
	// replacing them needs --reset-ledger.
	if _, err := buildWith(e, Options{}); !errors.Is(err, ErrLedgerReset) {
		t.Fatalf("plan without --reset-ledger: err = %v", err)
	}
	opts := Options{ResetLedger: true}
	p, err := buildWith(e, opts)
	if err != nil {
		t.Fatal(err)
	}
	if c := find(p, "path", "move-aside", sync+`\state.db`); c == nil {
		t.Fatalf("state.db not moved aside: %+v", p.Changes)
	}
	if c := find(p, "path", "move-aside", sync+`\relay.cursor`); c == nil {
		t.Fatal("relay.cursor not moved aside")
	}
	// The folder's ACL is set before anything in it moves.
	idx := func(action, target string) int {
		for i, c := range p.Changes {
			if c.Action == action && c.Target == target {
				return i
			}
		}
		return -1
	}
	if a, m, c := idx("adopt", sync), idx("move-aside", sync+`\state.db`), idx("create", sync+`\state.db`); !(a >= 0 && a < m && m < c) {
		t.Fatalf("order adopt %d, move-aside %d, create %d", a, m, c)
	}
	if c := find(p, "path", "regenerate", root+`\state\names.key`); c == nil || !c.Op.Regenerate {
		t.Fatal("names.key not regenerated")
	}
	if err := ApplyWith(context.Background(), p, e.cfg, e.hash, e.ad, e.reg, e.host, opts); err != nil {
		t.Fatal(err)
	}
	var moved int
	for k := range e.host.Paths {
		if strings.Contains(k, `\state\sync\state.db`) && strings.Contains(k, ".preexisting-") {
			moved++
		}
	}
	if moved != 2 {
		t.Fatalf("want state.db and its journal moved, got %d", moved)
	}
	if e.host.Paths[root+`\state\names.key`].Generation != 2 {
		t.Fatal("names.key contents not replaced")
	}
	if again := e.build(t); len(again.Changes) != 0 {
		t.Fatalf("changes after apply: %+v", again.Changes)
	}
}

// TestDatabaseProvenance: a database apply.db records is kept while its
// owner is trusted; one that fails that needs --reset-ledger to be replaced.
func TestDatabaseProvenance(t *testing.T) {
	db := `C:\ProgramData\adhibp\state\audit\audit.db`
	t.Run("side file without main", func(t *testing.T) {
		e := newEnv(t)
		e.host.Paths[db+"-wal"] = FakePath{Owner: "S-1-5-21-1000-2000-3000-1500"}
		p := e.build(t)
		if find(p, "path", "move-aside", db) == nil || find(p, "path", "create", db) == nil {
			t.Fatalf("%+v", p.Changes)
		}
	})
	t.Run("recorded and trusted is kept", func(t *testing.T) {
		e := newEnv(t)
		if err := e.apply(t, e.build(t)); err != nil {
			t.Fatal(err)
		}
		e.host.Paths[db+"-wal"] = FakePath{Owner: "S-1-5-21-1000-2000-3000-1500"} // the audit gMSA's own WAL
		if p := e.build(t); len(p.Changes) != 0 {
			t.Fatalf("%+v", p.Changes)
		}
	})
	t.Run("recorded but owner changed", func(t *testing.T) {
		e := newEnv(t)
		if err := e.apply(t, e.build(t)); err != nil {
			t.Fatal(err)
		}
		e.host.Paths[db] = FakePath{Owner: "S-1-5-21-1000-2000-3000-1500"}
		if _, err := buildWith(e, Options{}); !errors.Is(err, ErrLedgerReset) {
			t.Fatalf("plan without --reset-ledger: err = %v", err)
		}
		p, err := buildWith(e, Options{ResetLedger: true})
		if err != nil {
			t.Fatal(err)
		}
		if c := find(p, "path", "move-aside", db); c == nil || !strings.Contains(c.Detail, "owned by") {
			t.Fatalf("%+v", p.Changes)
		}
	})
}

// TestApplyRegistryTrust: apply.db counts only in an admin-only folder.
func TestApplyRegistryTrust(t *testing.T) {
	e := newEnv(t)
	root := e.host.Root()
	g := e.ad.AddGroupNamed("PSO-Rotate", usersCN)
	e.reg.Register(KindGroup, "PSO-Rotate", g, true)
	e.trustRegistry()
	if find(e.build(t), "group", "adopt", "PSO-Rotate") != nil {
		t.Fatal("trusted registry not believed")
	}
	e.host.Paths[adminDir(root)] = FakePath{Dir: true, SDDL: adminSDDL + "(A;OICI;FA;;;AU)"} // widened
	p := e.build(t)
	if p.Changes[0].Target != adminDir(root) || p.Changes[1].Action != "move-aside" || p.Changes[1].Target != applyDBPath(root) {
		t.Fatalf("first changes %+v %+v", p.Changes[0], p.Changes[1])
	}
	if find(p, "group", "adopt", "PSO-Rotate") == nil {
		t.Fatal("distrusted registry was believed")
	}
}

func TestGroupsResolvedByNameNotRegistry(t *testing.T) {
	t.Run("GUID mismatch", func(t *testing.T) {
		e := newEnv(t)
		e.ad.AddGroupNamed("PSO-Rotate", usersCN)
		e.reg.Register(KindGroup, "PSO-Rotate", ad.GUID{0x77}, false)
		e.trustRegistry()
		_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
		if err == nil || !strings.Contains(err.Error(), "apply.db recorded") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("renamed", func(t *testing.T) {
		e := newEnv(t)
		g := e.ad.AddGroupNamed("PSO-Rotate-Old", usersCN)
		e.reg.Register(KindGroup, "PSO-Rotate", g, false)
		e.trustRegistry()
		_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
		if err == nil || !strings.Contains(err.Error(), "update the config") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("DnsAdmins", func(t *testing.T) {
		e := newEnv(t)
		e.cfg.Domains[0].Policies.Rotate.Group = "DnsAdmins"
		e.ad.AddGroupNamed("DnsAdmins", usersCN)
		_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
		if err == nil || !strings.Contains(err.Error(), "DnsAdmins") {
			t.Fatalf("err = %v", err)
		}
	})
	for _, rid := range []string{"520", "550"} {
		t.Run("RID "+rid, func(t *testing.T) {
			e := newEnv(t)
			e.ad.AddGroupNamed("PSO-Baseline", usersCN)
			e.ad.SetSIDFor("PSO-Baseline", "S-1-5-21-1000-2000-3000-"+rid)
			_, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host)
			if err == nil || !strings.Contains(err.Error(), "privileged") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestLayoutSeparatesWriters(t *testing.T) {
	l := layout(`C:\R`)
	byPath := map[string]PathSpec{}
	for _, p := range l {
		byPath[p.Path] = p
		if strings.Contains(p.Path, "-wal") || strings.Contains(p.Path, "-shm") || strings.Contains(p.Path, "-journal") || strings.Contains(p.SDDL, "(D;") {
			t.Errorf("side file or deny entry: %+v", p)
		}
	}
	if s := byPath[`C:\R\state\sync`]; s.DB != "state.db" || !strings.Contains(s.SDDL, "0x1301bf;;;{sync}") || strings.Contains(s.SDDL, "{audit}") {
		t.Fatalf("state\\sync %+v", s)
	}
	if s := byPath[`C:\R\state\audit`]; s.DB != "audit.db" || strings.Contains(s.SDDL, "0x1301bf;;;{sync}") || strings.Contains(s.SDDL, "OICI;0x1200a9;;;{sync}") {
		t.Fatalf("state\\audit %+v", s)
	}
	if s := byPath[`C:\R\admin`]; s.SDDL != "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" {
		t.Fatalf("admin %+v", s)
	}
	if s := byPath[`C:\R\state`]; strings.Contains(s.SDDL, "0x1200ab") {
		t.Fatal(`a gMSA can create files in state\`)
	}
}

// realRoot points h at a root under a temporary directory, so that
// applyDBPath(root) is a real file the registry can create (on Linux the
// Windows-style name is one file in that directory).
func realRoot(t *testing.T, h *FakeHost) string {
	h.RootDir = filepath.Join(t.TempDir(), "r")
	return h.RootDir
}

func TestApplyRegistryQueuesUntilFolderExists(t *testing.T) {
	h := NewFakeHost()
	root := realRoot(t, h)
	r, err := NewApplyRegistry(applyDBPath(root), h)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Register(KindGMSA, "a$", ad.GUID{1}, false); err != nil {
		t.Fatal(err)
	}
	if objs, _ := r.Registry(); len(objs) != 1 || len(r.Pending()) != 1 {
		t.Fatalf("queued: %v", objs)
	}
	h.Paths[adminDir(root)] = FakePath{Dir: true, SDDL: adminSDDL} // apply created admin\
	if err := r.Register(KindPath, adminDir(root), ad.GUID{}, false); err != nil {
		t.Fatal(err)
	}
	objs, err := r.Registry()
	if err != nil || len(objs) != 2 || objs[0].Name != "a$" || len(r.Pending()) != 0 {
		t.Fatalf("flushed: %v %v", objs, err)
	}
}

func TestNewApplyRegistryRequiresMatchingPath(t *testing.T) {
	h := NewFakeHost()
	if _, err := NewApplyRegistry(filepath.Join(t.TempDir(), "apply.db"), h); err == nil {
		t.Fatal("mismatched path accepted")
	}
	if _, err := NewApplyRegistry(applyDBPath(h.Root()), nil); err == nil {
		t.Fatal("nil host accepted")
	}
}

// TestEmitPS1DefinesHelpersBeforeUse: D (and the other helpers) must be
// defined before the first value that uses them.
func TestEmitPS1DefinesHelpersBeforeUse(t *testing.T) {
	e := newEnv(t)
	var b strings.Builder
	if err := EmitPS1(e.build(t), &b); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	def, use := strings.Index(s, "function D("), strings.Index(s, "(D '")
	if def < 0 || use < 0 || def > use {
		t.Fatalf("function D at %d, first use at %d", def, use)
	}
	for _, fn := range []string{"Get-AdhibpSid", "Resolve-AdhibpSddl", "Add-AdhibpAce", "Set-AdhibpPath", "Set-AdhibpService", "Move-AdhibpAside", "Set-AdhibpPso"} {
		if d, u := strings.Index(s, "function "+fn), strings.Index(s, "\n"+fn+" "); d < 0 || (u >= 0 && u < d) {
			t.Errorf("%s defined at %d, used at %d", fn, d, u)
		}
	}
	if !strings.Contains(s, "if ($null -eq $raw.DiscretionaryAcl) { throw") {
		t.Error("Add-AdhibpAce has no NULL DACL guard")
	}
}

// TestEmitPS1ParsesInPwsh parses the generated script with PowerShell when
// pwsh is installed (opt-in: skipped otherwise).
func TestEmitPS1ParsesInPwsh(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	e := newEnv(t)
	e.ad.SetKDSKeys()
	var b strings.Builder
	if err := EmitPS1(e.build(t), &b); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "install.ps1")
	os.WriteFile(f, []byte(b.String()), 0o600)
	cmd := `$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('` + f + `', [ref]$null, [ref]$e); if ($e) { $e | ForEach-Object { $_.ToString() }; exit 1 }`
	if out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", cmd).CombinedOutput(); err != nil {
		t.Fatalf("parse errors: %v\n%s", err, out)
	}
}
