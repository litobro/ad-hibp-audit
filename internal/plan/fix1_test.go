package plan

import (
	"context"
	"errors"
	"os"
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
	cs, _ := Uninstall(e.reg)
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
	e.host.Paths[root+`\state\names.key`] = FakePath{Generation: 1}
	// A registry read from that state.db must not be believed.
	e.reg.Register(KindGroup, "PSO-Rotate", ad.GUID{9}, true)
	p := e.build(t)
	if c := find(p, "path", "move-aside", sync+`\state.db`); c == nil {
		t.Fatalf("state.db not moved aside: %+v", p.Changes)
	}
	if c := find(p, "path", "regenerate", root+`\state\names.key`); c == nil || !c.Op.Regenerate {
		t.Fatal("names.key not regenerated")
	}
	var warned bool
	for _, w := range p.Warnings {
		warned = warned || strings.Contains(w, "registry in "+sync+" was not written by apply")
	}
	if !warned {
		t.Fatalf("untrusted registry not reported: %v", p.Warnings)
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.host.Paths[sync+`\state.db`]; ok {
		t.Fatal("state.db still in place")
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
	again := e.build(t)
	if find(again, "path", "regenerate", root+`\state\names.key`) != nil || find(again, "path", "move-aside", sync+`\state.db`) != nil {
		t.Fatal("regenerate or move-aside repeated after apply")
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
	if s := byPath[`C:\R\state\sync`]; !strings.Contains(strings.Join(s.Contents, ","), "state.db") || !strings.Contains(s.SDDL, "0x1301bf;;;{sync}") || strings.Contains(s.SDDL, "0x1301bf;;;{audit}") {
		t.Fatalf("state\\sync %+v", s)
	}
	if s := byPath[`C:\R\state\audit`]; !strings.Contains(strings.Join(s.Contents, ","), "audit.db") || strings.Contains(s.SDDL, "0x1301bf;;;{sync}") {
		t.Fatalf("state\\audit %+v", s)
	}
	if s := byPath[`C:\R\state`]; strings.Contains(s.SDDL, "0x1200ab") {
		t.Fatal("a gMSA can create files in state\\")
	}
}

func TestStateRegistryQueuesUntilFolderExists(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state", "sync")
	r := NewStateRegistry(filepath.Join(dir, "state.db"))
	if err := r.Register(KindGMSA, "a$", ad.GUID{1}, false); err != nil {
		t.Fatal(err)
	}
	if objs, _ := r.Registry(); len(objs) != 1 || len(r.Pending()) != 1 {
		t.Fatalf("queued: %v", objs)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(KindPath, dir, ad.GUID{}, false); err != nil {
		t.Fatal(err)
	}
	objs, err := r.Registry()
	if err != nil || len(objs) != 2 || objs[0].Name != "a$" || len(r.Pending()) != 0 {
		t.Fatalf("flushed: %v %v", objs, err)
	}
}
