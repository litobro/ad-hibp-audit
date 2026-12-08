package plan

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

const gmsaSID = "S-1-5-21-1000-2000-3000-1500"

// trustedEnv is an env whose apply.db folder and file pass checkRegistry.
func trustedEnv(t *testing.T) *env {
	e := newEnv(t)
	e.trustRegistry()
	if tr, err := checkRegistry(e.host); err != nil || !tr.trusted {
		t.Fatalf("baseline not trusted: %+v %v", tr, err)
	}
	return e
}

func TestRegistrySideFilesChecked(t *testing.T) {
	db := applyDBPath(`C:\ProgramData\adhibp`)
	cases := map[string]FakePath{
		"untrusted owner":  {Owner: gmsaSID, SDDL: "O:" + gmsaSID + "D:"},
		"explicit entries": {SDDL: "O:S-1-5-32-544D:(A;;FA;;;AU)"},
		"untrusted writer": {SDDL: "O:S-1-5-32-544D:", Writers: []string{"S-1-5-11"}},
		"NULL DACL":        {SDDL: "O:S-1-5-32-544", NullDACL: true},
	}
	for name, side := range cases {
		for _, sfx := range sideFiles {
			e := trustedEnv(t)
			e.host.Paths[db+sfx] = side
			tr, err := checkRegistry(e.host)
			if err != nil || tr.trusted || !strings.Contains(tr.reason, "apply.db"+sfx) {
				t.Errorf("%s %s: %+v %v", name, sfx, tr, err)
				continue
			}
			p := e.build(t)
			if c := find(p, "path", "move-aside", db); c == nil {
				t.Errorf("%s %s: apply.db not moved aside", name, sfx)
			}
		}
	}
	// A clean side file (admin-owned, inherited ACL only) does not distrust.
	e := trustedEnv(t)
	e.host.Paths[db+"-journal"] = FakePath{SDDL: "O:S-1-5-32-544D:"}
	if tr, _ := checkRegistry(e.host); !tr.trusted {
		t.Fatalf("clean journal distrusted: %s", tr.reason)
	}
}

func TestRegistryNullDACLAndWritersDistrust(t *testing.T) {
	root := `C:\ProgramData\adhibp`
	mut := map[string]func(e *env){
		"admin NULL DACL": func(e *env) { p := e.host.Paths[adminDir(root)]; p.NullDACL = true; e.host.Paths[adminDir(root)] = p },
		"admin writer": func(e *env) {
			p := e.host.Paths[adminDir(root)]
			p.Writers = []string{"S-1-5-32-545"}
			e.host.Paths[adminDir(root)] = p
		},
		"apply.db NULL DACL": func(e *env) { e.host.Paths[applyDBPath(root)] = FakePath{SDDL: "O:S-1-5-32-544", NullDACL: true} },
		"apply.db inherited writer": func(e *env) {
			e.host.Paths[applyDBPath(root)] = FakePath{SDDL: "O:S-1-5-32-544D:", Writers: []string{"S-1-5-11"}}
		},
	}
	for name, m := range mut {
		e := trustedEnv(t)
		m(e)
		if tr, err := checkRegistry(e.host); err != nil || tr.trusted {
			t.Errorf("%s: trusted (%v)", name, err)
		}
		if _, err := Uninstall(e.reg, e.host); !errors.Is(err, ErrUntrustedRegistry) {
			t.Errorf("%s: uninstall err = %v", name, err)
		}
	}
}

func TestNormalizeSDKeepsNullDACLDistinct(t *testing.T) {
	null, _ := (&ad.SecurityDescriptor{Owner: "S-1-5-32-544"}).Marshal() // no DACL: NULL
	empty, _ := (&ad.SecurityDescriptor{Owner: "S-1-5-32-544", DACL: &ad.ACL{}}).Marshal()
	n1, err := normalizeSD(null, true)
	if err != nil {
		t.Fatal(err)
	}
	n2, _ := normalizeSD(empty, true)
	if bytes.Equal(n1, n2) {
		t.Fatal("NULL DACL normalizes like an empty DACL")
	}
	if isNull, _ := isNullDACL(null); !isNull {
		t.Fatal("NULL DACL not detected")
	}
	if isNull, _ := isNullDACL(empty); isNull {
		t.Fatal("empty DACL reported as NULL")
	}
}

func TestApplyRegistryFlushGuards(t *testing.T) {
	setup := func(t *testing.T) (*FakeHost, *ApplyRegistry, string) {
		h := NewFakeHost()
		root := realRoot(t, h)
		h.Paths[adminDir(root)] = FakePath{Dir: true, SDDL: adminSDDL}
		r, err := NewApplyRegistry(applyDBPath(root), h)
		if err != nil {
			t.Fatal(err)
		}
		return h, r, applyDBPath(root)
	}
	t.Run("side file blocks create", func(t *testing.T) {
		_, r, p := setup(t)
		os.WriteFile(p+"-journal", []byte("planted"), 0o600)
		if err := r.Register(KindGMSA, "a$", ad.GUID{1}, false); !errors.Is(err, ErrUntrustedRegistry) {
			t.Fatalf("err = %v", err)
		}
		if _, err := os.Stat(p); err == nil {
			t.Fatal("apply.db created next to a planted journal")
		}
	})
	t.Run("untrusted admin folder blocks create", func(t *testing.T) {
		for name, dir := range map[string]FakePath{
			"owner":    {Dir: true, Owner: gmsaSID, SDDL: adminSDDL},
			"ACL":      {Dir: true, SDDL: adminSDDL + "(A;OICI;FA;;;AU)"},
			"writer":   {Dir: true, SDDL: adminSDDL, Writers: []string{"S-1-5-11"}},
			"NULL":     {Dir: true, SDDL: "O:S-1-5-32-544", NullDACL: true},
			"unprotec": {Dir: true, SDDL: "O:BAD:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"},
		} {
			h, r, p := setup(t)
			h.Paths[adminDir(h.Root())] = dir
			if err := r.Register(KindGMSA, "a$", ad.GUID{1}, false); !errors.Is(err, ErrUntrustedRegistry) {
				t.Errorf("%s: err = %v", name, err)
			}
			if _, err := os.Stat(p); err == nil {
				t.Errorf("%s: apply.db created", name)
			}
		}
		h, r, _ := setup(t)
		h.Paths[adminDir(h.Root())] = FakePath{Dir: true, Reparse: true}
		if err := r.Register(KindGMSA, "a$", ad.GUID{1}, false); !errors.Is(err, ErrUntrustedPath) {
			t.Errorf("reparse: err = %v", err)
		}
	})
	t.Run("existing file re-verified before open", func(t *testing.T) {
		h, r, p := setup(t)
		if err := r.Register(KindGMSA, "a$", ad.GUID{1}, false); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(p)
		h.Paths[adminDir(h.Root())] = FakePath{Dir: true, SDDL: adminSDDL + "(A;OICI;FA;;;AU)"}
		if err := r.Register(KindGMSA, "b$", ad.GUID{2}, false); !errors.Is(err, ErrUntrustedRegistry) {
			t.Fatalf("write: err = %v", err)
		}
		if _, err := r.Registry(); !errors.Is(err, ErrUntrustedRegistry) {
			t.Fatalf("read: err = %v", err)
		}
		if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
			t.Fatal("apply.db modified after it stopped being trusted")
		}
	})
}

func TestInitDatabaseRaceDecision(t *testing.T) {
	db := `C:\R\state\sync\state.db`
	races := map[string]func(h *FakeHost, path string){
		"journal planted by the gMSA": func(h *FakeHost, path string) {
			h.mu.Lock()
			h.Paths[path+"-journal"] = FakePath{Owner: gmsaSID}
			h.mu.Unlock()
		},
		"file replaced": func(h *FakeHost, path string) {
			h.mu.Lock()
			h.Paths[path] = FakePath{ID: 999}
			h.mu.Unlock()
		},
		"owner changed": func(h *FakeHost, path string) {
			h.mu.Lock()
			p := h.Paths[path]
			p.Owner = gmsaSID
			h.Paths[path] = p
			h.mu.Unlock()
		},
	}
	for name, race := range races {
		h := NewFakeHost()
		h.InitRace = race
		if err := h.InitDatabase(db, DBState, ""); !errors.Is(err, ErrUntrustedPath) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	h := NewFakeHost()
	h.Paths[db+"-wal"] = FakePath{}
	if err := h.InitDatabase(db, DBState, ""); !errors.Is(err, ErrUntrustedPath) {
		t.Errorf("side file before open: err = %v", err)
	}
	ok := NewFakeHost()
	ok.InitRace = func(h *FakeHost, path string) { // SQLite's own WAL, admin-owned
		h.mu.Lock()
		h.Paths[path+"-wal"] = FakePath{}
		h.mu.Unlock()
	}
	if err := ok.InitDatabase(db, DBState, ""); err != nil {
		t.Fatalf("clean init: %v", err)
	}
}

// TestInitRaceNotRecorded: a failed init is not recorded, so the next plan
// does not keep the file (it needs --reset-ledger to move it aside).
func TestInitRaceNotRecorded(t *testing.T) {
	e := newEnv(t)
	e.host.InitRace = func(h *FakeHost, path string) {
		if strings.HasSuffix(path, `\audit.db`) {
			h.mu.Lock()
			h.Paths[path+"-journal"] = FakePath{Owner: gmsaSID}
			h.mu.Unlock()
		}
	}
	if err := e.apply(t, e.build(t)); !errors.Is(err, ErrUntrustedPath) {
		t.Fatalf("apply err = %v", err)
	}
	e.host.InitRace = nil
	// The planted journal fails the trust checks: the file is neither kept
	// nor replaced without --reset-ledger.
	if _, err := Build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host); !errors.Is(err, ErrLedgerReset) {
		t.Fatalf("plan: err = %v", err)
	}
	p, err := BuildWith(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host, Options{ResetLedger: true})
	if err != nil {
		t.Fatal(err)
	}
	if find(p, "path", "move-aside", e.host.Root()+`\state\audit\audit.db`) == nil {
		t.Fatalf("unrecorded database not moved aside: %+v", p.Changes)
	}
}
