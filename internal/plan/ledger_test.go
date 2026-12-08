package plan

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const (
	ledgerRoot  = `C:\ProgramData\adhibp`
	ledgerAudit = ledgerRoot + `\state\audit\audit.db`
	ledgerState = ledgerRoot + `\state\sync\state.db`
	ledgerSync  = ledgerRoot + `\state\sync`
)

// installedLostRegistry is a host after a complete apply whose services have
// written relay.cursor and smtp.secret (owned by the sync gMSA, inheriting
// their folder's ACL), and whose registry has then been lost: apply.db is
// gone, so nothing is recorded.
func installedLostRegistry(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	syncSID, err := e.ad.SIDOf(context.Background(), "gmsa-hibp-sync$")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{`\relay.cursor`, `\smtp.secret`} {
		e.host.Paths[ledgerSync+f] = FakePath{Owner: syncSID, SDDL: "O:" + syncSID + "D:"}
	}
	e.reg = &memReg{}
	e.host.Seeds = nil
	return e
}

func buildWith(e *env, opts Options) (*Plan, error) {
	return BuildWith(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host, opts)
}

// TestLedgerReadoptedWhenRegistryLost: with no record in apply.db, a ledger
// that passes the direct trust checks is adopted and kept, with its mode.
func TestLedgerReadoptedWhenRegistryLost(t *testing.T) {
	e := installedLostRegistry(t)
	e.cfg.Domains[0].Enforcement.Mode = "enforced" // must not reseed the ledger
	p := e.build(t)
	for _, c := range p.Changes {
		if c.Action == "move-aside" || (c.Action == "create" && c.Kind == "path") || c.Op.Type == opInitDB {
			t.Errorf("ledger not kept: %s %s %s", c.Action, c.Kind, c.Target)
		}
	}
	for _, db := range []string{ledgerAudit, ledgerState} {
		if find(p, "path", "adopt", db) == nil {
			t.Errorf("%s not re-adopted: %+v", db, p.Changes)
		}
	}
	for _, w := range p.Warnings {
		if strings.Contains(w, "discards") {
			t.Errorf("reset warning on a kept ledger: %s", w)
		}
	}
	if err := e.apply(t, p); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(e.host.Seeds) != 0 {
		t.Fatalf("ledger reseeded: %v", e.host.Seeds)
	}
	for _, f := range []string{ledgerAudit, ledgerState, ledgerSync + `\relay.cursor`, ledgerSync + `\smtp.secret`} {
		if _, ok := e.host.Paths[f]; !ok {
			t.Errorf("%s moved", f)
		}
	}
	if again := e.build(t); len(again.Changes) != 0 {
		t.Fatalf("did not converge: %+v", again.Changes)
	}
	// Re-adopted is adopted: uninstall leaves the ledger in place.
	cs, err := Uninstall(e.reg, e.host)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if c.Target == ledgerAudit && c.Action != "keep" {
			t.Fatalf("uninstall would %s the re-adopted ledger", c.Action)
		}
	}
}

// TestUntrustedLedgerRefused: a ledger file that fails the trust checks is
// neither kept nor discarded without --reset-ledger.
func TestUntrustedLedgerRefused(t *testing.T) {
	cases := map[string]func(e *env){
		"audit.db owned by a gMSA": func(e *env) {
			e.host.Paths[ledgerAudit] = FakePath{Owner: gmsaSID, SDDL: "O:" + gmsaSID + "D:"}
		},
		"audit.db with explicit entries": func(e *env) {
			e.host.Paths[ledgerAudit] = FakePath{SDDL: "O:S-1-5-32-544D:(A;;FA;;;AU)"}
		},
		"audit.db writable by others": func(e *env) {
			e.host.Paths[ledgerAudit] = FakePath{SDDL: "O:S-1-5-32-544D:", Writers: []string{"S-1-5-11"}}
		},
		"audit.db journal owned by a gMSA": func(e *env) {
			e.host.Paths[ledgerAudit+"-journal"] = FakePath{Owner: gmsaSID, SDDL: "O:" + gmsaSID + "D:"}
		},
		"state.db owned by a gMSA": func(e *env) {
			e.host.Paths[ledgerState] = FakePath{Owner: gmsaSID, SDDL: "O:" + gmsaSID + "D:"}
		},
		"relay.cursor owned by another account": func(e *env) {
			e.host.Paths[ledgerSync+`\relay.cursor`] = FakePath{Owner: "S-1-5-21-1000-2000-3000-4242", SDDL: "O:S-1-5-21-1000-2000-3000-4242D:"}
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			e := installedLostRegistry(t)
			mut(e)
			_, err := buildWith(e, Options{})
			if !errors.Is(err, ErrLedgerReset) || !strings.Contains(err.Error(), "--reset-ledger") || !strings.Contains(err.Error(), "discard") {
				t.Fatalf("plan: err = %v", err)
			}
			if strings.Contains(name, "audit.db") && !strings.Contains(err.Error(), "flags, exceptions, offences and the enforcement mode") {
				t.Fatalf("plan error does not say what is lost: %v", err)
			}
			calls := len(e.host.Calls)
			if err := e.apply(t, &Plan{Format: planFormat, CfgHash: e.hash, DC: e.ad.Server()}); !errors.Is(err, ErrLedgerReset) {
				t.Fatalf("apply: err = %v", err)
			}
			if len(e.host.Calls) != calls {
				t.Fatalf("apply changed the host: %v", e.host.Calls[calls:])
			}
		})
	}
}

// TestResetLedgerMovesAsideAndWarns: --reset-ledger moves an untrusted
// ledger aside, says what that discards, and must be given to apply too.
func TestResetLedgerMovesAsideAndWarns(t *testing.T) {
	e := installedLostRegistry(t)
	e.host.Paths[ledgerAudit] = FakePath{Owner: gmsaSID, SDDL: "O:" + gmsaSID + "D:"}
	p, err := buildWith(e, Options{ResetLedger: true})
	if err != nil {
		t.Fatal(err)
	}
	if !p.ResetLedger {
		t.Fatal("plan does not record --reset-ledger")
	}
	c := find(p, "path", "move-aside", ledgerAudit)
	if c == nil || !c.Op.Ledger {
		t.Fatalf("audit.db not moved aside as a ledger: %+v", c)
	}
	if find(p, "path", "create", ledgerAudit) == nil {
		t.Fatal("no new audit.db")
	}
	if find(p, "path", "move-aside", ledgerState) != nil {
		t.Fatal("trusted state.db moved aside")
	}
	if got := p.ResetsLedger(); len(got) != 1 || got[0] != ledgerAudit {
		t.Fatalf("ResetsLedger = %v", got)
	}
	warned := false
	for _, w := range p.Warnings {
		warned = warned || strings.Contains(w, "this discards flags, exceptions, offences and the enforcement mode")
	}
	if !warned {
		t.Fatalf("no reset warning: %v", p.Warnings)
	}
	var out strings.Builder
	p.Render(&out)
	if !strings.HasPrefix(out.String(), "!!!") || !strings.Contains(out.String(), "this discards flags, exceptions, offences and the enforcement mode") {
		t.Fatalf("no prominent warning:\n%s", out.String())
	}
	if err := ApplyWith(context.Background(), p, e.cfg, e.hash, e.ad, e.reg, e.host, Options{}); !errors.Is(err, ErrStalePlan) {
		t.Fatalf("apply without --reset-ledger: err = %v", err)
	}
	if err := ApplyWith(context.Background(), p, e.cfg, e.hash, e.ad, e.reg, e.host, Options{ResetLedger: true}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if e.host.Seeds[ledgerAudit] != "report-only" {
		t.Fatalf("new ledger seeds %v", e.host.Seeds)
	}
	if again := e.build(t); len(again.Changes) != 0 {
		t.Fatalf("did not converge: %+v", again.Changes)
	}
}

// TestOrphanSideFileNeedsNoReset: a -wal with no database holds no ledger;
// it is moved aside without --reset-ledger and without the warning.
func TestOrphanSideFileNeedsNoReset(t *testing.T) {
	e := newEnv(t)
	e.host.Paths[ledgerAudit+"-wal"] = FakePath{Owner: gmsaSID}
	p := e.build(t)
	c := find(p, "path", "move-aside", ledgerAudit)
	if c == nil || c.Op.Ledger {
		t.Fatalf("%+v", c)
	}
	if len(p.ResetsLedger()) != 0 {
		t.Fatal("orphan side file counted as a ledger reset")
	}
}
