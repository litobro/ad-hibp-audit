package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
)

// TestResetLedgerIsExplicit: after apply.db is lost, an audit.db that fails
// the trust checks makes plan and apply refuse; --reset-ledger -m moves it
// aside and records event 1900 reset_ledger.
func TestResetLedgerIsExplicit(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	if code := runApply(h.args("-m", "first install"), h.e); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if err := os.Remove(plan.ApplyDBPath(h.root)); err != nil {
		t.Fatal(err)
	}
	auditDB := h.root + `\state\audit\audit.db`
	h.host.Paths[auditDB] = plan.FakePath{Owner: "S-1-5-21-1000-2000-3000-4242", SDDL: "O:S-1-5-21-1000-2000-3000-4242D:"}

	h.reset()
	if code := runPlan(h.args(), h.e); code == 0 {
		t.Fatal("plan accepted an untrusted ledger")
	}
	if !strings.Contains(h.err.String(), "--reset-ledger") || !strings.Contains(h.err.String(), "discard") {
		t.Fatalf("stderr: %s", h.err.String())
	}
	h.reset()
	if code := runApply(h.args("-m", "repair registry"), h.e); code == 0 {
		t.Fatal("apply accepted an untrusted ledger")
	}
	if len(h.events) != 0 {
		t.Fatalf("a refused apply emitted %v", h.ids())
	}
	if _, ok := h.host.Paths[auditDB]; !ok {
		t.Fatal("audit.db moved without --reset-ledger")
	}

	h.reset()
	planFile := filepath.Join(t.TempDir(), "plan.json")
	if code := runPlan(h.args("--reset-ledger", "-out", planFile), h.e); code != 0 {
		t.Fatalf("plan --reset-ledger: exit %d: %s", code, h.err.String())
	}
	out := h.out.String()
	if !strings.HasPrefix(out, "!!!") || !strings.Contains(out, "this discards flags, exceptions, offences and the enforcement mode") ||
		!strings.Contains(out, "--reset-ledger -m <reason>") {
		t.Fatalf("plan output:\n%s", out)
	}
	h.reset()
	if code := runApply(h.args(planFile, "-m", "x"), h.e); code == 0 {
		t.Fatal("a --reset-ledger plan was applied without the flag")
	}
	h.reset()
	if code := runApply(h.args(planFile, "--reset-ledger"), h.e); code != 2 {
		t.Fatalf("--reset-ledger without -m: exit %d", code)
	}
	h.reset()
	if code := runApply(h.args(planFile, "--reset-ledger", "-m", "ledger owner changed by restore"), h.e); code != 0 {
		t.Fatalf("apply --reset-ledger: exit %d: %s", code, h.err.String())
	}
	if _, ok := h.host.Paths[auditDB]; ok && h.host.Paths[auditDB].Owner != "" {
		t.Fatal("untrusted audit.db still in place")
	}
	var reset *events.Event
	for i := range h.events {
		if h.events[i].ID == events.EvAdminAction && h.events[i].Fields["action"] == "reset_ledger" {
			reset = &h.events[i]
		}
	}
	if reset == nil || reset.Fields["reason"] != "ledger owner changed by restore" {
		t.Fatalf("no 1900 reset_ledger: %+v", h.events)
	}
}
