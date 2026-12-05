package cli

import (
	"fmt"
	"io"

	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Enforce runs `adhibp enforce on|off|auto`. The audit ledger's mode is the
// only authority (design section 6.5): the config's enforcement.mode only
// seeds a new audit.db, and the sync service follows the ledger through
// snapshot.json, which this command refreshes.
func Enforce(args []string, out, errOut io.Writer) int {
	return runEnforce(args, defaultEnv(out, errOut))
}

func runEnforce(args []string, e *env) int {
	modes := map[string]state.Mode{"on": state.ModeEnforced, "off": state.ModeReportOnly, "auto": state.ModeAuto}
	if len(args) == 0 {
		return e.finish("enforce", usagef("usage: adhibp enforce on|off|auto -m <reason>"))
	}
	to, ok := modes[args[0]]
	if !ok {
		return e.finish("enforce", usagef("usage: adhibp enforce on|off|auto -m <reason>"))
	}
	var c common
	fs := e.newFlags("enforce " + args[0])
	c.add(fs, true)
	if _, err := parse(fs, args[1:]); err != nil {
		return 2
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("enforce", err)
	}
	db, err := c.openLedger(false)
	if err != nil {
		return e.finish("enforce", err)
	}
	defer db.Close()
	from, _, err := db.Mode()
	if err != nil {
		return e.finish("enforce", err)
	}
	caller := e.caller()
	if err := db.SetMode(to, caller, reason); err != nil {
		return e.finish("enforce", err)
	}
	e.send(events.EvEnforceMode, map[string]string{"from": string(from), "to": string(to), "caller": caller})
	e.adminAction("enforce_"+args[0], reason)
	fmt.Fprintf(e.out, "enforcement mode: %s -> %s\n", from, to)
	e.refreshSnapshot(&c, db)
	return 0
}

// refreshSnapshot republishes snapshot.json so the sync service follows the
// new mode at its next run. A failure is reported, not fatal: the ledger is
// already changed, and the next audit run writes the snapshot anyway.
func (e *env) refreshSnapshot(c *common, db *state.AuditDB) {
	gmsa := ""
	if cfg, _, err := c.loadConfig(); err == nil {
		gmsa = cfg.Domain().Identities.Sync.GMSA
	} else {
		fmt.Fprintf(e.errOut, "enforce: warning: config unreadable (%v); snapshot.json not refreshed, the sync follows the new mode after the next audit run\n", err)
		return
	}
	if err := service.RefreshSnapshot(c.paths(), gmsa, db, e.now()); err != nil {
		fmt.Fprintf(e.errOut, "enforce: warning: snapshot.json not refreshed (%v); the sync follows the new mode after the next audit run\n", err)
	}
}
