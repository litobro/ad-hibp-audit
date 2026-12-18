package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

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
	if err := e.refreshSnapshot(&c, db, to == state.ModeReportOnly, "enforce"); err != nil {
		if to == state.ModeReportOnly {
			fmt.Fprintf(e.errOut, "enforce: the ledger is now report-only, but snapshot.json could not be refreshed or removed: %v\n"+
				"enforce: the %s service may keep changing scope groups until the next audit run. Stop it now (sc stop %s), fix the problem and run this command again.\n",
				err, service.SyncServiceName, service.SyncServiceName)
		} else {
			fmt.Fprintf(e.errOut, "enforce: the ledger is now %s, but snapshot.json could not be refreshed: %v\n"+
				"enforce: the %s service stays in dry-run until the next audit run. Fix the problem and run this command again.\n",
				to, err, service.SyncServiceName)
		}
		return 1
	}
	return 0
}

// refreshSnapshot republishes snapshot.json so the sync service, which
// learns the mode only from it, follows the new mode at its next run. The
// ledger is already changed when this runs.
//
// For report-only (or a pause: removeOnFail) a failed refresh must not leave an older snapshot telling
// the sync to keep writing: the snapshot is removed instead, since a missing
// snapshot means a dry sync (the next audit run writes a new one). An error
// is returned only when the sync cannot be shown the new mode at all.
func (e *env) refreshSnapshot(c *common, db *state.AuditDB, removeOnFail bool, cmd string) error {
	err := func() error {
		cfg, _, _, err := c.loadConfig()
		if err != nil {
			return fmt.Errorf("config unreadable: %w", err)
		}
		return service.RefreshSnapshot(c.paths(), cfg.Domain().Identities.Sync.GMSA, db, e.now())
	}()
	if err == nil || !removeOnFail {
		return err
	}
	if rmErr := os.Remove(c.paths().Snapshot()); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return fmt.Errorf("%v; removing it failed too: %w", err, rmErr)
	}
	fmt.Fprintf(e.errOut, "%s: warning: snapshot.json could not be refreshed (%v), so it was removed: the %s service runs dry until the next audit run writes it again\n",
		cmd, err, service.SyncServiceName)
	return nil
}
