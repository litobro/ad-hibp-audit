package cli

import (
	"fmt"
	"io"

	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Enforce runs `adhibp enforce on|off`.
func Enforce(args []string, out, errOut io.Writer) int {
	return runEnforce(args, defaultEnv(out, errOut))
}

func runEnforce(args []string, e *env) int {
	if len(args) == 0 || (args[0] != "on" && args[0] != "off") {
		return e.finish("enforce", usagef("usage: adhibp enforce on|off -m <reason>"))
	}
	to := state.ModeEnforced
	if args[0] == "off" {
		to = state.ModeReportOnly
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
	e.adminAction("enforce "+args[0], reason)
	fmt.Fprintf(e.out, "enforcement mode: %s -> %s\n", from, to)
	return 0
}
