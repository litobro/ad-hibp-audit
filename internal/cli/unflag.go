package cli

import (
	"context"
	"fmt"
	"io"
	"strconv"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Unflag runs `adhibp unflag <user> -m <reason>`.
func Unflag(args []string, out, errOut io.Writer) int {
	return runUnflag(args, defaultEnv(out, errOut))
}

func runUnflag(args []string, e *env) int {
	var c common
	fs := e.newFlags("unflag")
	c.add(fs, true)
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		return e.finish("unflag", usagef("usage: adhibp unflag <user> -m <reason>"))
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("unflag", err)
	}
	ctx := context.Background()
	cfg, _, _, err := c.loadConfig()
	if err != nil {
		return e.finish("unflag", err)
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return e.finish("unflag", err)
	}
	defer adm.Close()
	u, err := findUser(ctx, adm, pos[0])
	if err != nil {
		return e.finish("unflag", err)
	}
	db, err := c.openLedger(false)
	if err != nil {
		return e.finish("unflag", err)
	}
	defer db.Close()
	fl, err := db.FlagOf(u.GUID)
	if err != nil {
		return e.finish("unflag", err)
	}
	if fl == nil || fl.Status == state.StatusClosed {
		return e.finish("unflag", fmt.Errorf("%s is not flagged", u.SAM))
	}
	rotateDN, err := adm.FindGroup(ctx, cfg.Domain().Policies.Rotate.Group)
	if err != nil {
		return e.finish("unflag", fmt.Errorf("find rotate group %s: %w", cfg.Domain().Policies.Rotate.Group, err))
	}
	if err := adm.RemoveMembers(ctx, rotateDN, []ad.GUID{u.GUID}); err != nil {
		return e.finish("unflag", fmt.Errorf("remove %s from %s: %w", u.SAM, cfg.Domain().Policies.Rotate.Group, err))
	}
	if err := db.CloseFlag(u.GUID, "admin_unflag"); err != nil {
		e.adminAction("unflag", reason, "user", u.SAM, "outcome", "partial")
		return e.finish("unflag", fmt.Errorf("%s was removed from the rotate group but the ledger could not be updated: %w", u.SAM, err))
	}
	e.send(events.EvCleared, map[string]string{
		"user": u.SAM, "pwdLastSet_original": strconv.FormatInt(fl.OrigPwdLastSet, 10), "reason": "admin_unflag",
	})
	e.adminAction("unflag", reason, "user", u.SAM)
	fmt.Fprintf(e.out, "%s unflagged\n", u.SAM)
	if u.PwdLastSet == 0 {
		// Left by unexpire_failed or a forced expiry: unflag does not and
		// cannot restore the old pwdLastSet.
		fmt.Fprintf(e.out, "note: %s's password is still expired (pwdLastSet = 0): the user must change it at next sign-in; unflag does not undo that\n", u.SAM)
	}
	return 0
}
