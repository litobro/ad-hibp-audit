package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/syncer"
)

// Sync runs `adhibp sync reregister-ou <DN> -m <reason>`.
func Sync(args []string, out, errOut io.Writer) int { return runSync(args, defaultEnv(out, errOut)) }

// runSync handles the sync service's housekeeping. An include or exclude OU
// that is deleted and recreated with the same DN has a new objectGUID, so the
// sync refuses to run (the vanished OU is a safety stop) until an administrator
// confirms the new OU is the intended one.
func runSync(args []string, e *env) int {
	if len(args) == 0 || args[0] != "reregister-ou" {
		return e.finish("sync", usagef("usage: adhibp sync reregister-ou <DN> -m <reason>"))
	}
	var c common
	fs := e.newFlags("sync reregister-ou")
	c.add(fs, true)
	pos, err := parse(fs, args[1:])
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		return e.finish("sync", usagef("usage: adhibp sync reregister-ou <DN> -m <reason>"))
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("sync", err)
	}
	ctx := context.Background()
	cfg, _, _, err := c.loadConfig()
	if err != nil {
		return e.finish("sync", err)
	}
	dn, ok := configuredOU(cfg.Domain(), pos[0])
	if !ok {
		return e.finish("sync", fmt.Errorf("%q is not an include or exclude OU in the config", pos[0]))
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return e.finish("sync", err)
	}
	defer adm.Close()
	g, err := adm.GUIDOf(ctx, dn)
	if err != nil {
		return e.finish("sync", fmt.Errorf("resolve %s: %w", dn, err))
	}
	// state.db is created by apply, never by the CLI.
	if _, err := os.Stat(c.paths().StateDB()); err != nil {
		return e.finish("sync", fmt.Errorf("state.db not found at %s: has apply been run? (%w)", c.paths().StateDB(), err))
	}
	db, err := state.OpenState(c.paths().StateDB())
	if err != nil {
		return e.finish("sync", err)
	}
	defer db.Close()
	if err := db.Register(syncer.KindOU, dn, g, false); err != nil { // dn is spelled as in the config
		return e.finish("sync", err)
	}
	e.adminAction("sync_reregister_ou", reason)
	fmt.Fprintf(e.out, "OU %s registered with objectGUID %s\n", dn, g)
	return 0
}

func configuredOU(d *config.Domain, dn string) (string, bool) {
	for _, s := range d.Shadow {
		for _, l := range [][]config.OURef{s.Include, s.Exclude} {
			for _, o := range l {
				if strings.EqualFold(o.OU, dn) {
					return o.OU, true
				}
			}
		}
	}
	return "", false
}
