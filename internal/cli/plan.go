package cli

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Plan runs `adhibp plan`.
func Plan(args []string, out, errOut io.Writer) int { return runPlan(args, defaultEnv(out, errOut)) }

func runPlan(args []string, e *env) int {
	var c common
	var outFile string
	var force, reset, include bool
	fs := e.newFlags("plan")
	c.add(fs, false)
	fs.StringVar(&outFile, "out", "", "save the plan to this file for apply")
	fs.BoolVar(&force, "force-adopt", false, "plan to adopt managed paths whose owner is not SYSTEM or Administrators")
	fs.BoolVar(&reset, "reset-ledger", false, "plan to move aside service data files (audit.db, state.db, relay.cursor, smtp.secret) that fail the trust checks; discards the audit ledger")
	fs.BoolVar(&include, "include-staged", false, "plan staged PSO changes now, as the config says; apply cancels them (policies.staging)")
	if _, err := parse(fs, args); err != nil {
		return 2
	}
	ctx := context.Background()
	cfg, raw, hash, err := c.loadConfig()
	if err != nil {
		return e.finish("plan", err)
	}
	// A database a newer build migrated is refused here, not read past: an
	// older build's plan failing is how upgrade --rollback learns this
	// build cannot run on the current state. (apply.db is checked when the
	// registry is read.)
	if err := state.CheckStateSchema(c.paths().StateDB()); err != nil {
		return e.finish("plan", err)
	}
	if err := state.CheckAuditSchema(c.paths().AuditDB()); err != nil {
		return e.finish("plan", err)
	}
	e.importOrWarn(ctx, &c, "plan")
	staged, err := stagedEntries(cfg, c.paths())
	if err != nil {
		return e.finish("plan", err)
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return e.finish("plan", err)
	}
	defer adm.Close()
	host, err := e.newHost(c.root)
	if err != nil {
		return e.finish("plan", err)
	}
	reg, err := registry(host)
	if err != nil {
		return e.finish("plan", err)
	}
	p, err := plan.BuildWith(ctx, cfg, hash, adm, reg, host, plan.Options{ForceAdopt: force, ResetLedger: reset,
		Staged: staged, IncludeStaged: include, Now: e.now()})
	if err != nil {
		return e.finish("plan", err)
	}
	e.maybeBaseline(reg, p, raw, hash)
	if err := p.Render(e.out); err != nil {
		return e.finish("plan", err)
	}
	sayConfigDiffers(e.out, reg, p, raw)
	warnModeMismatch(e.out, &c, cfg.Domain().Enforcement.Mode)
	warnStagedWhileOff(e.out, cfg, c.paths())
	if outFile != "" {
		if err := p.WriteFile(outFile); err != nil {
			return e.finish("plan", err)
		}
		flags := ""
		if force {
			flags += " --force-adopt"
		}
		if reset {
			flags += " --reset-ledger"
		}
		if include {
			flags += " --include-staged"
		}
		fmt.Fprintf(e.out, "plan saved to %s; apply it with: adhibp apply %s%s -m <reason>\n", outFile, outFile, flags)
	}
	return 0
}

// warnModeMismatch tells the administrator when the config's
// enforcement.mode differs from the audit ledger's. The ledger is the only
// authority (design section 6.5); the config only seeds a new audit.db, so
// editing it never changes the mode of an installed system. Without a
// readable ledger there is nothing to compare.
func warnModeMismatch(out io.Writer, c *common, cfgMode string) {
	db, err := c.openLedger(true)
	if err != nil {
		return
	}
	defer db.Close()
	m, _, err := db.Mode()
	if err != nil || string(m) == cfgMode {
		return
	}
	fmt.Fprintf(out, "\nwarning: the config's enforcement.mode is %s but the audit ledger's mode is %s.\n"+
		"  The ledger wins: the config only seeds a new audit.db. Change the mode with\n"+
		"  adhibp enforce on|off|auto -m <reason>, or edit the config to match.\n", cfgMode, m)
}

// warnStagedWhileOff tells the administrator when staged.json still holds
// entries but policies.staging is off: adhibp-pso then applies nothing.
func warnStagedWhileOff(out io.Writer, cfg *config.Config, paths service.Paths) {
	if cfg.Domain().Policies.Staging {
		return
	}
	s, err := stage.ReadStaged(paths.PSOStaged())
	if err != nil || len(s.Entries) == 0 {
		return
	}
	fmt.Fprintf(out, "\nwarning: staged.json holds %d staged change(s) but policies.staging is off: they will not be applied; cancel them (re-enable staging, then adhibp stage cancel) or delete the file\n", len(s.Entries))
}

// Uninstall runs `adhibp uninstall --plan`.
func Uninstall(args []string, out, errOut io.Writer) int {
	return runUninstall(args, defaultEnv(out, errOut))
}

func runUninstall(args []string, e *env) int {
	var c common
	var list bool
	fs := e.newFlags("uninstall")
	c.add(fs, false)
	fs.BoolVar(&list, "plan", false, "list everything the tool created, in removal order")
	if _, err := parse(fs, args); err != nil {
		return 2
	}
	if !list {
		return e.finish("uninstall", usagef("only --plan is available: it lists what apply created, newest first; remove those objects by hand"))
	}
	host, err := e.newHost(c.root)
	if err != nil {
		return e.finish("uninstall", err)
	}
	reg, err := registry(host)
	if err != nil {
		return e.finish("uninstall", err)
	}
	cs, err := plan.Uninstall(reg, host)
	if err != nil {
		return e.finish("uninstall", hintRegistry(err))
	}
	if err := plan.RenderChanges(e.out, cs); err != nil {
		return e.finish("uninstall", err)
	}
	for _, c := range cs {
		if c.Kind == plan.KindEventChannel {
			fmt.Fprintln(e.out, "The Event Log keeps the .evtx files of the adhibp logs open: they are released at the next reboot.")
			break
		}
	}
	return 0
}

// emitPS1 writes the plan as a script to path (0o600 is enough: it holds names, not secrets).
func emitPS1(p *plan.Plan, path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := plan.EmitPS1(p, f); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}
