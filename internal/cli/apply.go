package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/litobro/ad-hibp-audit/internal/plan"
)

// hintRegistry adds the next step to the registry errors.
func hintRegistry(err error) error {
	switch {
	case errors.Is(err, plan.ErrUntrustedRegistry):
		return fmt.Errorf("%w\nhint: apply.db is not owned and writable only by SYSTEM and Administrators; run apply to move it aside and start a new registry", err)
	case errors.Is(err, plan.ErrRegistryUnusable):
		return fmt.Errorf("%w\nhint: apply moves an unusable apply.db aside; run adhibp apply", err)
	}
	return err
}

// Apply runs `adhibp apply`.
func Apply(args []string, out, errOut io.Writer) int { return runApply(args, defaultEnv(out, errOut)) }

func runApply(args []string, e *env) int {
	var c common
	var ps1 string
	var force, reset, include bool
	fs := e.newFlags("apply")
	c.add(fs, true)
	fs.StringVar(&ps1, "emit-ps1", "", "write an idempotent PowerShell script of the plan instead of applying it")
	fs.BoolVar(&force, "force-adopt", false, "adopt managed paths whose owner is not SYSTEM or Administrators")
	fs.BoolVar(&reset, "reset-ledger", false, "move aside service data files (audit.db, state.db, relay.cursor, smtp.secret) that fail the trust checks; discards the audit ledger (event 1900 reset_ledger)")
	fs.BoolVar(&include, "include-staged", false, "apply staged PSO changes now, as the config says, and cancel them (1900 stage_cancel)")
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) > 1 {
		return e.finish("apply", usagef("usage: adhibp apply [planfile] [--emit-ps1 out.ps1] [--force-adopt] [--reset-ledger] [--include-staged] -m <reason>"))
	}
	if ps1 != "" && include {
		return e.finish("apply", usagef("--emit-ps1 cannot be used with --include-staged: the script would apply the staged changes without cancelling them; apply them here, or leave them staged"))
	}
	var reason string
	if ps1 == "" { // emitting a script changes nothing
		if reason, err = needReason(c.reason); err != nil {
			return e.finish("apply", err)
		}
	}
	ctx := context.Background()
	cfg, raw, hash, err := c.loadConfig()
	if err != nil {
		return e.finish("apply", err)
	}
	if ps1 == "" { // emitting a script changes nothing
		e.importOrWarn(ctx, &c, "apply")
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return e.finish("apply", err)
	}
	defer adm.Close()
	host, err := e.newHost(c.root)
	if err != nil {
		return e.finish("apply", err)
	}
	reg, err := registry(host)
	if err != nil {
		return e.finish("apply", err)
	}
	// Read once: the plan and ApplyWith's re-plan must see the same
	// staged entries at the same time.
	staged, err := stagedEntries(cfg, c.paths())
	if err != nil {
		return e.finish("apply", err)
	}
	opts := plan.Options{ForceAdopt: force, ResetLedger: reset, Staged: staged, IncludeStaged: include, Now: e.now()}
	var p *plan.Plan
	if len(pos) == 1 {
		p, err = plan.ReadFile(pos[0])
	} else {
		p, err = plan.BuildWith(ctx, cfg, hash, adm, reg, host, opts)
	}
	if err != nil {
		return e.finish("apply", hintRegistry(err))
	}
	if ps1 != "" {
		if err := emitPS1(p, ps1); err != nil {
			return e.finish("apply", err)
		}
		fmt.Fprintf(e.out, "wrote %s (%d changes); it changes nothing until run\n", ps1, len(p.Changes))
		return 0
	}
	// The plan applied is the same as p (ApplyWith refuses otherwise), so
	// p says whether this apply discards service data files.
	resets := len(p.ResetsLedger()) > 0
	if err := plan.ApplyWith(ctx, p, cfg, hash, adm, reg, host, opts); err != nil {
		if errors.As(err, new(*plan.ExecError)) {
			// Changes may already have been made before the failure.
			e.adminAction("apply", reason, "outcome", "partial")
			if resets {
				e.adminAction("reset_ledger", reason, "outcome", "partial")
			}
		}
		if errors.Is(err, plan.ErrStalePlan) {
			fmt.Fprintln(e.errOut, "hint: the directory, host or config changed since the plan was made. If the services are already running, the sync service can change group whenChanged between plan and apply; run plan again, then apply.")
		}
		return e.finish("apply", hintRegistry(err))
	}
	fmt.Fprintf(e.out, "applied %d changes\n", len(p.Changes))
	e.pauseFileFromLedger(ctx, adm, cfg, host, &c)
	// The staged changes included are now applied: cancel them, so
	// adhibp-pso does not try them at their due time.
	var cancelErr error
	if len(p.IncludedStaged) > 0 {
		if cancelErr = e.cancelStaged(ctx, adm, cfg, host, c.paths(), p.IncludedStaged, "included in apply"); cancelErr != nil {
			if errors.As(cancelErr, new(*dueNotWrittenError)) {
				fmt.Fprintf(e.errOut, "apply: the staged changes %s are applied and cancelled; %v\n",
					strings.Join(p.IncludedStaged, ", "), cancelErr)
			} else {
				fmt.Fprintf(e.errOut, "apply: the staged changes %s are applied but could not be cancelled: %v; cancel them with adhibp stage cancel\n",
					strings.Join(p.IncludedStaged, ", "), cancelErr)
			}
		}
		opts.Staged = withoutEntries(opts.Staged, p.IncludedStaged)
	}
	// An install made before history existed records its config as a
	// baseline, only now that ApplyWith has checked the plan (a saved one
	// may be stale) and only when it changed nothing: with changes, this
	// apply's own version is version 1.
	if len(p.Changes) == 0 {
		e.maybeBaseline(reg, p, raw, hash)
	}
	// Record the bytes whose hash apply checked, then emit 1900 with the
	// version (none when nothing was written).
	id, recErr := e.recordApplied(ctx, reg, applied{kind: "apply", reason: reason, raw: raw, sha: hash, p: p})
	ver := ""
	if id > 0 {
		ver = strconv.FormatInt(id, 10)
	}
	desErr := e.desiredAfterApply(ctx, adm, reg, host, cfg, hash, id, recErr, opts)
	e.adminAction("apply", reason, "config_version", ver, "config_sha256", hash)
	if resets {
		e.adminAction("reset_ledger", reason)
	}
	if recErr == nil && (desErr != nil || cancelErr != nil) {
		return 1 // reported by desiredAfterApply or above
	}
	return e.finish("apply", recErr)
}
