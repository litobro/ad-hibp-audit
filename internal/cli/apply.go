package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/plan"
)

// pendingAdoptionsFile is written next to the config by import-v1 and
// consumed by apply. import-v1 must not touch apply.db: it lives in admin\,
// which apply creates and which has to pass the trust check first.
const pendingAdoptionsFile = "pending-adoptions.json"

type pendingAdoption struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	GUID string `json:"guid"`
}

func pendingPath(c *common) string {
	return filepath.Join(filepath.Dir(c.configPath()), pendingAdoptionsFile)
}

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
	var force bool
	fs := e.newFlags("apply")
	c.add(fs, true)
	fs.StringVar(&ps1, "emit-ps1", "", "write an idempotent PowerShell script of the plan instead of applying it")
	fs.BoolVar(&force, "force-adopt", false, "adopt managed paths whose owner is not SYSTEM or Administrators")
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) > 1 {
		return e.finish("apply", usagef("usage: adhibp apply [planfile] [--emit-ps1 out.ps1] -m <reason>"))
	}
	var reason string
	if ps1 == "" { // emitting a script changes nothing
		if reason, err = needReason(c.reason); err != nil {
			return e.finish("apply", err)
		}
	}
	ctx := context.Background()
	cfg, hash, err := c.loadConfig()
	if err != nil {
		return e.finish("apply", err)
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
	var p *plan.Plan
	if len(pos) == 1 {
		p, err = plan.ReadFile(pos[0])
	} else {
		p, err = plan.BuildWith(ctx, cfg, hash, adm, reg, host, plan.Options{ForceAdopt: force})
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
	if err := plan.ApplyWith(ctx, p, cfg, hash, adm, reg, host, plan.Options{ForceAdopt: force}); err != nil {
		if errors.Is(err, plan.ErrStalePlan) {
			fmt.Fprintln(e.errOut, "hint: the directory, host or config changed since the plan was made. If the services are already running, the sync service can change group whenChanged between plan and apply; run plan again, then apply.")
		}
		return e.finish("apply", hintRegistry(err))
	}
	// admin\ now exists and has passed the trust check: register what
	// import-v1 asked us to adopt.
	if err := registerPending(&c, reg); err != nil {
		return e.finish("apply", fmt.Errorf("applied, but registering the import-v1 adoptions failed: %w (apply again to retry)", err))
	}
	e.adminAction("apply", reason)
	fmt.Fprintf(e.out, "applied %d changes\n", len(p.Changes))
	return 0
}

// registerPending records the adoptions import-v1 left, deduplicated by
// object GUID, then removes the file.
func registerPending(c *common, reg plan.Registry) error {
	b, err := os.ReadFile(pendingPath(c))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []pendingAdoption
	if err := json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("%s: %w", pendingPath(c), err)
	}
	seen := map[string]bool{}
	for _, a := range list {
		g, err := ad.ParseGUIDString(a.GUID)
		if err != nil {
			return fmt.Errorf("%s: %w", pendingPath(c), err)
		}
		if seen[g.String()] {
			continue
		}
		seen[g.String()] = true
		if err := reg.Register(a.Kind, a.Name, g, true); err != nil {
			return err
		}
	}
	return os.Remove(pendingPath(c))
}
