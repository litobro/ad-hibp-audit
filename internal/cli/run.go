package cli

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/service"
)

// Run runs `adhibp run sync|hashes|audit`.
func Run(args []string, out, errOut io.Writer) int { return runRun(args, defaultEnv(out, errOut)) }

func runRun(args []string, e *env) int {
	const usage = "usage: adhibp run sync|hashes|audit -m <reason> [--outside-window] [--allow-unreadable-current]"
	if len(args) == 0 || (args[0] != "sync" && args[0] != "hashes" && args[0] != "audit") {
		return e.finish("run", usagef("%s", usage))
	}
	job := args[0]
	var c common
	var outside, allowUnreadable bool
	fs := e.newFlags("run " + job)
	c.add(fs, true)
	switch job {
	case "audit":
		fs.BoolVar(&outside, "outside-window", false, "run even though audit.window is closed (needs -m); the audit service honours it once, for an hour at most")
	case "hashes":
		fs.BoolVar(&allowUnreadable, "allow-unreadable-current", false, "update even though the current store cannot be read, so the 90% shrink check has no baseline")
	}
	if _, err := parse(fs, args[1:]); err != nil {
		return 2
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("run", err)
	}
	cfg, _, _, err := c.loadConfig()
	if err != nil {
		return e.finish("run", err)
	}
	if job != "audit" {
		return e.runViaService(&c, job, allowUnreadable, reason)
	}
	return e.runAudit(&c, cfg, outside, reason)
}

// runViaService asks the sync service, under its own identity, to run a job.
// The service records the pipe caller and emits event 1900 itself.
func (e *env) runViaService(c *common, job string, allowUnreadable bool, reason string) int {
	_, err := e.askWithStart(service.Request{Op: service.OpRunJob, Job: job, AllowUnreadableCurrent: allowUnreadable, Reason: reason})
	if err != nil {
		return e.finish("run", fmt.Errorf("%s: %w", job, err))
	}
	fmt.Fprintf(e.out, "%s started by %s; follow it with adhibp status\n", job, service.SyncServiceName)
	return 0
}

// runAudit starts the audit service. Outside audit.window it first writes the
// one-shot override the service reads (state\audit\override.json); the
// service still validates it as untrusted input.
func (e *env) runAudit(c *common, cfg *config.Config, outside bool, reason string) int {
	ctx := context.Background()
	loc, err := service.Location(cfg)
	if err != nil {
		return e.finish("run", err)
	}
	win := service.AuditWindow(cfg.Domain(), loc)
	var kv []string
	if !win.Contains(e.now()) {
		if !outside {
			return e.finish("run", usagef("audit.window %s is closed: wait for it, or pass --outside-window -m <reason>", cfg.Domain().Audit.Window))
		}
		ov, err := service.NewOverride(reason, e.caller(), e.now())
		if err != nil {
			return e.finish("run", err)
		}
		path := c.paths().Override()
		if err := service.WriteOverride(path, ov); err != nil {
			return e.finish("run", fmt.Errorf("write the override: %w", err))
		}
		defer func() {
			// Withdraw it if the service could not be started.
			if e.startErr != nil {
				os.Remove(path)
			}
		}()
		kv = []string{"detail", "outside_window"}
	}
	if err := e.startAudit(ctx); err != nil {
		e.startErr = err
		return e.finish("run", fmt.Errorf("start %s: %w", service.AuditServiceName, err))
	}
	e.adminAction("run_audit", reason, kv...)
	fmt.Fprintf(e.out, "%s started; follow it with adhibp status\n", service.AuditServiceName)
	return 0
}

// Hashes runs `adhibp hashes update`, the same job as `run hashes`.
func Hashes(args []string, out, errOut io.Writer) int {
	return runHashesCmd(args, defaultEnv(out, errOut))
}

func runHashesCmd(args []string, e *env) int {
	if len(args) == 0 || args[0] != "update" {
		return e.finish("hashes", usagef("usage: adhibp hashes update -m <reason> [--allow-unreadable-current]"))
	}
	return runRun(append([]string{"hashes"}, args[1:]...), e)
}
