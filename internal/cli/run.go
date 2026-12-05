package cli

import (
	"context"
	"fmt"
	"io"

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
		fs.BoolVar(&outside, "outside-window", false, "run even though audit.window is closed (needs -m); emits event 1900")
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
	cfg, _, err := c.loadConfig()
	if err != nil {
		return e.finish("run", err)
	}
	ctx := context.Background()
	action := "run " + job
	switch job {
	case "audit":
		loc, err := service.Location(cfg)
		if err != nil {
			return e.finish("run", err)
		}
		win := service.AuditWindow(cfg.Domain(), loc)
		if !win.Contains(e.now()) {
			if !outside {
				return e.finish("run", usagef("audit.window %s is closed: wait for it, or pass --outside-window -m <reason>", cfg.Domain().Audit.Window))
			}
			action += " --outside-window"
			fmt.Fprintln(e.errOut, "note: the audit service also enforces audit.window when it starts; if it records event 1302 it declined to run outside the window")
		}
		if err := e.startAudit(ctx); err != nil {
			return e.finish("run", fmt.Errorf("start %s: %w", service.AuditServiceName, err))
		}
		e.adminAction(action, reason)
		fmt.Fprintf(e.out, "%s started; follow it with adhibp status\n", service.AuditServiceName)
	default:
		if err := e.runJob(ctx, e, cfg, c.root, job, jobOptions{AllowUnreadableCurrent: allowUnreadable}); err != nil {
			return e.finish("run", err)
		}
		if allowUnreadable {
			action += " --allow-unreadable-current"
		}
		e.adminAction(action, reason)
		fmt.Fprintf(e.out, "%s finished\n", job)
	}
	return 0
}

// Hashes runs `adhibp hashes update`, the same job as `run hashes`.
func Hashes(args []string, out, errOut io.Writer) int {
	e := defaultEnv(out, errOut)
	if len(args) == 0 || args[0] != "update" {
		return e.finish("hashes", usagef("usage: adhibp hashes update -m <reason> [--allow-unreadable-current]"))
	}
	return runRun(append([]string{"hashes"}, args[1:]...), e)
}
