package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Drift runs `adhibp drift`.
func Drift(args []string, out, errOut io.Writer) int { return runDrift(args, defaultEnv(out, errOut)) }

// adminHost adapts plan.Host to drift.HostReader for the administrator
// command, which also checks the rows the hourly identity cannot read.
type adminHost struct{ h plan.Host }

func adminHostReader(h plan.Host) drift.HostReader { return adminHost{h} }

func (a adminHost) Service(name string) (drift.ServiceWant, error) {
	s, ok, err := a.h.Service(name)
	if err != nil {
		return drift.ServiceWant{}, err
	}
	if !ok {
		return drift.ServiceWant{}, ad.ErrNotFound
	}
	sddl := s.SDDL
	if sddl != "" {
		if sddl, err = drift.NormalizeSDDL(sddl); err != nil {
			return drift.ServiceWant{}, err
		}
	}
	return drift.ServiceWant{Name: s.Name, Account: s.Account, StartType: string(s.StartType), Command: s.Command, SDDL: sddl}, nil
}

func (a adminHost) PathSDDL(path string) (string, error) {
	info, err := a.h.PathInfo(path)
	if err != nil {
		return "", err
	}
	if !info.Exists {
		return "", os.ErrNotExist
	}
	if info.Reparse {
		return "", drift.ErrReparsePoint
	}
	return drift.NormalizeSDDL(info.SDDL)
}

func (a adminHost) HasLogonRight(sid string) (bool, error) { return a.h.HasLogonRight(sid) }

func (a adminHost) EventSourceExists(name string) (bool, error) { return a.h.EventSource(name) }

// driftExit maps the counts to the exit code: 0 none, 1 differences, 3 only
// check errors.
func driftExit(diffs, checkErrs int) int {
	switch {
	case diffs > 0:
		return 1
	case checkErrs > 0:
		return 3
	}
	return 0
}

// desiredLine says what state\desired.json holds relative to the latest
// applied version. It is informational: drift never reads it for the compare.
func (e *env) desiredLine(path string, latest int64) string {
	read := e.readDesired
	if read == nil {
		read = drift.Read
	}
	d, err := read(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "desired.json: missing"
	case err != nil:
		return fmt.Sprintf("desired.json: unreadable (%v)", err)
	case d.Version != latest:
		return fmt.Sprintf("desired.json: version %d is stale (latest %d); the hourly check uses it until the next apply", d.Version, latest)
	}
	return fmt.Sprintf("desired.json: version %d, written %s", d.Version, d.Written.UTC().Format(time.RFC3339))
}

func runDrift(args []string, e *env) int {
	var c common
	fs := e.newFlags("drift")
	c.add(fs, false)
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) > 0 {
		switch pos[0] {
		case "revert", "adopt":
			fmt.Fprintf(e.errOut, "drift %s: not available yet\n", pos[0])
			return 2
		}
		return e.finish("drift", usagef("usage: adhibp drift [revert|adopt]"))
	}
	ctx := context.Background()
	reg, err := e.historyRegistry(&c)
	if err != nil {
		return e.finish("drift", err)
	}
	latest, err := reg.LatestVersion()
	if errors.Is(err, state.ErrNoVersion) || errors.Is(err, plan.ErrHistoryUnavailable) {
		return e.finish("drift", errors.New("no applied config version yet; run adhibp apply"))
	}
	if err != nil {
		return e.finish("drift", hintRegistry(err))
	}
	cfg, err := config.Parse(latest.Config)
	if err != nil {
		return e.finish("drift", fmt.Errorf("version %d does not validate with this build: %w", latest.ID, err))
	}
	host, err := e.newHost(c.root)
	if err != nil {
		return e.finish("drift", err)
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return e.finish("drift", err)
	}
	defer adm.Close()
	want, err := plan.DesiredState(ctx, cfg, adm, reg, host, latest.ID, latest.SHA256)
	if err != nil {
		return e.finish("drift", hintRegistry(err))
	}
	findings, errs := drift.Compare(ctx, want, adm, adminHostReader(host), true)

	fmt.Fprintln(e.out, e.desiredLine(plan.DesiredPath(host.Root()), latest.ID))
	for _, f := range findings {
		line := fmt.Sprintf("%s %s %s: expected %s, found %s", f.Kind, f.Object, f.Attribute, f.Expected, f.Found)
		if f.Adoptable {
			line += " [adoptable]"
		}
		if !f.Hourly {
			line += " (not watched hourly)"
		}
		fmt.Fprintln(e.out, line)
	}
	fmt.Fprintf(e.out, "%d differences (version %d)\n", len(findings), latest.ID)
	for _, ce := range errs {
		fmt.Fprintf(e.out, "could not check: %s: %s\n", ce.Row, ce.Detail)
	}
	return driftExit(len(findings), len(errs))
}
