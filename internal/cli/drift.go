package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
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

// driftSource is the latest applied version, parsed, with the directory and
// host it is compared against.
type driftSource struct {
	reg    *plan.ApplyRegistry
	latest state.ConfigVersion
	cfg    *config.Config
	host   plan.Host
	adm    ad.Admin
}

// openLatest loads the latest applied version (never the file on disk) and
// connects. The caller closes src.adm.
func (e *env) openLatest(ctx context.Context, c *common) (*driftSource, error) {
	reg, err := e.historyRegistry(c)
	if err != nil {
		return nil, err
	}
	latest, err := reg.LatestVersion()
	if errors.Is(err, state.ErrNoVersion) || errors.Is(err, plan.ErrHistoryUnavailable) {
		return nil, errors.New("no applied config version yet; run adhibp apply")
	}
	if err != nil {
		return nil, hintRegistry(err)
	}
	cfg, err := config.Parse(latest.Config)
	if err != nil {
		return nil, fmt.Errorf("version %d does not validate with this build: %w", latest.ID, err)
	}
	host, err := e.newHost(c.root)
	if err != nil {
		return nil, err
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &driftSource{reg: reg, latest: latest, cfg: cfg, host: host, adm: adm}, nil
}

// compare lists the differences between the latest version and live state.
func (s *driftSource) compare(ctx context.Context) ([]drift.Finding, []drift.CheckError, error) {
	want, err := plan.DesiredState(ctx, s.cfg, s.adm, s.reg, s.host, s.latest.ID, s.latest.SHA256)
	if err != nil {
		return nil, nil, hintRegistry(err)
	}
	f, ce := drift.Compare(ctx, want, s.adm, adminHostReader(s.host), true)
	return f, ce, nil
}

func runDrift(args []string, e *env) int {
	var c common
	var yes bool
	fs := e.newFlags("drift")
	c.add(fs, true)
	fs.BoolVar(&yes, "yes", false, "drift revert: do not ask for confirmation")
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) > 0 {
		switch {
		case pos[0] == "revert" && len(pos) == 1:
			return e.driftRevert(&c, yes)
		case pos[0] == "adopt":
			fmt.Fprintf(e.errOut, "drift %s: not available yet\n", pos[0])
			return 2
		}
		return e.finish("drift", usagef("usage: adhibp drift [revert -m <reason> [--yes]|adopt]"))
	}
	if c.reason != "" || yes {
		return e.finish("drift", usagef("usage: adhibp drift [revert -m <reason> [--yes]|adopt]: -m and --yes go with a subcommand"))
	}
	ctx := context.Background()
	src, err := e.openLatest(ctx, &c)
	if err != nil {
		return e.finish("drift", err)
	}
	defer src.adm.Close()
	findings, errs, err := src.compare(ctx)
	if err != nil {
		return e.finish("drift", err)
	}
	latest := src.latest

	fmt.Fprintln(e.out, e.desiredLine(plan.DesiredPath(src.host.Root()), latest.ID))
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

// revertHints turns the findings left after a revert (or found when
// there was nothing to revert) into "not reverted: ..." lines, with what
// to do by hand.
func revertHints(findings []drift.Finding) []string {
	var out []string
	for _, f := range findings {
		var l string
		switch {
		case f.Attribute == "name" && (f.Kind == "pso" || f.Kind == "group"):
			l = fmt.Sprintf("rename %s back by hand", f.Object)
		case strings.HasPrefix(f.Found, "unparsed ACE"):
			l = fmt.Sprintf("remove the unparsed ACE on %s by hand", f.Object)
		case f.Attribute == "applies_to":
			l = fmt.Sprintf("remove the extra applies-to entries on %s by hand", f.Object)
		case f.Attribute == "extra ace" && inheritedSDDL(f.Found):
			l = fmt.Sprintf("%s %s extra ace %s: inherited; fixed at its source if it is listed above", f.Kind, f.Object, f.Found)
		default:
			l = fmt.Sprintf("%s %s %s (not fixed by the revert; check by hand)", f.Kind, f.Object, f.Attribute)
		}
		out = append(out, "not reverted: "+l)
	}
	return out
}

// inheritedSDDL reports whether an ACE string "(type;flags;...)" carries
// the ID (inherited) flag.
func inheritedSDDL(s string) bool {
	parts := strings.Split(strings.TrimPrefix(s, "("), ";")
	if len(parts) < 2 {
		return false
	}
	f := parts[1]
	for k := 0; k+1 < len(f); k += 2 {
		if f[k:k+2] == "ID" {
			return true
		}
	}
	return false
}

// printFindings lists the current differences, as drift does.
func (e *env) printFindings(findings []drift.Finding, errs []drift.CheckError) {
	for _, f := range findings {
		fmt.Fprintf(e.out, "drifted: %s %s %s: expected %s, found %s\n", f.Kind, f.Object, f.Attribute, f.Expected, f.Found)
	}
	for _, ce := range errs {
		fmt.Fprintf(e.out, "could not check: %s: %s\n", ce.Row, ce.Detail)
	}
}

// printHints lists what is left and returns the exit code: 1 when
// something is left, else 0.
func (e *env) printHints(findings []drift.Finding, errs []drift.CheckError) int {
	left := revertHints(findings)
	for _, l := range left {
		fmt.Fprintln(e.out, l)
	}
	for _, ce := range errs {
		fmt.Fprintf(e.out, "could not check: %s: %s\n", ce.Row, ce.Detail)
	}
	if len(left) > 0 {
		return 1
	}
	return 0
}

// driftRevert re-applies the latest version against live state, fixing only
// what drifted. adhibp.yaml is neither read nor written.
func (e *env) driftRevert(c *common, yes bool) int {
	const cmd = "drift revert"
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish(cmd, err)
	}
	ctx := context.Background()
	src, err := e.openLatest(ctx, c)
	if err != nil {
		return e.finish(cmd, err)
	}
	defer src.adm.Close()
	v := src.latest
	opts := plan.Options{RevertGuards: true}
	p, err := plan.BuildWith(ctx, src.cfg, v.SHA256, src.adm, src.reg, src.host, opts)
	if err != nil {
		return e.finish(cmd, hintRegistry(err))
	}
	findings, errs, err := src.compare(ctx)
	if err != nil {
		return e.finish(cmd, err)
	}
	if len(p.Changes) == 0 {
		printWarnings(e.out, p)
		fmt.Fprintf(e.out, "nothing to revert (version %d)\n", v.ID)
		return e.printHints(findings, errs)
	}
	if err := p.Render(e.out); err != nil {
		return e.finish(cmd, err)
	}
	e.printFindings(findings, errs)
	if !yes {
		fmt.Fprint(e.out, "apply these changes? [y/N] ")
		if !confirm(e.in) {
			fmt.Fprintln(e.errOut, "nothing applied")
			return 1
		}
	}
	from := strconv.FormatInt(v.ID, 10)
	if err := plan.ApplyWith(ctx, p, src.cfg, v.SHA256, src.adm, src.reg, src.host, opts); err != nil {
		if errors.As(err, new(*plan.ExecError)) {
			fmt.Fprintln(e.errOut, "some changes may have been made; run adhibp drift to see what remains")
			e.adminAction("drift_revert", reason, "outcome", "partial", "from_version", from)
		}
		return e.finish(cmd, hintRegistry(err))
	}
	fmt.Fprintf(e.out, "applied %d changes\n", len(p.Changes))
	// The same config bytes, recorded so history shows the revert.
	newID, recErr := e.recordApplied(ctx, src.reg, applied{kind: "drift_revert", reason: reason, raw: v.Config, sha: v.SHA256, p: p})
	ver := ""
	if newID > 0 {
		ver = strconv.FormatInt(newID, 10)
	}
	desErr := e.desiredAfterApply(ctx, src.adm, src.reg, src.host, src.cfg, v.SHA256, newID, recErr)
	e.adminAction("drift_revert", reason, "config_version", ver, "from_version", from, "config_sha256", v.SHA256)
	if recErr != nil {
		return e.finish(cmd, recErr)
	}
	// What is left comes from a fresh compare, not from the plan.
	after, afterErrs, err := src.compare(ctx)
	if err != nil {
		fmt.Fprintf(e.errOut, "could not compare again after the revert: %v; run adhibp drift\n", err)
		return 1
	}
	if code := e.printHints(after, afterErrs); code != 0 || desErr != nil {
		return 1 // desiredAfterApply reported its own error
	}
	return 0
}

// printWarnings prints the plan's warnings as Render does, for the
// empty-plan path where the plan itself is not rendered.
func printWarnings(w io.Writer, p *plan.Plan) {
	ws := append(append([]string(nil), p.Warnings...), p.ExpiryWarnings...)
	if len(ws) == 0 {
		return
	}
	fmt.Fprintf(w, "Warnings (%d):\n", len(ws))
	for _, s := range ws {
		fmt.Fprintf(w, "  ! %s\n", s)
	}
}
