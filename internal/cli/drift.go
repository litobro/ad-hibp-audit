package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Drift runs `adhibp drift`.
func Drift(args []string, out, errOut io.Writer) int { return runDrift(args, defaultEnv(out, errOut)) }

// driftExit maps the counts to the exit code: 0 none, 1 differences, 3 only
// check errors. (2 is a usage error and 4 a drift that could not run at
// all: driftCannotRun.)
func driftExit(diffs, checkErrs int) int {
	switch {
	case diffs > 0:
		return 1
	case checkErrs > 0:
		return 3
	}
	return 0
}

// driftCannotRun is the exit code of `adhibp drift` when it could not run
// (no history, no connection, a desired state that cannot be derived).
const driftCannotRun = 4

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
	// staged are the staged PSO changes (policies.staging) and now the
	// time they are judged against: a staged setting is not desired yet.
	staged []stage.Entry
	now    time.Time
}

// opts returns plan options with the staged entries and time.
func (s *driftSource) opts(o plan.Options) plan.Options {
	o.Staged, o.Now = s.staged, s.now
	return o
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
	staged, err := stagedEntries(cfg, c.paths())
	if err != nil {
		return nil, err
	}
	host, err := e.newHost(c.root)
	if err != nil {
		return nil, err
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &driftSource{reg: reg, latest: latest, cfg: cfg, host: host, adm: adm, staged: staged, now: e.now()}, nil
}

// desired is the state the latest version describes, built even when
// managed objects are missing or renamed; what cannot be derived comes back
// as check errors.
func (s *driftSource) desired(ctx context.Context) (drift.Desired, []drift.CheckError, error) {
	want, cerrs, err := plan.DesiredStateAdmin(ctx, s.cfg, s.adm, s.reg, s.host, s.latest.ID, s.latest.SHA256, s.opts(plan.Options{}))
	if err != nil {
		return drift.Desired{}, nil, hintRegistry(err)
	}
	return want, cerrs, nil
}

// compare lists the differences between the latest version and live state.
func (s *driftSource) compare(ctx context.Context) ([]drift.Finding, []drift.CheckError, error) {
	_, f, ce, err := s.compareWant(ctx)
	return f, ce, err
}

// compareWant is compare that also returns the desired state compared.
func (s *driftSource) compareWant(ctx context.Context) (drift.Desired, []drift.Finding, []drift.CheckError, error) {
	want, cerrs, err := s.desired(ctx)
	if err != nil {
		return drift.Desired{}, nil, nil, err
	}
	f, ce := drift.Compare(ctx, want, ad.AdminReader(s.adm), plan.AdminHostReader(s.host), true)
	ce = append(cerrs, ce...)
	return want, f, ce, nil
}

// revertAliases names the objects a revert change acts on as findings name
// them: the SID of a logon-right change's account, and the desired name of
// the PSO a pso change's DN resolves to (a renamed PSO keeps its registry
// name in findings).
func (s *driftSource) revertAliases(ctx context.Context, want drift.Desired) func(plan.Change) []string {
	return func(c plan.Change) []string {
		switch {
		case c.Kind == "logon-right":
			sid, _ := s.adm.SIDOf(ctx, c.Target)
			return []string{sid}
		case c.Kind == "pso" && c.Action == "create":
			// A PSO made again for a role: the desired PSO of that role
			// (by the group it applies to) names it as its findings do.
			for _, p := range want.PSOs {
				for _, a := range p.AppliesTo {
					if strings.EqualFold(a.Name, c.Target) {
						return []string{p.Name}
					}
				}
			}
		case c.Kind == "pso" && c.Op != nil && c.Op.DN != "":
			g, err := s.adm.GUIDOf(ctx, c.Op.DN)
			if err != nil {
				return nil
			}
			for _, p := range want.PSOs {
				if p.GUID == g {
					return []string{p.Name}
				}
			}
		}
		return nil
	}
}

const driftUsage = "usage: adhibp drift [revert -m <reason> [--yes]|adopt [<object> <attribute>…|all] -m <reason> [--yes] [--discard-edits]]"

func runDrift(args []string, e *env) int {
	var c common
	var yes bool
	fs := e.newFlags("drift")
	c.add(fs, true)
	var discard bool
	fs.BoolVar(&yes, "yes", false, "drift revert, drift adopt: do not ask for confirmation")
	fs.BoolVar(&discard, "discard-edits", false, "drift adopt: replace edits to adhibp.yaml that were not applied")
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) > 0 {
		switch {
		case pos[0] == "revert" && len(pos) == 1:
			return e.driftRevert(&c, yes)
		case pos[0] == "adopt":
			return e.driftAdopt(&c, pos[1:], yes, discard)
		}
		return e.finish("drift", usagef(driftUsage))
	}
	if c.reason != "" || yes || discard {
		return e.finish("drift", usagef(driftUsage+": -m, --yes and --discard-edits go with a subcommand"))
	}
	ctx := context.Background()
	src, err := e.openLatest(ctx, &c)
	if err != nil {
		return e.cannotRun("drift", err)
	}
	defer src.adm.Close()
	want, findings, errs, err := src.compareWant(ctx)
	if err != nil {
		return e.cannotRun("drift", err)
	}
	latest := src.latest
	if notCompared(want, errs) {
		// The desired state could not be derived at all: nothing was
		// compared, so "0 differences" would be false.
		fmt.Fprintln(e.out, e.desiredLine(plan.DesiredPath(src.host.Root()), latest.ID))
		for _, ce := range errs {
			fmt.Fprintf(e.out, "not compared: %s: %s\n", ce.Row, ce.Detail)
		}
		return driftCannotRun
	}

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

// notCompared reports whether the desired state came back empty because
// of a plan-level problem (DesiredStateAdmin's "plan" row): no object was
// compared.
func notCompared(want drift.Desired, errs []drift.CheckError) bool {
	if len(want.PSOs)+len(want.Groups)+len(want.Targets)+len(want.GMSAs) > 0 {
		return false
	}
	for _, ce := range errs {
		if ce.Row == "plan" {
			return true
		}
	}
	return false
}

// cannotRun prints err and returns driftCannotRun (2 for a usage error).
func (e *env) cannotRun(cmd string, err error) int {
	if code := e.finish(cmd, err); code == 2 {
		return code
	}
	return driftCannotRun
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
		if l = "not reverted: " + l; !slices.Contains(out, l) {
			out = append(out, l) // an unparsed ACE can be two findings
		}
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
	opts := src.opts(plan.Options{RevertGuards: true})
	p, err := plan.BuildWith(ctx, src.cfg, v.SHA256, src.adm, src.reg, src.host, opts)
	if err != nil {
		return e.finish(cmd, hintRegistry(err))
	}
	want, findings, errs, err := src.compareWant(ctx)
	if err != nil {
		return e.finish(cmd, err)
	}
	// Safety net: revert only fixes drift. A change with no current finding
	// on its object is outside what drift compares; refuse the whole plan.
	if bad := unmatchedChanges(p, findings, src.revertAliases(ctx, want)); len(bad) > 0 {
		fmt.Fprintln(e.errOut, "drift revert: the revert plan holds changes that match no difference drift reports:")
		for _, c := range bad {
			fmt.Fprintf(e.errOut, "  %s %s %s: %s\n", c.Action, c.Kind, c.Target, c.Detail)
		}
		fmt.Fprintln(e.errOut, "nothing applied; run adhibp plan to review them and adhibp apply to make them")
		return 1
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
	desErr := e.desiredAfterApply(ctx, src.adm, src.reg, src.host, src.cfg, v.SHA256, newID, recErr, opts)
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

// revertFindingKinds maps a plan change kind to the finding kinds that
// can call for it on the same object.
var revertFindingKinds = map[string][]string{
	"ace":         {"ace", "group"}, // group: a guard ACE
	"owner":       {"group"},
	"pso":         {"pso"},
	"group":       {"group"},
	"gmsa":        {"gmsa"},
	"spn":         {"gmsa"},
	"service":     {"service"},
	"path":        {"path"},
	"logon-right": {"logon-right"},
	"eventlog":    {"eventsource", "eventchannel"},
}

// revertBookkeeping are the change actions that only record or forget a
// registry row (no directory or host change).
var revertBookkeeping = map[string]bool{"forget": true, "register": true}

// revertObject normalises a change target or finding object for matching:
// "group X", "PSO X" and "Application/X" name the object X.
func revertObject(s string) string {
	l := strings.ToLower(s)
	for _, p := range []string{"group ", "pso ", "application/"} {
		if strings.HasPrefix(l, p) {
			return l[len(p):]
		}
	}
	return l
}

// unmatchedChanges returns the changes of a revert plan that no current
// finding calls for. A change is matched when:
//   - a finding of a compatible kind is on the same object (aliases, which
//     may be nil, gives further names a finding may use for the object:
//     the registry name of a PSO, the SID of a logon-right account);
//   - it is on an object a matched create in the same plan makes again (the
//     grants, link and retrievers of a PSO, group or gMSA deleted by hand);
//   - it names, as trustee, account or SDDL token, a gMSA that has an
//     exists finding (everything a recreated gMSA needs again).
//
// Registry-only changes (forget, register) are not checked.
func unmatchedChanges(p *plan.Plan, findings []drift.Finding, aliases func(plan.Change) []string) []plan.Change {
	have := map[string]bool{} // kind|object
	missingGMSA := map[string]bool{}
	for _, f := range findings {
		have[f.Kind+"|"+revertObject(f.Object)] = true
		if f.Kind == "gmsa" && f.Attribute == "exists" {
			missingGMSA[strings.ToLower(f.Object)] = true
		}
	}
	objects := func(c plan.Change) []string {
		objs := []string{revertObject(c.Target)}
		if aliases != nil {
			for _, a := range aliases(c) {
				objs = append(objs, revertObject(a))
			}
		}
		return objs
	}
	direct := func(c plan.Change) bool {
		for _, k := range revertFindingKinds[c.Kind] {
			for _, obj := range objects(c) {
				if obj != "" && have[k+"|"+obj] {
					return true
				}
			}
		}
		return false
	}
	// Objects a matched create makes again.
	recreated := map[string]bool{}
	for _, c := range p.Changes {
		if c.Action == "create" && (c.Kind == "pso" || c.Kind == "group" || c.Kind == "gmsa") && direct(c) {
			for _, obj := range objects(c) {
				recreated[obj] = true
			}
		}
	}
	tokens := map[string]string{"{sync}": strings.ToLower(p.SyncGMSA), "{audit}": strings.ToLower(p.AuditGMSA)}
	namesMissing := func(c plan.Change) bool {
		if len(missingGMSA) == 0 || c.Op == nil {
			return false
		}
		names := []string{c.Op.Account}
		names = append(names, c.Op.Retrievers...)
		var sddl []string
		if c.Op.ACE != nil {
			names = append(names, c.Op.ACE.Trustee)
		}
		if c.Op.Service != nil {
			acct := c.Op.Service.Account
			names = append(names, acct[strings.LastIndex(acct, `\`)+1:])
			sddl = append(sddl, c.Op.Service.SDDL)
		}
		if c.Op.Path != nil {
			sddl = append(sddl, c.Op.Path.SDDL)
		}
		for _, n := range names {
			if missingGMSA[strings.ToLower(n)] {
				return true
			}
		}
		for _, t := range sddl {
			for tok, sam := range tokens {
				if sam != "" && missingGMSA[sam] && strings.Contains(t, tok) {
					return true
				}
			}
		}
		return false
	}
	var out []plan.Change
	for _, c := range p.Changes {
		if revertBookkeeping[c.Action] || direct(c) || namesMissing(c) {
			continue
		}
		dep := false
		for _, obj := range objects(c) {
			dep = dep || recreated[obj]
		}
		if !dep {
			out = append(out, c)
		}
	}
	return out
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

// adoptPath maps a PSO finding to the config key that expresses it. It
// returns "" and why when the config cannot: the rotate PSO takes every
// setting but precedence from the baseline and audit.grace_days.
func adoptPath(role, attr string) (path, why string) {
	switch role {
	case "baseline":
		return "domains[0].policies.baseline." + attr, ""
	case "rotate":
		if attr == "precedence" {
			return "domains[0].policies.rotate.precedence", ""
		}
		return "", "the rotate PSO takes " + attr + " from the baseline and audit.grace_days; adopt it on the baseline PSO or use adhibp drift revert"
	}
	return "", "the config cannot express it; use adhibp drift revert"
}

// adoptValue is the live value of a PSO setting in the config's own format.
func adoptValue(attr string, s ad.PSOSettings) any {
	switch attr {
	case "min_length":
		return s.MinLength
	case "history":
		return s.History
	case "complexity":
		return s.Complexity
	case "max_age":
		return drift.FormatDuration(s.MaxAge, "0")
	case "min_age":
		return drift.FormatDuration(s.MinAge, "0")
	case "lockout.threshold":
		return s.LockoutThreshold
	case "lockout.duration":
		return drift.FormatDuration(s.LockoutDuration, "0")
	case "lockout.window":
		return drift.FormatDuration(s.LockoutWindow, "0")
	case "precedence":
		return s.Precedence
	}
	return nil
}

// adoptStagedConflict refuses to adopt a PSO setting that a pending staged
// change sets (on that PSO, or on the rotate PSO when the baseline setting
// is inherited): the staged change would then overwrite the adopted value
// at its due time, or the adopted value make it drift.
func adoptStagedConflict(items []adoptItem, staged []stage.Entry) error {
	for _, it := range items {
		g := hex.EncodeToString(it.guid[:])
		for _, en := range staged {
			for _, pc := range en.PSOs {
				if !strings.EqualFold(pc.GUID, g) && !(it.inherited && pc.Role == "rotate") {
					continue
				}
				for _, a := range pc.Attrs {
					if stage.Field(a) == it.attr {
						return usagef("drift adopt: staged change %s sets %s of pso %s: cancel it first (adhibp stage cancel %s -m <reason>), then adopt", en.ID, it.attr, pc.Name, en.ID)
					}
				}
			}
		}
	}
	return nil
}

// adoptItem is one finding chosen for adoption.
type adoptItem struct {
	label     string // "<object> <attribute>"
	object    string
	attr      string
	inherited bool // the rotate PSO takes this baseline setting
	path      string
	guid      ad.GUID
}

// pickAdopt resolves the items of the command line against the findings.
// With "all", what cannot be adopted is returned as left (label, reason);
// with named items, any such item is an error.
func pickAdopt(args []string, findings []drift.Finding, want drift.Desired) (items []adoptItem, left []string, err error) {
	type row struct {
		item adoptItem
		why  string
	}
	var rows []row
	var adoptable []string
	for _, f := range findings {
		r := row{item: adoptItem{label: f.Object + " " + f.Attribute, object: f.Object, attr: f.Attribute}}
		r.why = "cannot be adopted (the config cannot express it); use adhibp drift revert"
		if f.Kind == "pso" && f.Adoptable {
			for _, w := range want.PSOs {
				// The role comes from the desired state, never from the
				// PSO's position (a missing PSO shifts positions).
				if w.Name != f.Object || (w.Role != "baseline" && w.Role != "rotate") {
					continue
				}
				role := w.Role
				path, why := adoptPath(role, f.Attribute)
				if path == "" {
					r.why = "cannot be adopted: " + why
				} else {
					r.item.path, r.item.guid, r.why = path, w.GUID, ""
					r.item.inherited = role == "baseline" && f.Attribute != "precedence" && f.Attribute != "max_age" && f.Attribute != "min_age"
				}
			}
		}
		if r.why == "" {
			adoptable = append(adoptable, r.item.label)
		}
		rows = append(rows, r)
	}
	rest := strings.Join(args, " ")
	if strings.TrimSpace(rest) == "" {
		return nil, nil, usagef("drift adopt: name what to adopt (<object> <attribute>, as drift prints them) or all; adoptable: %s", strings.Join(adoptable, "; "))
	}
	all := rest == "all"
	seen := map[string]bool{}
	take := func(r row) error {
		if r.why != "" {
			if all {
				left = append(left, r.item.label+": "+r.why)
				return nil
			}
			return fmt.Errorf("%s %s", r.item.label, r.why)
		}
		if !seen[r.item.label] {
			seen[r.item.label] = true
			items = append(items, r.item)
		}
		return nil
	}
	if all {
		for _, r := range rows {
			if err := take(r); err != nil {
				return nil, nil, err
			}
		}
		return items, left, nil
	}
	for rest != "" {
		best := -1
		for i, r := range rows {
			l := r.item.label
			if (rest == l || strings.HasPrefix(rest, l+" ")) && (best < 0 || len(l) > len(rows[best].item.label)) {
				best = i
			}
		}
		if best < 0 {
			l := "none"
			if len(adoptable) > 0 {
				l = strings.Join(adoptable, "; ")
			}
			return nil, nil, usagef("drift adopt: %q is not a difference found now; adoptable: %s", rest, l)
		}
		// A label shared by several findings (a PSO and its group): the
		// adoptable one wins.
		l := rows[best].item.label
		pick := rows[best]
		for _, r := range rows {
			if r.item.label == l && r.why == "" {
				pick = r
			}
		}
		if err := take(pick); err != nil {
			return nil, nil, err
		}
		rest = strings.TrimSpace(strings.TrimPrefix(rest, l))
	}
	return items, nil, nil
}

// driftAdopt writes the live values of the chosen drifted PSO settings into
// the config (starting from the latest applied version, not the file) and
// applies it as a new version.
func (e *env) driftAdopt(c *common, args []string, yes, discard bool) int {
	const cmd = "drift adopt"
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish(cmd, err)
	}
	if len(args) == 0 {
		return e.finish(cmd, usagef(driftUsage))
	}
	ctx := context.Background()
	src, err := e.openLatest(ctx, c)
	if err != nil {
		return e.finish(cmd, err)
	}
	defer src.adm.Close()
	v := src.latest
	want, findings, cerrs, err := src.compareWant(ctx)
	if err != nil {
		return e.finish(cmd, err)
	}
	// Adopting needs both PSOs known: refuse while one is missing or its
	// state could not be derived or read.
	var unsure []string
	for _, ce := range cerrs {
		if strings.HasPrefix(ce.Row, "pso ") || ce.Row == "plan" {
			unsure = append(unsure, "could not check: "+ce.Row+": "+ce.Detail)
		}
	}
	for _, f := range findings {
		if f.Kind == "pso" && f.Attribute == "exists" {
			unsure = append(unsure, fmt.Sprintf("pso %s exists: expected %s, found %s", f.Object, f.Expected, f.Found))
		}
	}
	if len(unsure) > 0 {
		for _, l := range unsure {
			fmt.Fprintln(e.errOut, l)
		}
		fmt.Fprintln(e.errOut, "drift adopt: a managed PSO is missing or could not be checked; nothing written (fix it, or run adhibp drift revert or apply, first)")
		return 1
	}
	items, left, err := pickAdopt(args, findings, want)
	if err != nil {
		return e.finish(cmd, err)
	}
	if err := adoptStagedConflict(items, src.staged); err != nil {
		return e.finish(cmd, err)
	}
	for _, l := range left {
		fmt.Fprintf(e.out, "not adopted: %s\n", l)
	}
	leftCode := 0
	if len(left) > 0 {
		leftCode = 1
	}
	if len(items) == 0 {
		fmt.Fprintln(e.out, "nothing to adopt")
		return leftCode
	}

	newRaw := v.Config
	var attrs, labels []string
	for _, it := range items {
		p, err := src.adm.ReadPSOByGUID(ctx, it.guid)
		if err != nil {
			return e.finish(cmd, fmt.Errorf("read %s: %w", it.label, err))
		}
		if newRaw, err = config.SetPath(newRaw, it.path, adoptValue(it.attr, p.Settings)); err != nil {
			return e.finish(cmd, fmt.Errorf("%s: %w; nothing written", it.label, err))
		}
		attrs = append(attrs, it.object+":"+it.attr)
		labels = append(labels, fmt.Sprintf("%s = %s", it.path, drift.FormatPSOValue(it.attr, p.Settings)))
	}
	cfg, err := config.Parse(newRaw)
	if err != nil {
		return e.finish(cmd, fmt.Errorf("the live values do not make a valid config (%s): %w; nothing written", strings.Join(labels, ", "), err))
	}
	hash := sha256Hex(newRaw)

	path := c.configPath()
	saved, err := os.ReadFile(path)
	if err != nil {
		return e.finish(cmd, err)
	}
	if !discard && sha256Hex(saved) != v.SHA256 {
		return e.finish(cmd, errors.New("adhibp.yaml has edits not yet applied (adhibp diff shows them); use --discard-edits to replace them"))
	}

	// The plan is built from the config in memory; adhibp.yaml and its .bak
	// are written only once the changes are confirmed.
	opts := src.opts(plan.Options{})
	p, err := plan.BuildWith(ctx, cfg, hash, src.adm, src.reg, src.host, opts)
	if err != nil {
		return e.finish(cmd, hintRegistry(err))
	}
	fmt.Fprintf(e.out, "adopting: %s\n", strings.Join(labels, ", "))
	if len(p.Changes) == 0 {
		printWarnings(e.out, p)
		fmt.Fprintln(e.out, "no object changes; the config is recorded as a new version")
	} else if err := p.Render(e.out); err != nil {
		return e.finish(cmd, err)
	}
	for _, l := range alsoChanges(p, items) {
		fmt.Fprintln(e.out, l)
	}
	if !yes {
		fmt.Fprint(e.out, "apply these changes? [y/N] ")
		if !confirm(e.in) {
			fmt.Fprintln(e.errOut, "nothing applied; adhibp.yaml not changed")
			return 1
		}
	}

	if err := writeBak(path+".bak", saved); err != nil {
		return e.finish(cmd, fmt.Errorf("write backup: %w", err))
	}
	if err := writeInPlace(path, newRaw); err != nil {
		if rerr := writeInPlace(path, saved); rerr != nil {
			fmt.Fprintf(e.errOut, "could not restore adhibp.yaml: %v\n", rerr)
		}
		return e.finish(cmd, err)
	}
	restore := func(cause error) int {
		if err := writeInPlace(path, saved); err != nil {
			fmt.Fprintf(e.errOut, "adhibp.yaml could not be restored: %v\n", err)
			fmt.Fprintln(e.errOut, "hint: the previous bytes are in "+path+".bak")
			return e.finish(cmd, cause)
		}
		fmt.Fprintln(e.errOut, "adhibp.yaml restored; nothing applied")
		return e.finish(cmd, cause)
	}
	from := strconv.FormatInt(v.ID, 10)
	if err := plan.ApplyWith(ctx, p, cfg, hash, src.adm, src.reg, src.host, opts); err != nil {
		if !errors.As(err, new(*plan.ExecError)) {
			return restore(hintRegistry(err))
		}
		// Changes may already have been made: the file is left as it is.
		fmt.Fprintln(e.errOut, "adhibp.yaml holds the adopted values; some changes may have been made; run adhibp plan to see what remains")
		e.adminAction("drift_adopt", reason, "outcome", "partial", "from_version", from, "adopted", strings.Join(attrs, ","))
		return e.finish(cmd, hintRegistry(err))
	}
	fmt.Fprintf(e.out, "applied %d changes\n", len(p.Changes))
	newID, recErr := e.recordApplied(ctx, src.reg, applied{kind: "drift_adopt", reason: reason, raw: newRaw, sha: hash, p: p})
	ver := ""
	if newID > 0 {
		ver = strconv.FormatInt(newID, 10)
	}
	desErr := e.desiredAfterApply(ctx, src.adm, src.reg, src.host, cfg, hash, newID, recErr, opts)
	e.adminAction("drift_adopt", reason, "config_version", ver, "from_version", from, "config_sha256", hash, "adopted", strings.Join(attrs, ","))
	if recErr != nil {
		return e.finish(cmd, recErr)
	}
	if desErr != nil {
		return 1 // reported by desiredAfterApply
	}
	return leftCode
}

// alsoChanges names every change in the plan that is not on an adopted
// object, with the adopted baseline setting the change comes from when it
// can tell.
func alsoChanges(p *plan.Plan, items []adoptItem) []string {
	adopted := map[string]bool{}
	for _, it := range items {
		adopted[it.object] = true
	}
	var out []string
	for _, ch := range p.Changes {
		if ch.Kind == "pso" && adopted[ch.Target] {
			continue
		}
		var from []string
		if ch.Kind == "pso" && ch.Action == "update" {
			for _, it := range items {
				if it.inherited && strings.Contains(ch.Detail, adAttrOf[it.attr]) {
					from = append(from, it.attr)
				}
			}
		}
		l := "also changes " + ch.Target
		if len(from) > 0 {
			l += " (inherits " + strings.Join(from, ", ") + " from baseline)"
		}
		out = append(out, l)
	}
	return out
}

// adAttrOf names the directory attribute behind each inherited setting, as
// the plan's detail line spells it.
var adAttrOf = map[string]string{
	"min_length": "msDS-MinimumPasswordLength", "history": "msDS-PasswordHistoryLength",
	"complexity": "msDS-PasswordComplexityEnabled", "lockout.threshold": "msDS-LockoutThreshold",
	"lockout.duration": "msDS-LockoutDuration", "lockout.window": "msDS-LockoutObservationWindow",
}
