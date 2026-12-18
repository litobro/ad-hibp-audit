package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/stage"
)

// stagedEntries returns the entries of staged.json when cfg has
// policies.staging, else none (the file is not read). An unreadable file is
// an error: planning past it could apply a staged setting early.
func stagedEntries(cfg *config.Config, paths service.Paths) ([]stage.Entry, error) {
	if !cfg.Domain().Policies.Staging {
		return nil, nil
	}
	s, err := stage.ReadStaged(paths.PSOStaged())
	if err != nil {
		return nil, fmt.Errorf("staged changes: %w", err)
	}
	return s.Entries, nil
}

// withoutEntries returns es without the entries named by ids.
func withoutEntries(es []stage.Entry, ids []string) []stage.Entry {
	var out []stage.Entry
	for _, e := range es {
		if !slices.Contains(ids, e.ID) {
			out = append(out, e)
		}
	}
	return out
}

// cancelStaged removes the entries ids from staged.json, rewrites
// staged.json and then due.json with their ACLs, and emits one 1900
// stage_cancel per entry removed. An id no longer in staged.json is
// skipped.
func (e *env) cancelStaged(ctx context.Context, adm ad.Admin, cfg *config.Config, host plan.Host, paths service.Paths, ids []string, reason string) error {
	s, err := stage.ReadStaged(paths.PSOStaged())
	if err != nil {
		return err
	}
	var gone []string
	for _, en := range s.Entries {
		if slices.Contains(ids, en.ID) {
			gone = append(gone, en.ID)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	s.Entries = withoutEntries(s.Entries, gone)
	stagedSDDL, dueSDDL, err := plan.StagedFileSDDLs(ctx, cfg, adm)
	if err != nil {
		return err
	}
	write := func(sddl string) func(string, []byte) error {
		return func(path string, b []byte) error { return host.WriteFileAtomic(path, sddl, b) }
	}
	if err := stage.WriteStaged(write(stagedSDDL), paths.PSOStaged(), s); err != nil {
		return err
	}
	for _, id := range gone {
		e.adminAction("stage_cancel", reason, "id", id)
	}
	b, err := json.MarshalIndent(stage.DueOf(s), "", "  ")
	if err != nil {
		return err
	}
	return write(dueSDDL)(paths.PSODue(), append(b, '\n'))
}

// maxStageAhead is how far ahead --at may be.
const maxStageAhead = 180 * 24 * time.Hour

// atLayout is the local form of --at.
const atLayout = "2006-01-02 15:04"

var atLocalRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$`)

// parseAt reads --at: RFC 3339 (any offset), or YYYY-MM-DD HH:MM in loc (the
// host's time zone). A local time that loc skips (a daylight saving change)
// is refused. The time must be after now and at most 180 days ahead. It is
// returned in UTC.
func parseAt(s string, now time.Time, loc *time.Location) (time.Time, error) {
	s = strings.TrimSpace(s)
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		w, lerr := time.Parse(atLayout, s)
		if !atLocalRE.MatchString(s) || lerr != nil {
			return time.Time{}, usagef("--at %q: want RFC 3339 (2027-01-12T06:00:00-07:00) or YYYY-MM-DD HH:MM in this host's time zone (%s)", s, loc)
		}
		t = time.Date(w.Year(), w.Month(), w.Day(), w.Hour(), w.Minute(), 0, 0, loc)
		// time.Date moves a wall clock time that loc skips; such a time
		// does not exist and is refused rather than moved.
		if t.Format(atLayout) != s {
			return time.Time{}, usagef("--at %q does not exist in %s (a daylight saving change skips it): choose another time", s, loc)
		}
	}
	t = t.UTC()
	if !t.After(now) {
		return time.Time{}, usagef("--at %q is not in the future", s)
	}
	if t.After(now.Add(maxStageAhead)) {
		return time.Time{}, usagef("--at %q is more than 180 days away: a change is staged 180 days ahead at most", s)
	}
	return t, nil
}

// Stage runs `adhibp stage --at <time> [--allow-weaken] -m <reason>`,
// `adhibp stage list` and `adhibp stage cancel <id> -m <reason>`.
func Stage(args []string, out, errOut io.Writer) int {
	return runStage(args, defaultEnv(out, errOut))
}

const stageUsage = "usage: adhibp stage --at <time> [--allow-weaken] -m <reason> | list | cancel <id> -m <reason>"

func runStage(args []string, e *env) int {
	sub := ""
	if len(args) > 0 && (args[0] == "list" || args[0] == "cancel") {
		sub, args = args[0], args[1:]
	}
	var c common
	var at string
	var allowWeaken bool
	fs := e.newFlags(strings.TrimSpace("stage " + sub))
	c.add(fs, sub != "list")
	if sub == "" {
		fs.StringVar(&at, "at", "", "when adhibp-pso applies the change: RFC 3339, or YYYY-MM-DD HH:MM in this host's time zone; at most 180 days ahead (required)")
		fs.BoolVar(&allowWeaken, "allow-weaken", false, "allow a change that weakens a PSO setting (raises event 1802)")
	}
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	ctx := context.Background()
	switch sub {
	case "":
		if len(pos) != 0 {
			return e.finish("stage", usagef("%s", stageUsage))
		}
		return e.finish("stage", e.stageChange(ctx, &c, at, allowWeaken))
	case "list":
		if len(pos) != 0 {
			return e.finish("stage", usagef("usage: adhibp stage list"))
		}
		return e.finish("stage", e.stageList(&c))
	default:
		if len(pos) != 1 {
			return e.finish("stage", usagef("usage: adhibp stage cancel <id> -m <reason>"))
		}
		return e.finish("stage", e.stageCancel(ctx, &c, pos[0]))
	}
}

// stagingConfig loads the config and refuses unless policies.staging is on.
func stagingConfig(c *common) (*config.Config, []byte, string, error) {
	cfg, raw, sha, err := c.loadConfig()
	if err != nil {
		return nil, nil, "", err
	}
	if !cfg.Domain().Policies.Staging {
		return nil, nil, "", usagef("staged PSO changes are off: set policies.staging: true in the config and apply it first")
	}
	return cfg, raw, sha, nil
}

// stageChange stages the config's PSO setting changes for --at.
func (e *env) stageChange(ctx context.Context, c *common, at string, allowWeaken bool) error {
	reason, err := needReason(c.reason)
	if err != nil {
		return err
	}
	if strings.TrimSpace(at) == "" {
		return usagef("--at <time> is required\n%s", stageUsage)
	}
	cfg, _, sha, err := stagingConfig(c)
	if err != nil {
		return err
	}
	now := e.now()
	due, err := parseAt(at, now, time.Local)
	if err != nil {
		return err
	}
	paths := c.paths()
	staged, err := stagedEntries(cfg, paths)
	if err != nil {
		return err
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer adm.Close()
	host, err := e.newHost(c.root)
	if err != nil {
		return err
	}
	reg, err := registry(host)
	if err != nil {
		return err
	}
	// Planned as apply would: pending entries keep their settings at the
	// expected values, so only what is not yet staged is a change.
	p, err := plan.BuildWith(ctx, cfg, sha, adm, reg, host, plan.Options{Staged: staged, Now: now})
	if err != nil {
		return err
	}
	for _, w := range p.Warnings {
		fmt.Fprintf(e.out, "warning: %s\n", w)
	}
	changes, err := stageChanges(ctx, cfg, adm, p, staged)
	if err != nil {
		return err
	}

	weaken := false
	var weakSettings []string
	for _, ch := range changes {
		for _, attr := range ch.Attrs {
			f := stage.Field(attr)
			line := fmt.Sprintf("stage  pso %s  %s %s → %s", ch.Name, f,
				drift.FormatPSOValue(f, ch.Expected), drift.FormatPSOValue(f, ch.New))
			if stage.Weakens(attr, ch.Expected, ch.New) {
				weaken = true
				line += "  weakens"
				s := fmt.Sprintf("%s: %s → %s", f, drift.FormatPSOValue(f, ch.Expected), drift.FormatPSOValue(f, ch.New))
				if !slices.Contains(weakSettings, s) {
					weakSettings = append(weakSettings, s)
				}
			}
			fmt.Fprintln(e.out, line)
		}
	}
	if weaken && !allowWeaken {
		return usagef("this change weakens the policy (%s): add --allow-weaken to stage it", strings.Join(weakSettings, ", "))
	}

	ent := stage.Entry{ID: stage.NewID(now, nil), Due: due, Created: now.UTC(), Caller: e.caller(), Reason: reason,
		ConfigSHA256: sha, Weaken: weaken, PSOs: changes}
	s := stage.Staged{Version: 1, Entries: append(slices.Clone(staged), ent)}
	stagedSDDL, dueSDDL, err := plan.StagedFileSDDLs(ctx, cfg, adm)
	if err != nil {
		return err
	}
	if err := stage.WriteStaged(func(path string, b []byte) error { return host.WriteFileAtomic(path, stagedSDDL, b) }, paths.PSOStaged(), s); err != nil {
		return err
	}
	b, err := json.MarshalIndent(stage.DueOf(s), "", "  ")
	if err != nil {
		return err
	}
	if err := host.WriteFileAtomic(paths.PSODue(), dueSDDL, append(b, '\n')); err != nil {
		// staged.json holds the entry, but the sync will not start
		// adhibp-pso for it: say how to finish or undo it.
		return fmt.Errorf("staged %s, but due.json could not be written (%w): cancel it (adhibp stage cancel %s -m <reason>) and stage again", ent.ID, err, ent.ID)
	}
	dueStr := due.Format(time.RFC3339)
	e.adminAction("stage", reason, "id", ent.ID, "due", dueStr)
	if weaken {
		e.send(events.EvWeakenStaged, map[string]string{"id": ent.ID, "settings": strings.Join(weakSettings, ", "), "due": dueStr, "caller": ent.Caller})
	}
	fmt.Fprintf(e.out, "staged %s for %s (%s local)\n", ent.ID, dueStr, due.In(time.Local).Format("2006-01-02 15:04 MST"))
	if due.Minute() != 0 || due.Second() != 0 {
		fmt.Fprintf(e.out, "note: the sync starts adhibp-pso on the hour, so this change applies at the first hourly tick at or after %s\n", dueStr)
	}
	return nil
}

// stageChanges turns the plan into one PSOChange per updated PSO, or refuses
// a plan that holds anything else: a change of another kind, a PSO setting
// outside ad.StageableAttributes, no PSO setting change at all, or a setting
// that a pending entry already stages for that PSO. Expected is the PSO's
// live settings, New what apply would write; the rotate PSO inherits the
// baseline settings and gets its own change.
func stageChanges(ctx context.Context, cfg *config.Config, adm ad.Admin, p *plan.Plan, staged []stage.Entry) ([]stage.PSOChange, error) {
	var updates []plan.Change
	for _, ch := range p.Changes {
		if ch.Kind != "pso" || ch.Action != "update" || ch.Op == nil || ch.Op.PSO == nil {
			return nil, usagef("only PSO setting changes can be staged, and the plan also has %s %s %s: apply it normally first (adhibp apply), then stage", ch.Action, ch.Kind, ch.Target)
		}
		updates = append(updates, ch)
	}
	baseline, rotate := cfg.Domain().ResolvedPolicies()
	// plan keeps a pending entry's settings at their expected values, so a
	// config value that differs from the entry's new one is no change here:
	// refuse it rather than stage the rest and leave that edit unapplied.
	yaml := map[string]ad.PSOSettings{"baseline": configPSOSettings(baseline), "rotate": configPSOSettings(rotate)}
	for _, en := range staged {
		for _, pc := range en.PSOs {
			y, ok := yaml[pc.Role]
			if !ok {
				continue
			}
			for _, a := range pc.Attrs {
				if !stage.SameValue(a, pc.New, y) {
					f := stage.Field(a)
					return nil, usagef("staged change %s already sets %s to %s, the config now says %s: cancel it first (adhibp stage cancel %s)",
						en.ID, f, drift.FormatPSOValue(f, pc.New), drift.FormatPSOValue(f, y), en.ID)
				}
			}
		}
	}
	if len(updates) == 0 {
		return nil, usagef("no PSO settings change to stage: edit the PSO settings in the config first")
	}
	all, err := adm.ListPSOs(ctx)
	if err != nil {
		return nil, fmt.Errorf("list PSOs: %w", err)
	}
	var out []stage.PSOChange
	for _, ch := range updates {
		var live *ad.PSOInfo
		for i := range all {
			if strings.EqualFold(all[i].DN, ch.Op.DN) {
				live = &all[i]
			}
		}
		if live == nil {
			return nil, fmt.Errorf("PSO %s (%s) not found", ch.Target, ch.Op.DN)
		}
		want := *ch.Op.PSO
		if live.Settings.Precedence != want.Precedence || live.Settings.Reversible != want.Reversible {
			return nil, usagef("only PSO setting changes can be staged, and PSO %s changes more than its settings (%s): apply it normally first (adhibp apply), then stage", ch.Target, ch.Detail)
		}
		// The planned precedence is the role's (baseline and rotate never
		// share one).
		var role string
		switch want.Precedence {
		case baseline.Precedence:
			role = "baseline"
		case rotate.Precedence:
			role = "rotate"
		default:
			return nil, fmt.Errorf("PSO %s: precedence %d is neither the baseline's nor the rotate's", ch.Target, want.Precedence)
		}
		attrs := stage.ChangedAttrs(live.Settings, want)
		if len(attrs) == 0 {
			continue
		}
		for _, en := range staged {
			for _, pc := range en.PSOs {
				if pc.Role != role {
					continue
				}
				for _, a := range attrs {
					if slices.Contains(pc.Attrs, a) {
						return nil, usagef("staged change %s already sets %s: cancel it first (adhibp stage cancel %s)", en.ID, stage.Field(a), en.ID)
					}
				}
			}
		}
		out = append(out, stage.PSOChange{Role: role, GUID: hex.EncodeToString(live.GUID[:]), Name: live.Name, DN: live.DN,
			Attrs: attrs, Expected: live.Settings, New: want})
	}
	if len(out) == 0 {
		return nil, usagef("no PSO settings change to stage: edit the PSO settings in the config first")
	}
	return out, nil
}

// configPSOSettings is the settings a resolved config PSO asks for.
func configPSOSettings(p config.PSO) ad.PSOSettings {
	return ad.PSOSettings{Precedence: p.Precedence, MinLength: p.MinLength, History: p.History, Complexity: p.Complexity,
		MaxAge: p.MaxAge.Std(), MinAge: p.MinAge.Std(), LockoutThreshold: p.Lockout.Threshold,
		LockoutDuration: p.Lockout.Duration.Std(), LockoutWindow: p.Lockout.Window.Std()}
}

// stageList prints the pending staged changes.
func (e *env) stageList(c *common) error {
	cfg, _, _, err := stagingConfig(c)
	if err != nil {
		return err
	}
	// The one place results.jsonl is to be imported (importResults, Task
	// 8), before the list is read, so applied and failed entries are gone
	// from it.
	staged, err := stagedEntries(cfg, c.paths())
	if err != nil {
		return err
	}
	if len(staged) == 0 {
		fmt.Fprintln(e.out, "no staged changes")
		return nil
	}
	slices.SortStableFunc(staged, func(a, b stage.Entry) int { return a.Due.Compare(b.Due) })
	for i, en := range staged {
		if i > 0 {
			fmt.Fprintln(e.out)
		}
		head := fmt.Sprintf("%s  due %s (%s)", en.ID, en.Due.In(time.Local).Format("2006-01-02 15:04 MST"), en.Due.UTC().Format(time.RFC3339))
		if en.Weaken {
			head += "  weakens"
		}
		fmt.Fprintln(e.out, head)
		fmt.Fprintf(e.out, "  by %s: %s\n", en.Caller, en.Reason)
		for _, pc := range en.PSOs {
			for _, attr := range pc.Attrs {
				f := stage.Field(attr)
				line := fmt.Sprintf("  pso %s (%s)  %s %s → %s", pc.Name, pc.Role, f,
					drift.FormatPSOValue(f, pc.Expected), drift.FormatPSOValue(f, pc.New))
				if stage.Weakens(attr, pc.Expected, pc.New) {
					line += "  weakens"
				}
				fmt.Fprintln(e.out, line)
			}
		}
	}
	return nil
}

// stageCancel cancels the pending staged change id.
func (e *env) stageCancel(ctx context.Context, c *common, id string) error {
	reason, err := needReason(c.reason)
	if err != nil {
		return err
	}
	cfg, _, _, err := stagingConfig(c)
	if err != nil {
		return err
	}
	staged, err := stagedEntries(cfg, c.paths())
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(staged, func(en stage.Entry) bool { return en.ID == id }) {
		return fmt.Errorf("no staged change %s (adhibp stage list shows them)", id)
	}
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer adm.Close()
	host, err := e.newHost(c.root)
	if err != nil {
		return err
	}
	if err := e.cancelStaged(ctx, adm, cfg, host, c.paths(), []string{id}, reason); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "staged change %s cancelled\n", id)
	return nil
}
