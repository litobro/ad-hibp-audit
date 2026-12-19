package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/version"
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

// dueNotWrittenError is removeStaged's error when staged.json was rewritten
// but due.json was not: the entries are gone, and the sync may still start
// adhibp-pso at a due time that no entry has any more, which then finds
// nothing to do.
type dueNotWrittenError struct{ err error }

func (d *dueNotWrittenError) Error() string {
	return fmt.Sprintf("staged.json was rewritten, but due.json could not be (%v): the sync may start adhibp-pso at a due time no entry has any more, which then does nothing; the next adhibp stage or stage cancel rewrites due.json", d.err)
}

func (d *dueNotWrittenError) Unwrap() error { return d.err }

// removeStaged removes the entries ids from staged.json and rewrites
// staged.json and then due.json with their ACLs. It returns the ids it
// removed: an id no longer in staged.json is skipped, and with none left to
// remove nothing is written. When staged.json was rewritten but due.json
// was not, gone is still returned, with a *dueNotWrittenError.
func removeStaged(ctx context.Context, adm ad.Admin, cfg *config.Config, host plan.Host, paths service.Paths, ids []string) (gone []string, err error) {
	s, err := stage.ReadStaged(paths.PSOStaged())
	if err != nil {
		return nil, err
	}
	for _, en := range s.Entries {
		if slices.Contains(ids, en.ID) {
			gone = append(gone, en.ID)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	s.Entries = withoutEntries(s.Entries, gone)
	stagedSDDL, dueSDDL, err := plan.StagedFileSDDLs(ctx, cfg, adm)
	if err != nil {
		return nil, err
	}
	if err := stage.WriteStaged(func(path string, b []byte) error { return host.WriteFileAtomic(path, stagedSDDL, b) }, paths.PSOStaged(), s); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(stage.DueOf(s), "", "  ")
	if err == nil {
		err = host.WriteFileAtomic(paths.PSODue(), dueSDDL, append(b, '\n'))
	}
	if err != nil {
		return gone, &dueNotWrittenError{err}
	}
	return gone, nil
}

// cancelStaged removes the entries ids from staged.json (removeStaged) and
// emits one 1900 stage_cancel per entry removed, also when only due.json
// could not be rewritten (the error then is a *dueNotWrittenError).
func (e *env) cancelStaged(ctx context.Context, adm ad.Admin, cfg *config.Config, host plan.Host, paths service.Paths, ids []string, reason string) error {
	gone, err := removeStaged(ctx, adm, cfg, host, paths, ids)
	for _, id := range gone {
		e.adminAction("stage_cancel", reason, "id", id)
	}
	return err
}

// desiredForStaged rewrites desired.json for the latest config version with
// entries as the pending staged changes: the hourly drift check then
// accepts a staged value once it is due (drift.PSOWant.Staged). stage and
// stage cancel change the entries without an apply, which otherwise
// rewrites desired.json.
func (e *env) desiredForStaged(ctx context.Context, adm ad.Admin, reg *plan.ApplyRegistry, host plan.Host, entries []stage.Entry) error {
	latest, err := reg.LatestVersion()
	if err != nil {
		return fmt.Errorf("no recorded config version: %w", err)
	}
	cfg, err := config.Parse(latest.Config)
	if err != nil {
		return fmt.Errorf("config version %d: %w", latest.ID, err)
	}
	return e.writeDesired(ctx, adm, reg, host, cfg, latest.SHA256, latest.ID, plan.Options{Staged: entries, Now: e.now()})
}

// importResults imports the final outcomes adhibp-pso recorded in
// results.jsonl (it can write neither apply.db nor staged.json). An
// applied entry whose PSOs read back with its new values becomes a config
// version of kind staged_pso holding adhibp.yaml when that is still the
// file it was staged from, else the latest version's YAML with the staged
// values written in (adhibp.yaml too when it is that version unedited;
// the latest version's YAML as is, with a warning, when they cannot be
// written without changing another setting); one whose PSOs
// do not is an admin_actions row staged_unverified, and one whose PSOs
// cannot be read stays for a later import. A drifted, write_failed or late one an
// admin_actions row staged_<outcome>, with no 1900 (adhibp-pso raised
// 1801). Every entry with a final outcome then leaves staged.json and
// due.json, and desired.json is rewritten without it. A paused result is
// not final and is ignored; of several final results for one id the last
// wins; an id no longer in staged.json was imported already, and a row a
// failed earlier import recorded is not recorded twice. With no config,
// policies.staging off or no state\pso it does nothing; it connects to AD
// only when there is something to import.
func (e *env) importResults(ctx context.Context, c *common) (imported int, err error) {
	cfg, raw, diskSHA, err := c.loadConfig()
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if !cfg.Domain().Policies.Staging {
		return 0, nil
	}
	paths := c.paths()
	if _, err := os.Stat(paths.PSODir()); errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	s, err := stage.ReadStaged(paths.PSOStaged())
	if err != nil {
		return 0, fmt.Errorf("staged changes: %w", err)
	}
	// results.jsonl is written by the PSO gMSA: untrusted (ReadResults
	// skips unknown outcomes and cleans the text).
	results, unknown, err := stage.ReadResultsCounted(paths.PSOResults())
	if err != nil {
		return 0, fmt.Errorf("staged change results: %w", err)
	}
	if unknown > 0 {
		fmt.Fprintf(e.errOut, "warning: %s: %d line(s) with an unknown outcome ignored\n", paths.PSOResults(), unknown)
	}
	now := e.now()
	byID := map[string]stage.Entry{}
	for _, en := range s.Entries {
		byID[en.ID] = en
	}
	final := map[string]stage.Result{}
	for _, r := range results {
		en, ok := byID[r.ID]
		if !ok || !stage.Final(r.Outcome) {
			continue
		}
		// adhibp-pso handles an entry only once it is due: a final result
		// dated earlier is forged (an early write made to look applied, or
		// a pending entry made to look finished).
		if r.At.Before(en.Created) || r.At.Before(en.Due.Add(-resultSkew)) || r.At.After(now.Add(maxResultAhead)) {
			fmt.Fprintf(e.errOut, "warning: %s: %s result for %s at %s ignored: before the change was due or in the future\n",
				paths.PSOResults(), r.Outcome, r.ID, r.At.UTC().Format(time.RFC3339))
			continue
		}
		final[r.ID] = r
	}
	var done []stage.Entry
	for _, en := range s.Entries {
		if _, ok := final[en.ID]; ok {
			done = append(done, en)
		} else if now.Sub(en.Due) > overdueAfter {
			// adhibp-pso records late for it once started: it was not
			// started, or could not record a result.
			fmt.Fprintf(e.errOut, "warning: staged change %s was due %s and has no result: check adhibp-pso, then cancel or re-stage\n",
				en.ID, en.Due.UTC().Format(time.RFC3339))
		}
	}
	if len(done) == 0 {
		return 0, nil
	}

	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return 0, err
	}
	defer adm.Close()
	host, err := e.newHost(c.root)
	if err != nil {
		return 0, err
	}
	reg, err := registry(host)
	if err != nil {
		return 0, hintRegistry(err)
	}
	latest, err := reg.LatestVersion()
	if err != nil {
		return 0, fmt.Errorf("no config version to record the staged changes in: %w", err)
	}
	// cur is the config of the latest version as the import goes on.
	curRaw, curSHA, curID := latest.Config, latest.SHA256, latest.ID
	curCfg, err := config.Parse(curRaw)
	if err != nil {
		return 0, fmt.Errorf("config version %d: %w", curID, err)
	}
	vs, err := reg.Versions(0)
	if err != nil {
		return 0, hintRegistry(err)
	}
	xs, err := reg.AdminActions()
	if err != nil {
		return 0, hintRegistry(err)
	}
	// note records an admin_actions row for entry en once (a failed
	// earlier import may have recorded it).
	note := func(en stage.Entry, at time.Time, action, d string) error {
		if slices.ContainsFunc(xs, func(x state.AdminAction) bool {
			f := strings.Fields(x.Detail)
			return x.Action == action && len(f) > 0 && f[0] == "id="+en.ID
		}) {
			return nil
		}
		detail := "id=" + en.ID
		if d != "" {
			detail += " detail=" + truncate(d, 200)
		}
		return reg.AddAdminAction(state.AdminAction{At: at.UTC(), Caller: en.Caller, Action: action,
			Reason: "staged " + en.ID + ": " + en.Reason, Detail: detail, Via: e.viaOrCLI(), ExeVersion: version.Version})
	}
	checks := verifyAll(ctx, adm, done, final)
	var ids []string
	for _, en := range done {
		r := final[en.ID]
		reason := "staged " + en.ID + ": " + en.Reason
		if r.Outcome != "applied" {
			if err := note(en, r.At, "staged_"+r.Outcome, r.Detail); err != nil {
				return 0, err
			}
			fmt.Fprintf(e.out, "staged change %s not applied (%s): %s\n", en.ID, r.Outcome, r.Detail)
			ids = append(ids, en.ID)
			continue
		}
		// adhibp-pso's word is not enough: the PSOs must hold the values.
		bad, err := checks[en.ID].bad, checks[en.ID].err
		if err != nil {
			fmt.Fprintf(e.errOut, "warning: staged change %s: adhibp-pso reports it applied, but its PSOs cannot be read (%v); it is imported later\n", en.ID, err)
			continue
		}
		if len(bad) > 0 {
			d := strings.Join(bad, "; ")
			if err := note(en, r.At, "staged_unverified", d); err != nil {
				return 0, err
			}
			fmt.Fprintf(e.errOut, "warning: staged change %s: adhibp-pso reports it applied, but %s: no config version recorded; check the PSO and run adhibp plan\n", en.ID, d)
			ids = append(ids, en.ID)
			continue
		}
		// The version records the config the change was staged from when
		// adhibp.yaml still is that file (edit, stage, wait); else the
		// latest version's, with the staged values written in when they
		// can be.
		recRaw, recSHA, recCfg := curRaw, curSHA, curCfg
		rewrite := false
		if diskSHA == en.ConfigSHA256 {
			recRaw, recSHA, recCfg = raw, diskSHA, cfg
		} else if r2, c2, ok := withStagedValues(curRaw, en); ok {
			// The file changed since staging (edited again, or replaced by
			// a rollback or drift adopt --discard-edits): the latest
			// version with the settings now in effect (spec 8.2). When
			// adhibp.yaml is that version, with no edits of its own, it
			// gets them too, as drift adopt writes them; else plan would
			// propose reverting them.
			recRaw, recSHA, recCfg = r2, sha256Hex(r2), c2
			rewrite = diskSHA == curSHA && recSHA != curSHA
		}
		if !slices.ContainsFunc(vs, func(v state.ConfigVersion) bool {
			return v.Kind == "staged_pso" && strings.HasPrefix(v.Reason, "staged "+en.ID+":")
		}) {
			id, err := reg.AddVersion(state.ConfigVersion{AppliedAt: r.At.UTC(), Caller: en.Caller, Reason: reason, Kind: "staged_pso",
				ExeVersion: version.Version, Config: recRaw, SHA256: recSHA, PlanSummary: stagedSummary(en)})
			if err != nil {
				return 0, err
			}
			fmt.Fprintf(e.out, "staged change %s applied at %s: recorded config version %d\n", en.ID, r.At.UTC().Format(time.RFC3339), id)
			curRaw, curSHA, curCfg, curID = recRaw, recSHA, recCfg, id
			if rewrite {
				if err := e.rewriteConfigFile(c, raw, recRaw); err != nil {
					fmt.Fprintf(e.errOut, "warning: staged change %s: adhibp.yaml not updated with its values (%v): plan proposes reverting them until it says what version %d says\n", en.ID, err, id)
				} else {
					raw, diskSHA, cfg = recRaw, recSHA, recCfg
				}
			}
		}
		e.warnStagedNotInConfig(en, curCfg, curID)
		ids = append(ids, en.ID)
	}
	if len(ids) == 0 {
		return 0, nil
	}
	_, rmErr := removeStaged(ctx, adm, cfg, host, paths, ids)
	if rmErr != nil && !errors.As(rmErr, new(*dueNotWrittenError)) {
		return 0, fmt.Errorf("recorded, but staged.json not rewritten: %w", rmErr)
	}
	// desired.json no longer holds the imported entries back.
	opts := plan.Options{Staged: withoutEntries(s.Entries, ids), Now: now}
	if err := e.writeDesired(ctx, adm, reg, host, curCfg, curSHA, 0, opts); err != nil {
		return len(ids), fmt.Errorf("desired.json not written: %w", errors.Join(err, rmErr))
	}
	return len(ids), rmErr
}

// maxResultAhead is how far past the CLI's clock a result's time may be
// (same host; a little skew is allowed), and resultSkew how far before the
// entry's due time.
const (
	maxResultAhead = 5 * time.Minute
	resultSkew     = time.Minute
)

// overdueAfter is how long past due an entry may be without a final result
// before the CLI flags it (adhibp-pso records late past 24 h).
const overdueAfter = 24 * time.Hour

// check is the verification of one applied entry (verifyAll).
type check struct {
	bad []string
	err error
}

// verifyAll verifies every applied entry of done (verifyApplied), the
// latest due first: a setting that a later entry of this import also sets
// is left to that entry only when that entry verified clean.
func verifyAll(ctx context.Context, adm ad.Admin, done []stage.Entry, final map[string]stage.Result) map[string]check {
	var applied []stage.Entry
	for _, en := range done {
		if final[en.ID].Outcome == "applied" {
			applied = append(applied, en)
		}
	}
	slices.SortFunc(applied, func(a, b stage.Entry) int {
		if c := b.Due.Compare(a.Due); c != 0 {
			return c
		}
		return strings.Compare(b.ID, a.ID)
	})
	out := map[string]check{}
	var clean []stage.Entry // verified clean, all due later than the one at hand
	for _, en := range applied {
		bad, err := verifyApplied(ctx, adm, en, clean)
		out[en.ID] = check{bad, err}
		if err == nil && len(bad) == 0 {
			clean = append(clean, en)
		}
	}
	return out
}

// verifyApplied reads the PSOs of applied entry en by objectGUID and lists
// each staged setting that does not hold the entry's new value, but for a
// setting one of later (entries due after en that verified clean) also
// sets. A PSO that no longer exists is listed; any other read error is
// returned.
func verifyApplied(ctx context.Context, adm ad.Admin, en stage.Entry, later []stage.Entry) ([]string, error) {
	setLater := func(pc stage.PSOChange, attr string) bool {
		for _, o := range later {
			for _, opc := range o.PSOs {
				if strings.EqualFold(opc.GUID, pc.GUID) && slices.Contains(opc.Attrs, attr) {
					return true
				}
			}
		}
		return false
	}
	var bad []string
	for _, pc := range en.PSOs {
		b, err := hex.DecodeString(pc.GUID)
		if err != nil || len(b) != len(ad.GUID{}) {
			bad = append(bad, fmt.Sprintf("%s %s: invalid objectGUID", pc.Role, pc.Name))
			continue
		}
		info, err := adm.ReadPSOByGUID(ctx, ad.GUID(b))
		if errors.Is(err, ad.ErrNotFound) {
			bad = append(bad, fmt.Sprintf("%s %s: not found", pc.Role, pc.Name))
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", pc.Role, pc.Name, err)
		}
		for _, a := range pc.Attrs {
			if setLater(pc, a) || stage.SameValue(a, pc.New, info.Settings) {
				continue
			}
			f := stage.Field(a)
			bad = append(bad, fmt.Sprintf("%s %s %s is %s, not %s", pc.Role, pc.Name, f,
				drift.FormatPSOValue(f, info.Settings), drift.FormatPSOValue(f, pc.New)))
		}
	}
	return bad, nil
}

// rewriteConfigFile replaces adhibp.yaml (old bytes) with b, keeping the
// old bytes in adhibp.yaml.bak.
func (e *env) rewriteConfigFile(c *common, old, b []byte) error {
	path := c.configPath()
	if err := writeBak(path+".bak", old); err != nil {
		return fmt.Errorf("write backup: %w", err)
	}
	if err := writeInPlace(path, b); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "adhibp.yaml updated with the staged values (the previous file is in %s.bak)\n", path)
	return nil
}

// withStagedValues writes en's new values into the config raw, as drift
// adopt writes live values: the baseline keys, and the rotate's own
// max_age and min_age where the rotate PSO does not take the value from
// the baseline. ok is false, and nothing is to be recorded from it, when
// the result does not parse or does not hold every new value of en.
func withStagedValues(raw []byte, en stage.Entry) (out []byte, cfg *config.Config, ok bool) {
	out = raw
	set := func(role, f string, s ad.PSOSettings) bool {
		var err error
		out, err = config.SetPath(out, "domains[0].policies."+role+"."+f, adoptValue(f, s))
		return err == nil
	}
	holds := func(c *config.Config, pc stage.PSOChange, a string) bool {
		baseline, rotate := c.Domain().ResolvedPolicies()
		y := configPSOSettings(baseline)
		if pc.Role == "rotate" {
			y = configPSOSettings(rotate)
		}
		return stage.SameValue(a, pc.New, y)
	}
	for _, pc := range en.PSOs {
		if pc.Role != "baseline" {
			continue
		}
		for _, a := range pc.Attrs {
			if !set("baseline", stage.Field(a), pc.New) {
				return nil, nil, false
			}
		}
	}
	cfg, err := config.Parse(out)
	if err != nil {
		return nil, nil, false
	}
	for _, pc := range en.PSOs {
		if pc.Role != "rotate" {
			continue
		}
		for _, a := range pc.Attrs {
			if f := stage.Field(a); !holds(cfg, pc, a) && (f == "max_age" || f == "min_age") && !set("rotate", f, pc.New) {
				return nil, nil, false
			}
		}
	}
	if cfg, err = config.Parse(out); err != nil {
		return nil, nil, false
	}
	for _, pc := range en.PSOs {
		for _, a := range pc.Attrs {
			if !holds(cfg, pc, a) {
				return nil, nil, false
			}
		}
	}
	// No other setting may change: a baseline value the rotate PSO
	// inherits, when en does not stage it on the rotate PSO, would then
	// be drift there.
	before, err := config.Parse(raw)
	if err != nil {
		return nil, nil, false
	}
	b0, r0 := before.Domain().ResolvedPolicies()
	b1, r1 := cfg.Domain().ResolvedPolicies()
	was := map[string]ad.PSOSettings{"baseline": configPSOSettings(b0), "rotate": configPSOSettings(r0)}
	now := map[string]ad.PSOSettings{"baseline": configPSOSettings(b1), "rotate": configPSOSettings(r1)}
	for _, role := range []string{"baseline", "rotate"} {
		for _, a := range ad.StageableAttributes {
			staged := slices.ContainsFunc(en.PSOs, func(pc stage.PSOChange) bool { return pc.Role == role && slices.Contains(pc.Attrs, a) })
			if !staged && !stage.SameValue(a, was[role], now[role]) {
				return nil, nil, false
			}
		}
	}
	return out, cfg, true
}

// warnStagedNotInConfig warns when config version id, the one an applied
// staged change was recorded with, does not hold the value it wrote (the
// config was edited and staged but not applied since): desired.json follows
// that version, so the drift check then reports the staged value.
func (e *env) warnStagedNotInConfig(en stage.Entry, cfg *config.Config, id int64) {
	baseline, rotate := cfg.Domain().ResolvedPolicies()
	yaml := map[string]ad.PSOSettings{"baseline": configPSOSettings(baseline), "rotate": configPSOSettings(rotate)}
	for _, pc := range en.PSOs {
		y, ok := yaml[pc.Role]
		if !ok {
			continue
		}
		for _, a := range pc.Attrs {
			if !stage.SameValue(a, pc.New, y) {
				f := stage.Field(a)
				fmt.Fprintf(e.errOut, "warning: staged change %s set %s of pso %s to %s, but config version %d says %s: the drift check reports it until a config that says %s is applied (adhibp apply)\n",
					en.ID, f, pc.Name, drift.FormatPSOValue(f, pc.New), id, drift.FormatPSOValue(f, y), drift.FormatPSOValue(f, pc.New))
			}
		}
	}
}

// stagedSummary is the plan summary of a staged_pso version: one line per
// setting the entry changed.
func stagedSummary(en stage.Entry) string {
	var lines []string
	for _, pc := range en.PSOs {
		for _, a := range pc.Attrs {
			f := stage.Field(a)
			lines = append(lines, fmt.Sprintf("update pso %s  %s %s → %s", pc.Name, f, drift.FormatPSOValue(f, pc.Expected), drift.FormatPSOValue(f, pc.New)))
		}
	}
	return strings.Join(lines, "\n")
}

// truncate shortens s to at most n bytes, at a rune boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// importOrWarn runs importResults for cmd; a failure is a warning only.
func (e *env) importOrWarn(ctx context.Context, c *common, cmd string) error {
	_, err := e.importResults(ctx, c)
	if err != nil {
		fmt.Fprintf(e.errOut, "%s: warning: staged change results not imported: %v\n", cmd, err)
	}
	return err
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
		return e.finish("stage", e.stageList(ctx, &c))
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
	cfg, raw, sha, err := stagingConfig(c)
	if err != nil {
		return err
	}
	now := e.now()
	due, err := parseAt(at, now, time.Local)
	if err != nil {
		return err
	}
	e.importOrWarn(ctx, c, "stage")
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
	if err := onlyStageableEdits(reg, raw); err != nil {
		return err
	}
	// Planned as apply would: pending entries keep their settings at the
	// expected values, so only what is not yet staged is a change.
	p, err := plan.BuildWith(ctx, cfg, sha, adm, reg, host, plan.Options{Staged: staged, Now: now})
	if err != nil {
		return err
	}
	for _, w := range append(slices.Clone(p.Warnings), p.ExpiryWarnings...) {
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
	if err == nil {
		err = host.WriteFileAtomic(paths.PSODue(), dueSDDL, append(b, '\n'))
	}
	if err != nil {
		// The sync would not start adhibp-pso for the entry: take it out
		// of staged.json again, so nothing is half staged.
		prev := stage.Staged{Version: 1, Entries: staged}
		if rerr := stage.WriteStaged(func(path string, b []byte) error { return host.WriteFileAtomic(path, stagedSDDL, b) }, paths.PSOStaged(), prev); rerr != nil {
			return fmt.Errorf("staged %s, but due.json could not be written (%w) and staged.json not restored (%v): cancel it (adhibp stage cancel %s -m <reason>) and stage again", ent.ID, err, rerr, ent.ID)
		}
		return fmt.Errorf("due.json could not be written (%w): nothing staged", err)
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
	// The hourly drift check must accept the new values once due.
	if err := e.desiredForStaged(ctx, adm, reg, host, s.Entries); err != nil {
		return fmt.Errorf("staged %s, but desired.json was not rewritten (%w): the hourly drift check reports the new values once adhibp-pso writes them, until the next adhibp apply rewrites it", ent.ID, err)
	}
	return nil
}

// stageableKeyRE matches the config keys of the stageable PSO settings.
var stageableKeyRE = regexp.MustCompile(`^domains\[\d+\]\.policies\.(baseline\.(min_length|history|complexity|max_age|min_age|lockout\.(threshold|duration|window))|rotate\.(max_age|min_age))$`)

// onlyStageableEdits refuses a config that differs from the latest version
// in a key other than a stageable PSO setting: the staged_pso version the
// import records holds the whole file, so those edits would be recorded as
// applied without ever being applied.
func onlyStageableEdits(reg *plan.ApplyRegistry, raw []byte) error {
	latest, err := reg.LatestVersion()
	if err != nil {
		return fmt.Errorf("no recorded config version (apply the config first): %w", err)
	}
	changes, err := config.Diff(latest.Config, raw)
	if err != nil {
		return fmt.Errorf("compare with version %d: %w", latest.ID, err)
	}
	var other []string
	for _, ch := range changes {
		if !stageableKeyRE.MatchString(ch.Path) {
			other = append(other, ch.Path)
		}
	}
	if len(other) > 0 {
		return usagef("the config also changes %s since version %d: apply the other edits first (adhibp apply), then stage", strings.Join(other, ", "), latest.ID)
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
func (e *env) stageList(ctx context.Context, c *common) error {
	cfg, _, _, err := stagingConfig(c)
	if err != nil {
		return err
	}
	// Imported first, so applied and failed entries are gone from the
	// list. A failure is reported (exit 1) after the list is printed.
	impErr := e.importOrWarn(ctx, c, "stage list")
	staged, err := stagedEntries(cfg, c.paths())
	if err != nil {
		return err
	}
	if impErr != nil {
		impErr = errors.New("staged change results not imported (see the warning above)")
	}
	if len(staged) == 0 {
		fmt.Fprintln(e.out, "no staged changes")
		return impErr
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
	return impErr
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
	e.importOrWarn(ctx, c, "stage cancel")
	staged, err := stagedEntries(cfg, c.paths())
	if err != nil {
		return err
	}
	i := slices.IndexFunc(staged, func(en stage.Entry) bool { return en.ID == id })
	if i < 0 {
		return fmt.Errorf("no staged change %s (adhibp stage list shows them)", id)
	}
	if !staged[i].Due.After(e.now()) {
		if err := e.psoStopped(); err != nil {
			return fmt.Errorf("staged change %s is due and %v: it may be applying it now; retry once adhibp-pso has stopped (adhibp status shows it)", id, err)
		}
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
		if !errors.As(err, new(*dueNotWrittenError)) {
			return err
		}
		fmt.Fprintf(e.out, "staged change %s cancelled\n", id)
		return errors.Join(err, e.desiredAfterCancel(ctx, adm, host, c, id))
	}
	fmt.Fprintf(e.out, "staged change %s cancelled\n", id)
	return e.desiredAfterCancel(ctx, adm, host, c, id)
}

// psoStopped returns nil when adhibp-pso is stopped or not installed, and
// says why not otherwise (the SCM query upgrade uses).
func (e *env) psoStopped() error {
	if e.svc == nil {
		return nil
	}
	st, err := e.svc.State(service.PSOServiceName)
	switch {
	case errors.Is(err, errNoService):
		return nil
	case err != nil:
		return fmt.Errorf("whether adhibp-pso is running cannot be told (%v)", err)
	case st != "stopped":
		return fmt.Errorf("adhibp-pso is %s", st)
	}
	return nil
}

// desiredAfterCancel rewrites desired.json without the cancelled entry
// id, so the hourly drift check no longer accepts its value after due.
func (e *env) desiredAfterCancel(ctx context.Context, adm ad.Admin, host plan.Host, c *common, id string) error {
	reg, err := registry(host)
	if err == nil {
		var s stage.Staged
		if s, err = stage.ReadStaged(c.paths().PSOStaged()); err == nil {
			err = e.desiredForStaged(ctx, adm, reg, host, s.Entries)
		}
	}
	if err != nil {
		return fmt.Errorf("staged change %s cancelled, but desired.json was not rewritten (%w): the hourly drift check still accepts its value after its due time until the next apply", id, err)
	}
	return nil
}
