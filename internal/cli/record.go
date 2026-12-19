package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

// baselineReason marks the version plan or apply records for an install
// made before history existed (design section 5.1).
const baselineReason = "baseline (recorded at upgrade)"

// applied is what a successful apply recorded: the exact bytes whose hash
// apply checked, never a re-read of the file.
type applied struct {
	kind, reason string
	raw          []byte
	sha          string
	p            *plan.Plan
}

// keyEffects sorts changed keys by the service that reads them.
type keyEffects struct {
	syncPaths    []string // keys adhibp-sync reads at start
	auditChanged bool     // a key the audit service reads changed
}

func effectsOf(changes []config.KeyChange) keyEffects {
	var k keyEffects
	for _, c := range changes {
		switch config.ReaderOf(c.Path) {
		case config.ReaderSync:
			k.syncPaths = append(k.syncPaths, c.Path)
		case config.ReaderAudit:
			k.auditChanged = true
		case config.ReaderBoth:
			k.syncPaths = append(k.syncPaths, c.Path)
			k.auditChanged = true
		}
	}
	return k
}

func keyPaths(changes []config.KeyChange) string {
	ps := make([]string, len(changes))
	for i, c := range changes {
		ps[i] = c.Path
	}
	return strings.Join(ps, ", ")
}

const auditNextStart = "the audit service reads the new config at its next start; a running audit finishes with the old one"

// recordApplied writes the config version for a successful apply and
// restarts adhibp-sync, if it is running, when a key it reads changed or
// the apply changed an Event Log source or channel. It returns the new
// version's id, or 0 when nothing was written. A history that is not
// available (the registry still held, or admin\ missing) is retried once
// and then reported on stderr without failing the apply. A failed restart
// is returned after the version is recorded.
func (e *env) recordApplied(ctx context.Context, reg *plan.ApplyRegistry, a applied) (int64, error) {
	id, err := e.writeVersion(ctx, reg, a)
	if errors.Is(err, plan.ErrHistoryUnavailable) {
		// apply has finished: admin\ exists and the registry is released.
		id, err = e.writeVersion(ctx, reg, a)
	}
	if errors.Is(err, plan.ErrHistoryUnavailable) {
		fmt.Fprintf(e.errOut, "history not recorded: %v\n", err)
		return 0, nil
	}
	return id, err
}

func (e *env) writeVersion(ctx context.Context, reg *plan.ApplyRegistry, a applied) (int64, error) {
	latest, err := reg.LatestVersion()
	have := err == nil
	if err != nil && !errors.Is(err, state.ErrNoVersion) {
		return 0, err
	}
	if have && len(a.p.Changes) == 0 && latest.SHA256 == a.sha {
		fmt.Fprintf(e.out, "no changes; config matches version %d\n", latest.ID)
		return 0, nil
	}
	var fx keyEffects
	restart := !have // nothing to compare with: the sync service reads everything
	if have {
		changes, err := config.Diff(latest.Config, a.raw)
		if err != nil {
			return 0, fmt.Errorf("compare with version %d: %w", latest.ID, err)
		}
		fx = effectsOf(changes)
		restart = config.NeedsSyncRestart(changes)
	}
	// adhibp-sync picks its Event Log channels when it starts: one that is
	// running while apply registers them would never write to them.
	channels := have && changesEventLog(a.p)
	id, err := reg.AddVersion(state.ConfigVersion{
		AppliedAt: e.now().UTC(), Caller: e.caller(), Reason: a.reason, Kind: a.kind,
		ExeVersion: version.Version, Config: a.raw, SHA256: a.sha, PlanSummary: a.p.Summary(),
	})
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(e.out, "recorded config version %d\n", id)
	if fx.auditChanged {
		fmt.Fprintln(e.out, auditNextStart)
	}
	if restart || channels {
		// Only a running adhibp-sync is restarted; a stopped one is left
		// stopped (first install: apply, then start the services).
		restarted, err := e.restartSync(ctx)
		if err != nil {
			fmt.Fprintf(e.errOut, "adhibp-sync was not restarted: %v\nhint: start it with: sc start adhibp-sync\n", err)
			return id, fmt.Errorf("restart adhibp-sync: %w", err)
		}
		if !restarted {
			fmt.Fprintln(e.out, "adhibp-sync is not running; it reads the new config when it starts")
			return id, nil
		}
		var why []string
		switch {
		case !have:
			why = append(why, "it reads: every key; no earlier version to compare")
		case restart:
			why = append(why, "it reads: "+strings.Join(fx.syncPaths, ", "))
		}
		if channels {
			why = append(why, "it writes to the new Event Log channels")
		}
		fmt.Fprintf(e.out, "restarted adhibp-sync (%s)\n", strings.Join(why, "; "))
	}
	return id, nil
}

// changesEventLog reports whether p registers or changes an Event Log
// source or channel.
func changesEventLog(p *plan.Plan) bool {
	for _, c := range p.Changes {
		if c.Kind == "eventlog" {
			return true
		}
	}
	return false
}

// writeDesired writes state\desired.json for the hourly drift check after a
// successful apply (design 6.2). version is the id recordApplied returned;
// 0 means nothing was recorded (the config matches the latest version), and
// desired.json is written for the latest version. It is always rewritten:
// it is cheap, and an apply that recorded nothing may still have changed
// what it holds (a moved group, a new build's format).
// opts carries the staged entries and time the apply planned with.
func (e *env) writeDesired(ctx context.Context, adm ad.Admin, reg *plan.ApplyRegistry, host plan.Host, cfg *config.Config, sha string, version int64, opts plan.Options) error {
	path := plan.DesiredPath(host.Root())
	if version == 0 {
		latest, err := reg.LatestVersion()
		if err != nil {
			return fmt.Errorf("no recorded config version: %w", err)
		}
		version, sha = latest.ID, latest.SHA256
	}
	d, err := plan.DesiredState(ctx, cfg, adm, reg, host, version, sha, opts)
	if err != nil {
		return err
	}
	d.Written = e.now().UTC()
	return plan.WriteDesired(host, reg, path, d)
}

// desiredAfterApply writes desired.json once recordApplied has run: when it
// recorded a version, or found the config identical to the latest one. A
// failure is reported and returned (exit 1); the changes stay applied.
func (e *env) desiredAfterApply(ctx context.Context, adm ad.Admin, reg *plan.ApplyRegistry, host plan.Host, cfg *config.Config, sha string, id int64, recErr error, opts plan.Options) error {
	if id == 0 && recErr != nil {
		return nil
	}
	err := e.writeDesired(ctx, adm, reg, host, cfg, sha, id, opts)
	if err != nil {
		fmt.Fprintf(e.errOut, "desired.json not written: %v; the hourly drift check reports it until the next apply\n", err)
	}
	return err
}

// maybeBaseline records the config as version 1 for an install made before
// history existed: the registry holds objects and there are no versions.
// A baseline is only true when the config matches the live state, so it is
// written only from a plan with no changes. Any error leaves history as it
// is: the baseline is written by a later plan or apply.
func (e *env) maybeBaseline(reg *plan.ApplyRegistry, p *plan.Plan, raw []byte, sha string) {
	objs, err := reg.Registry()
	if err != nil || len(objs) == 0 {
		return
	}
	if vs, err := reg.Versions(1); err != nil || len(vs) > 0 {
		return
	}
	if len(p.Changes) > 0 {
		fmt.Fprintln(e.out, "no history yet; the next apply records version 1")
		return
	}
	id, err := reg.AddVersion(state.ConfigVersion{
		AppliedAt: e.now().UTC(), Caller: e.caller(), Reason: baselineReason, Kind: "apply",
		ExeVersion: version.Version, Config: raw, SHA256: sha, PlanSummary: p.Summary(), Baseline: true,
	})
	if err != nil {
		return
	}
	fmt.Fprintf(e.out, "recorded the config in force as version %d (%s)\n", id, baselineReason)
}

// sayConfigDiffers tells plan's reader whether the config on disk differs
// from the last recorded version, and what apply would then do.
func sayConfigDiffers(w io.Writer, reg *plan.ApplyRegistry, p *plan.Plan, raw []byte) {
	latest, err := reg.LatestVersion()
	if err != nil {
		return
	}
	changes, err := config.Diff(latest.Config, raw)
	if err != nil || len(changes) == 0 {
		return
	}
	prefix := ""
	if len(p.Changes) == 0 {
		prefix = "No changes to objects; "
	}
	fmt.Fprintf(w, "\n%sconfig differs from version %d in: %s\n", prefix, latest.ID, keyPaths(changes))
	fx := effectsOf(changes)
	if len(fx.syncPaths) > 0 {
		fmt.Fprintf(w, "  apply restarts adhibp-sync if it is running (it reads: %s)\n", strings.Join(fx.syncPaths, ", "))
	}
	if fx.auditChanged {
		fmt.Fprintf(w, "  %s\n", auditNextStart)
	}
}

// recordAdminAction copies an admin-action event's fields into apply.db's
// admin_actions when the registry for the command's --root can be built and
// is trusted. It never creates or migrates apply.db: an apply.db an older
// build left (no history tables) gets no row, so a rollback's own note
// cannot make the restored file unreadable to the build it restored. The
// event is the record of truth: any failure here is silent.
// A successful apply is not copied: its config version is its record.
func (e *env) recordAdminAction(f map[string]string) {
	if f["action"] == "apply" && f["outcome"] == "" {
		return
	}
	if e.newHost == nil {
		return
	}
	root, _ := e.outputLocation()
	host, err := e.newHost(root)
	if err != nil || host == nil {
		return
	}
	reg, err := registry(host)
	if err != nil {
		return
	}
	var kv []string
	for k, v := range f {
		switch k {
		case "caller", "action", "reason", "version", "via":
		default:
			kv = append(kv, k+"="+v)
		}
	}
	sort.Strings(kv)
	_ = reg.AddAdminAction(state.AdminAction{
		At: e.now().UTC(), Caller: f["caller"], Action: f["action"], Reason: f["reason"],
		Detail: strings.Join(kv, " "), Via: e.viaOrCLI(), ExeVersion: version.Version,
	})
}
