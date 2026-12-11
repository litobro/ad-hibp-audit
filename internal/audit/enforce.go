package audit

import (
	"errors"
	"sort"
	"strconv"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// auditCaller is the identity recorded when the audit itself changes mode.
const auditCaller = "adhibp-audit"

// drainAll is the Dequeue size used to read the whole backlog queue.
const drainAll = 1 << 30

// Report outcomes (also the "outcome" event field).
const (
	outApplied    = "applied"
	outDryRun     = "dry_run"    // report-only: decided, not written
	outPaused     = "paused"     // enforcement paused: decided, not written
	outSuppressed = "suppressed" // breaker tripped
	outQueued     = "queued"     // backlog wave limit
	outDeferred   = "deferred"   // clear skipped on a partial run, or flag held by the unexpire brake
	outFailed     = "failed"
	outGroupOnly  = "group_only" // privileged: expiry not forced, group add only
	outNone       = "none"
)

// isEnforcement reports whether an action would enforce (or record) a flag.
func isEnforcement(a Action) bool {
	return a == Flag || a == FlagNoGrace || a == EnforceRetry || a == Adopt
}

// isLedgerRemoval reports whether a decision only releases an account this
// ledger flagged: a clear or close (including a deleted account's close) of
// an open flag takes the account out of the rotate group and closes the
// flag. These run in every mode on a complete run (I-5); nothing else
// writes outside enforced mode. Rotate-group members with no ledger row are
// left alone outside enforced mode: in report-only they may belong to v1,
// which still runs side by side.
func isLedgerRemoval(a *account) bool {
	return (a.dec.Action == Clear || a.dec.Action == Close || a.deleted) && (a.flag != nil || a.deleted)
}

// isNewFlag reports whether a decision would create a new flag: Flag or
// FlagNoGrace with no open ledger row. Retries and adoptions are not new.
func isNewFlag(a *account) bool {
	return a.flag == nil && (a.dec.Action == Flag || a.dec.Action == FlagNoGrace)
}

// apply carries out the decisions under the enforcement mode (section 6.5).
// Outside enforced mode it emits the same events with mode=report-only and
// writes only removals: on a complete run, clears and closes of open flags
// still remove the account from the rotate group and close its flag, so turning
// enforcement off releases users who changed to a clean password. Their
// 1101 carries outcome=applied.
func (r *runner) apply() error {
	if r.inGroup == nil {
		return nil // rotate group unreadable: no decisions were made
	}
	enforcing := r.mode == state.ModeEnforced
	defer r.emitUnexpireBrake()

	allowed := map[ad.GUID]string{} // new flags: outcome when not applied
	// While paused there is no backlog selection (it dequeues, enqueues and
	// uses up the backlog run) and no hypothetical breaker (it stores the
	// breached count): a paused run changes no ledger state.
	if r.kind == Nightly && !r.paused {
		if enforcing && r.privFailed {
			// Suppressed below; no backlog selection, so the backlog run
			// is not used up by a run that enforced nothing.
		} else if enforcing {
			if err := r.selectNewFlags(allowed); err != nil {
				return err
			}
		} else if err := r.hypotheticalBreaker(); err != nil {
			return err
		}
	}

	for _, a := range r.accounts {
		d := a.dec
		switch {
		case a.lag:
			// The replica may be stale: not decided this run (item 1).
			a.outcome = outDeferred
			continue
		case d.Action == None:
			a.outcome = outNone
			continue
		case d.Action == ReportOnly:
			a.outcome = outApplied
			r.emitDecision(a, true, nil)
			continue
		case (d.Action == Clear || a.deleted || (d.Action == Close && !enforcing)) && r.partial:
			// A partial run never clears or closes deleted accounts, and
			// outside enforced mode it closes nothing at all.
			a.outcome = outDeferred
			continue
		case r.paused:
			// Before every case that can write, so none below does: each
			// decision that would write is reported as not applied, like
			// a dry run. Clears and closes a partial run defers (above)
			// stay deferred and silent.
			a.outcome = outPaused
			r.emitDecision(a, false, map[string]string{"outcome": outPaused})
			continue
		case !enforcing && !isLedgerRemoval(a):
			a.outcome = outDryRun
			r.emitDecision(a, false, nil)
			continue
		case r.privFailed && isEnforcement(d.Action):
			a.outcome = outSuppressed
			r.emitDecision(a, false, map[string]string{"outcome": outSuppressed})
			continue
		}
		if isNewFlag(a) {
			if out, held := allowed[a.user.GUID]; held {
				a.outcome = out
				r.emitDecision(a, false, map[string]string{"outcome": out})
				continue
			}
		}
		if err := r.enforce(a); err != nil {
			return err
		}
	}
	return nil
}

// selectNewFlags applies the backlog and the circuit breaker to this run's
// new flags. Every new flag that must not be applied is put in held with its
// outcome. The first enforced run (the backlog run) is exempt from the
// breaker; with backlog=waves it flags at most per_day accounts, oldest
// pwdLastSet first, and queues the rest. Later runs take up to per_day
// accounts from the queue; any other new flag counts towards the breaker.
func (r *runner) selectNewFlags(held map[ad.GUID]string) error {
	r.backlogRan = !r.backlogDone
	var cands []*account
	for _, a := range r.accounts {
		if isNewFlag(a) {
			cands = append(cands, a)
		}
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].user.PwdLastSet < cands[j].user.PwdLastSet })

	queued, err := r.d.Ledger.Dequeue(drainAll)
	if err != nil {
		return err
	}
	inQueue := map[ad.GUID]state.Queued{}
	for _, q := range queued {
		inQueue[q.GUID] = q
	}

	// Privileged accounts (FlagNoGrace) skip the waves: they are enforced on
	// the backlog run and count towards the breaker on later runs.
	backlogRun := !r.backlogDone
	var backlog, fresh []*account
	for _, a := range cands {
		if a.dec.Action == FlagNoGrace {
			if backlogRun {
				continue // enforced below, never queued
			}
			fresh = append(fresh, a)
			continue
		}
		if _, q := inQueue[a.user.GUID]; backlogRun || q {
			backlog = append(backlog, a)
		} else {
			fresh = append(fresh, a)
		}
	}

	limit := len(backlog)
	if r.d.Dom.Enforcement.Backlog.Mode == "waves" {
		limit = min(limit, max(r.d.Dom.Enforcement.Backlog.PerDay, 0))
	}
	requeue := backlog[limit:]
	wave := backlog[:limit]

	maxNew := r.d.Dom.Enforcement.MaxNewPerRun
	if len(fresh) > maxNew {
		r.sum.BreakerTripped = true
		r.emit(events.EvCircuitBreaker, 0, map[string]string{
			"new_flags": strconv.Itoa(len(fresh)), "limit": strconv.Itoa(maxNew),
			"mode": r.eventMode(true), "run_id": r.runID,
		})
		for _, a := range fresh {
			held[a.user.GUID] = outSuppressed
		}
		// Nothing new is enforced: the wave goes back to the queue.
		requeue = append(append([]*account(nil), wave...), requeue...)
		for _, a := range wave {
			held[a.user.GUID] = outSuppressed
		}
	}

	keep := map[ad.GUID]int64{}
	for _, a := range requeue {
		if _, ok := held[a.user.GUID]; !ok {
			held[a.user.GUID] = outQueued
		}
		keep[a.user.GUID] = a.user.PwdLastSet
	}
	// Queue entries this run did not decide on (not reached, or unread) stay
	// queued; entries decided as anything but a new flag are dropped.
	decided := map[ad.GUID]bool{}
	for _, a := range r.accounts {
		// A lag-deferred account was not decided: its queue row stays.
		if a.scanned && a.known && !a.lag {
			decided[a.user.GUID] = true
		}
	}
	for _, q := range queued {
		if _, ok := keep[q.GUID]; !ok && !decided[q.GUID] {
			keep[q.GUID] = q.PwdLastSet
		}
	}
	var errs []error
	for g, pls := range keep {
		if err := r.d.Ledger.Enqueue(g, pls); err != nil {
			errs = append(errs, err)
		}
	}
	r.sum.Queued = len(keep)
	return errors.Join(errs...)
}

// hypotheticalBreaker evaluates the breaker outside enforced mode (section
// 6.5: a clean run must not have tripped it). It compares the change, not
// the total: the would-be new flags (breached, not flagged) against the
// count stored by the last complete run, so a large but stable backlog can
// still switch auto to enforced (waves pace it) while a sudden jump trips.
// The first run, with no stored count, never trips. A trip emits 1200 with
// mode=report-only and makes the run unclean. Complete runs store the count.
func (r *runner) hypotheticalBreaker() error {
	n := 0
	for _, a := range r.accounts {
		if isNewFlag(a) {
			n++
		}
	}
	last, ok, err := r.d.Ledger.LastBreachedCount()
	if err != nil {
		return err
	}
	// Lag-deferred accounts are not in n. A run with any of them never
	// lowers the stored count (that would make the next run's change look
	// like a jump); it may still raise it.
	if !r.partial && (r.lagged == 0 || !ok || n >= last) {
		if err := r.d.Ledger.SetLastBreachedCount(n); err != nil {
			return err
		}
	}
	maxNew := r.d.Dom.Enforcement.MaxNewPerRun
	if !ok || n-last <= maxNew {
		return nil
	}
	r.sum.BreakerTripped = true
	r.emit(events.EvCircuitBreaker, 0, map[string]string{
		"new_flags": strconv.Itoa(n - last), "limit": strconv.Itoa(maxNew),
		"mode": r.eventMode(false), "run_id": r.runID,
	})
	return nil
}

// enforce performs one decision's writes (ruling 5): every action in
// enforced mode, removals of open flags only (Clear, Close) in the other
// modes.
func (r *runner) enforce(a *account) error {
	switch a.dec.Action {
	case Flag, EnforceRetry:
		return r.enforceFlag(a)
	case FlagNoGrace:
		return r.enforceNoGrace(a)
	case Adopt:
		return r.adopt(a)
	case Repeat:
		// The user's own change started a new grace period: rebase the flag
		// on the DC's pwdLastSet so the same change is not counted again.
		at := fileTimeToTime(a.user.PwdLastSet)
		exp := at.Add(time.Duration(r.d.Dom.Audit.GraceDays) * 24 * time.Hour)
		offences := a.flag.Offences + 1
		if err := r.d.Ledger.RebaseFlag(a.user.GUID, at, exp, offences); err != nil {
			return err
		}
		a.outcome = outApplied
		r.emitDecision(a, true, map[string]string{"offences": strconv.Itoa(offences)})
	case Clear, Close:
		if err := r.d.Dir.RemoveMembers(r.ctx, r.d.RotateGroupDN, []ad.GUID{a.user.GUID}); err != nil {
			r.ldapErr = true
			r.sum.Errors++
			a.outcome, a.errCode = outFailed, "group_remove_failed"
			return nil // the flag stays open and is retried next run
		}
		if a.flag != nil {
			if err := r.d.Ledger.CloseFlag(a.user.GUID, reasonCode(a.dec)); err != nil {
				return err
			}
		}
		a.outcome = outApplied
		if a.dec.Action == Clear {
			r.sum.Cleared++
		}
		var extra map[string]string
		if r.mode != state.ModeEnforced {
			// mode=report-only alone would read as a dry run.
			extra = map[string]string{"outcome": outApplied}
		}
		r.emitDecision(a, true, extra)
	}
	return nil
}

// enforceFlag handles Flag and EnforceRetry: restart the password clock
// (pwdLastSet = 0, then -1) unless NoReset, read the DC's new pwdLastSet
// back as the flag time, then add the account to the rotate group. If the
// 0 is denied or fails the account is not added to the group: that would
// expire an old password with no warning.
//
// If the -1 fails (ad.ErrUnexpireFailed) the password is left expired, which
// is stricter than the grace period: 1107 unexpire_failed is raised at once
// at alert severity (before the group add, so a failed add cannot hide it),
// the run is not clean, the account is still added to the group and flagged
// with an immediate expiry, and the unexpire brake trips: no further clock
// restart is written this run (see holdFlag), since each one could expire
// another user's password with no warning.
func (r *runner) enforceFlag(a *account) error {
	g := a.user.GUID
	orig := a.user.PwdLastSet
	offences := 0
	if a.flag != nil { // retry: keep the original from the first attempt
		orig, offences = a.flag.OrigPwdLastSet, a.flag.Offences
	}
	now := r.now()
	flaggedAt, expires := now, now // NoReset: already must-change

	unexpireFailed := false
	if !a.dec.NoReset {
		if r.unexpireBrake {
			return r.holdFlag(a, orig)
		}
		err := r.d.Dir.SetPwdLastSetNow(r.ctx, g)
		if errors.Is(err, ad.ErrUnexpireFailed) {
			// pwdLastSet is 0: the password is already expired, which is
			// stricter than the grace period. Keep going so the account is
			// still in the rotate group and on record, and raise an alert.
			r.logf("audit: %s: unexpire_failed: %v", guidHex(g), err)
			unexpireFailed, r.unexpireBrake = true, true
			r.ldapErr = true
			r.sum.Errors++
			r.emit(events.EvEnforceFailed, max(a.dec.Severity, alertSeverity), map[string]string{
				"user": a.user.SAM, "objectGUID": guidHex(g), "reason": "unexpire_failed", "outcome": "expired_now",
				"action": actionCode(a.dec.Action), "mode": r.eventMode(true), "run_id": r.runID,
			})
			err = nil
		}
		if err != nil {
			code := "reset_failed"
			if errors.Is(err, ad.ErrAccessDenied) {
				code = "reset_denied"
			} else {
				r.ldapErr = true
				r.sum.Errors++
			}
			r.logf("audit: %s: %s: %v", guidHex(g), code, err)
			return r.enforceFailed(a, orig, code)
		}
		if !unexpireFailed {
			u, err := r.d.Dir.ReadUser(r.ctx, g)
			if err != nil || u.PwdLastSet <= 0 {
				r.ldapErr = true
				r.sum.Errors++
				r.logf("audit: %s: readback_failed: %v", guidHex(g), err)
				return r.enforceFailed(a, orig, "readback_failed")
			}
			flaggedAt = fileTimeToTime(u.PwdLastSet)
			expires = flaggedAt.Add(time.Duration(r.d.Dom.Audit.GraceDays) * 24 * time.Hour)
		}
	}

	if err := r.d.Dir.AddMembers(r.ctx, r.d.RotateGroupDN, []ad.GUID{g}); err != nil {
		r.ldapErr = true
		r.sum.Errors++
		r.logf("audit: %s: group_add_failed: %v", guidHex(g), err)
		return r.enforceFailed(a, orig, "group_add_failed")
	}
	f := state.Flag{GUID: g, SAM: a.user.SAM, FlaggedAt: flaggedAt, OrigPwdLastSet: orig,
		ExpiresAt: expires, Offences: offences, Status: state.StatusFlagged}
	if err := r.writeFlag(a, f); err != nil {
		return err
	}
	a.outcome = outApplied
	r.sum.Flagged++
	r.emitFlagged(a, f, evFlagged, nil)
	return nil
}

// holdFlag records a would-be flag the unexpire brake stopped: nothing is
// written to the directory, and the account is recorded as enforce_failed
// so the next run retries it (as EnforceRetry, outside the breaker and the
// backlog waves). Like a flag the circuit breaker holds, its decision event
// is emitted as not applied (mode=report-only) with outcome=deferred and
// detail=unexpire_brake; the one 1200 from emitUnexpireBrake is the alert.
func (r *runner) holdFlag(a *account, orig int64) error {
	r.held++
	if err := r.markEnforceFailed(a, orig); err != nil {
		return err
	}
	a.outcome, a.errCode = outDeferred, "unexpire_brake"
	r.emitDecision(a, false, map[string]string{"outcome": outDeferred, "detail": "unexpire_brake"})
	return nil
}

// emitUnexpireBrake raises one 1200 (severity 8) detail=unexpire_failed when
// the unexpire brake tripped this run, with the number of flags it held.
func (r *runner) emitUnexpireBrake() {
	if !r.unexpireBrake {
		return
	}
	r.sum.BreakerTripped = true
	r.emit(events.EvCircuitBreaker, 0, map[string]string{
		"detail": "unexpire_failed", "held": strconv.Itoa(r.held),
		"mode": r.eventMode(true), "run_id": r.runID,
	})
}

// enforceNoGrace expires a privileged account's password now (pwdLastSet =
// 0, must change at next logon) and then adds it to the rotate group. A
// pwdLastSet already 0 is not written again.
//
// If the write is denied (typically AdminSDHolder: protected accounts do
// not inherit the audit's pwdLastSet right), the account is still added to
// the rotate group, so AD expires it at pwdLastSet + grace_days. The flag
// records that true expiry and group_only, and 1102 carries
// outcome=group_only, detail=expire_denied at severity 9. Later enforced
// runs retry the write; a denied retry keeps the first denial's expiry and
// is not counted as a new flag. Any other write error, or a failed group
// add, is recorded as enforce_failed (1107) and retried next run. On a
// retry the first attempt's original pwdLastSet is kept. A privileged
// repeat (changed to another breached password) takes this path too: the
// flag is rebased on the change and its offence count goes up.
func (r *runner) enforceNoGrace(a *account) error {
	g := a.user.GUID
	orig := a.user.PwdLastSet
	if a.flag != nil { // retry: keep the original from the first attempt
		orig = a.flag.OrigPwdLastSet
	}
	forced := a.user.PwdLastSet == 0
	if !forced {
		err := r.d.Dir.ExpirePasswordNow(r.ctx, g)
		switch {
		case err == nil:
			forced = true
		case errors.Is(err, ad.ErrAccessDenied):
			r.logf("audit: %s: expire_denied: %v", guidHex(g), err)
			// Fall back to the group add below.
		default:
			r.ldapErr = true
			r.sum.Errors++
			r.logf("audit: %s: expire_failed: %v", guidHex(g), err)
			return r.enforceFailed(a, orig, "expire_failed")
		}
	}
	if err := r.d.Dir.AddMembers(r.ctx, r.d.RotateGroupDN, []ad.GUID{g}); err != nil {
		r.ldapErr = true
		r.sum.Errors++
		r.logf("audit: %s: group_add_failed: %v", guidHex(g), err)
		return r.enforceFailed(a, orig, "group_add_failed")
	}
	now := r.now()
	expires := now
	if !forced {
		expires = r.groupExpiry(a.user.PwdLastSet, now)
	}
	repeat := a.dec.Reason == reasonPrivRepeat
	var f state.Flag
	extra := map[string]string{}
	if a.flag != nil {
		f = *a.flag
		f.SAM, f.Status = a.user.SAM, state.StatusFlagged
		switch {
		case forced:
			f.ExpiresAt, f.GroupOnly = expires, false
		case a.flag.Status == state.StatusFlagged && a.flag.GroupOnly && !repeat:
			// A denied retry keeps the first denial's expiry (N-3).
		default:
			f.ExpiresAt, f.GroupOnly = expires, true
		}
		if repeat {
			// Rebase on the user's change so it is not counted again.
			f.FlaggedAt = fileTimeToTime(a.user.PwdLastSet)
			f.Offences++
			if err := r.d.Ledger.RebaseFlag(g, f.FlaggedAt, f.ExpiresAt, f.Offences); err != nil {
				return err
			}
			extra["offences"] = strconv.Itoa(f.Offences)
		}
		if err := r.d.Ledger.UpdateFlag(f); err != nil {
			return err
		}
	} else {
		f = state.Flag{GUID: g, SAM: a.user.SAM, FlaggedAt: now, OrigPwdLastSet: orig,
			ExpiresAt: expires, Status: state.StatusFlagged, GroupOnly: !forced}
		if err := r.d.Ledger.Flag(f); err != nil {
			return err
		}
	}
	a.outcome = outApplied
	// Only a new flag, or one that was enforce_failed, counts as flagged:
	// a retry or repeat on an open flag does not (N-3).
	if a.flag == nil || a.flag.Status != state.StatusFlagged {
		r.sum.Flagged++
	}
	if !forced {
		extra["outcome"], extra["detail"] = outGroupOnly, "expire_denied"
	}
	r.emitFlagged(a, f, a.dec.Event, extra)
	return nil
}

// groupExpiry is when AD expires a password set at pwdLastSet once the
// account is in the rotate group: pwdLastSet + grace_days, or now if that
// has passed or pwdLastSet is unknown.
func (r *runner) groupExpiry(pwdLastSet int64, now time.Time) time.Time {
	if pwdLastSet <= 0 {
		return now
	}
	exp := fileTimeToTime(pwdLastSet).Add(time.Duration(r.d.Dom.Audit.GraceDays) * 24 * time.Hour)
	if exp.Before(now) {
		return now
	}
	return exp
}

// adopt records an account found in the rotate group with no ledger row. It
// writes nothing to the directory.
func (r *runner) adopt(a *account) error {
	now := r.now()
	exp := now
	if a.user.PwdLastSet > 0 {
		exp = fileTimeToTime(a.user.PwdLastSet).Add(time.Duration(r.d.Dom.Audit.GraceDays) * 24 * time.Hour)
	}
	f := state.Flag{GUID: a.user.GUID, SAM: a.user.SAM, FlaggedAt: now, OrigPwdLastSet: a.user.PwdLastSet,
		ExpiresAt: exp, Status: state.StatusFlagged}
	if err := r.d.Ledger.Flag(f); err != nil {
		return err
	}
	a.outcome = outApplied
	r.sum.Flagged++
	r.emitFlagged(a, f, a.dec.Event, map[string]string{"adopted": "true"})
	return nil
}

// enforceFailed records the account as enforce_failed (no group add) and
// emits 1107, at the decision's severity when raised (9 for a privileged
// account). A retry that fails again keeps its existing row.
func (r *runner) enforceFailed(a *account, orig int64, code string) error {
	a.outcome, a.errCode = outFailed, code
	if err := r.markEnforceFailed(a, orig); err != nil {
		return err
	}
	r.emit(events.EvEnforceFailed, a.dec.Severity, map[string]string{
		"user": a.user.SAM, "objectGUID": guidHex(a.user.GUID), "reason": code,
		"action": actionCode(a.dec.Action), "mode": r.eventMode(true), "run_id": r.runID,
	})
	return nil
}

// markEnforceFailed records the account as enforce_failed in the ledger: a
// new row, or an open row moved to enforce_failed. A row already
// enforce_failed is kept.
func (r *runner) markEnforceFailed(a *account, orig int64) error {
	if a.flag == nil {
		now := r.now()
		f := state.Flag{GUID: a.user.GUID, SAM: a.user.SAM, FlaggedAt: now, OrigPwdLastSet: orig,
			Status: state.StatusEnforceFailed}
		if err := r.d.Ledger.Flag(f); err != nil {
			return err
		}
	} else if a.flag.Status != state.StatusEnforceFailed {
		f := *a.flag
		f.Status = state.StatusEnforceFailed
		if err := r.d.Ledger.UpdateFlag(f); err != nil {
			return err
		}
	}
	return nil
}

// writeFlag stores a fresh flagged row. A retried enforce_failed row is
// closed and replaced so its flag time becomes the DC's reset time: the
// ledger never rewrites flagged_at in place.
func (r *runner) writeFlag(a *account, f state.Flag) error {
	if a.flag != nil {
		if err := r.d.Ledger.CloseFlag(f.GUID, "enforce_retry"); err != nil {
			return err
		}
	}
	return r.d.Ledger.Flag(f)
}

// recordRun feeds the clean-run counter, marks the backlog run done and
// switches auto to enforced (section 6.5). The backlog is one-shot: it is
// done after the first enforced nightly run that performed backlog
// selection, partial or not, so a persistently partial domain cannot get a
// breaker-exempt run every night. Accounts that run did not decide are
// ordinary new flags later, counted by the breaker. A run whose enforcement
// was suppressed (privileged lookup failed) did no selection and leaves it.
func (r *runner) recordRun() error {
	if r.backlogRan {
		if err := r.d.Ledger.SetBacklogDone(true); err != nil {
			return err
		}
	}
	n, err := r.d.Ledger.RecordRun(r.sum.Clean)
	if err != nil {
		return err
	}
	if r.mode == state.ModeAuto && r.sum.Clean && n >= r.d.Dom.Enforcement.ReportOnlyRuns {
		reason := "auto: " + strconv.Itoa(n) + " clean runs"
		if err := r.d.Ledger.SetMode(state.ModeEnforced, auditCaller, reason); err != nil {
			return err
		}
		r.emit(events.EvEnforceMode, 0, map[string]string{
			"from": string(state.ModeAuto), "to": string(state.ModeEnforced), "caller": auditCaller, "run_id": r.runID,
		})
	}
	return nil
}

// emitDecision emits the decision's own event. applied=false marks it
// mode=report-only (nothing was written).
func (r *runner) emitDecision(a *account, applied bool, extra map[string]string) {
	if a.dec.Event == 0 {
		return
	}
	f := map[string]string{
		"user": a.user.SAM, "objectGUID": guidHex(a.user.GUID), "reason": reasonCode(a.dec),
		"action": actionCode(a.dec.Action), "mode": r.eventMode(applied), "run_id": r.runID,
	}
	if r.storeVer != "" {
		f["store_version"] = r.storeVer
	}
	if a.flag != nil {
		f["pwdLastSet_original"] = strconv.FormatInt(a.flag.OrigPwdLastSet, 10)
	} else if a.dec.Action == Flag || a.dec.Action == FlagNoGrace || a.dec.Action == Adopt {
		f["pwdLastSet_original"] = strconv.FormatInt(a.user.PwdLastSet, 10)
	}
	if a.dec.Action == Adopt {
		f["adopted"] = "true"
	}
	if a.dec.Reason == reasonPrivRetry {
		// Dry run of a forced-expiry retry: say that it is not forced yet.
		f["outcome"], f["detail"] = outGroupOnly, "expire_denied"
	}
	for k, v := range extra {
		f[k] = v
	}
	r.emit(a.dec.Event, a.dec.Severity, f)
}

// emitFlagged emits 1100/1102 for an applied flag with its ledger values.
func (r *runner) emitFlagged(a *account, fl state.Flag, id int, extra map[string]string) {
	f := map[string]string{
		"user": a.user.SAM, "objectGUID": guidHex(a.user.GUID), "reason": reasonCode(a.dec),
		"action": actionCode(a.dec.Action), "mode": r.eventMode(true), "run_id": r.runID,
		"pwdLastSet_original": strconv.FormatInt(fl.OrigPwdLastSet, 10),
		"expires_at":          fl.ExpiresAt.UTC().Format(time.RFC3339),
		"store_version":       r.storeVer,
	}
	for k, v := range extra {
		f[k] = v
	}
	r.emit(id, a.dec.Severity, f)
}

// reasonCode maps a decision to a short reason code for events and reports.
func reasonCode(d Decision) string {
	switch d.Action {
	case Close:
		if d.Reason == "deleted" {
			return "deleted"
		}
		return "disabled"
	case Clear:
		if d.Reason == "excepted" {
			return "excepted"
		}
		return "clean"
	case ReportOnly:
		switch d.Event {
		case evNoExpire:
			return "pwd_never_expires"
		case evSPN:
			return "has_spn"
		case evException:
			return "exception"
		}
		return "report_only"
	case FlagNoGrace:
		return "privileged"
	case Flag:
		if d.Reason == reasonExpired {
			return "already_expired"
		}
		if d.NoReset {
			return "no_reset"
		}
		return "breached"
	case EnforceRetry:
		return "enforce_retry"
	case Adopt:
		return "adopted"
	case Repeat:
		return "repeat"
	}
	return "none"
}

func actionCode(a Action) string {
	switch a {
	case Flag:
		return "flag"
	case FlagNoGrace:
		return "flag_no_grace"
	case ReportOnly:
		return "report_only"
	case Repeat:
		return "repeat"
	case Clear:
		return "clear"
	case Adopt:
		return "adopt"
	case Close:
		return "close"
	case EnforceRetry:
		return "enforce_retry"
	}
	return "none"
}

// fileTimeToTime converts a Windows FILETIME to UTC time (inverse of FileTime).
func fileTimeToTime(ft int64) time.Time {
	return time.Unix(0, (ft-filetimeEpochOffset)*100).UTC()
}
