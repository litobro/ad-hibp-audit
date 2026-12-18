package audit

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drsr"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/hashstore"
	"github.com/litobro/ad-hibp-audit/internal/schedule"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/syncer"
)

// RunKind selects a full nightly audit or an early re-check of changed flags.
type RunKind int

const (
	Nightly RunKind = iota
	Recheck
)

func (k RunKind) String() string {
	if k == Recheck {
		return "recheck"
	}
	return "nightly"
}

// Emitter receives events (outputs.Bus satisfies it).
type Emitter interface {
	Emit(events.Event)
}

// Summary is the outcome of one run.
type Summary struct {
	Scanned, Breached, Flagged, Cleared, Queued, Errors int
	Partial, Clean, BreakerTripped                      bool
	// PrivilegedLookupFailed means a privileged-group lookup failed, so the
	// run was partial and all new enforcement was suppressed.
	PrivilegedLookupFailed bool
	// Blind means the run could not read its scope (a scope group, or the
	// would-be scope in report-only mode) or the rotate group: it audited
	// part of the domain or nothing, cleared nothing, and raised 1300 at
	// alert severity. The service does not record a blind nightly as a
	// completed nightly, so the nightly watch still fires.
	Blind bool
}

// Deps is everything Run needs. The caller opens and closes Repl, Store and
// Ledger; Run uses exactly one Replicator for the whole run.
type Deps struct {
	Dir   ad.Directory
	Repl  drsr.Replicator
	Store *hashstore.Store
	// PrevManifest and PrevErr are the results of hashstore.PreviousManifest
	// for the store root. Both nil means no previous store is recorded.
	// Once the ledger holds a store baseline (the last store this audit
	// accepted), the store is also checked against that.
	PrevManifest *hashstore.Manifest
	PrevErr      error
	Ledger       *state.AuditDB
	Bus          Emitter
	Dom          *config.Domain
	Window       schedule.Window
	Now          func() time.Time
	// RotateGroupDN and ScopeGroupDNs (one per Dom.Audit.Scope entry) are
	// resolved by the caller from their objectGUIDs.
	RotateGroupDN string
	ScopeGroupDNs []string
	ReportDir     string
	// MaxStoreAge is hashes.max_age. Zero or less refuses every store.
	MaxStoreAge time.Duration
	// Reconnect, when set, returns a fresh directory connection that
	// replaces Dir for the write phase: the scan can outlast the DC's idle
	// timeout (MaxConnIdleTime, 15 minutes by default), and Dir would then
	// fail every write. The caller owns and closes both connections. If it
	// fails the run stops before any write.
	Reconnect func(ctx context.Context) (ad.Directory, error)
	// AllowTestStore lets a store with fewer than 20 prefix bits skip the
	// size floor when no previous store is recorded. Tests only.
	AllowTestStore bool
	// Concurrency is how many NTHash calls run at once (at least 1). Repl
	// must then be safe for that many concurrent calls (drsr.Pool).
	Concurrency int
	// RequireReplPwdLastSet is set when replication uses a different DC
	// from Dir (dc.replicate). An account whose replicated pwdLastSet is
	// missing is then not decided this run: nothing shows the replica is
	// current. A pwdLastSet that differs from Dir's defers the account in
	// every case.
	RequireReplPwdLastSet bool
	// Logf is the diagnostic logger (the service log). Nil discards.
	Logf func(format string, args ...any)
	// StoreHasher computes a store file's SHA-256 (hex). Nil: the real
	// one. A seam for tests: the full hash runs once per store version.
	StoreHasher func(path string) (string, error)
}

// ErrStoreInvalid is returned when the hash store failed validation; the run
// made no changes (event 1300).
var ErrStoreInvalid = errors.New("audit: hash store invalid or stale")

// Production stores use 20 prefix bits. With no previous store recorded, a
// production store must hold at least this many hashes (HIBP holds ~1bn).
const (
	prodPrefixBits    = 20
	minBootstrapCount = 500_000_000
)

// maxFutureSkew is how far a manifest's finish time may lie in the future
// before the store is refused (a future time would never go stale).
const maxFutureSkew = 5 * time.Minute

// account is what the scan learned about one account.
type account struct {
	user    ad.User
	known   bool // user read and (if enabled) replicated without error
	deleted bool // ledger account whose ReadUser returned ErrNotFound
	// rotateOnly marks a rotate-group member with no ledger row and outside
	// the scope: if ReadUser cannot find it as a user (a nested group, a
	// computer, a deleted object) it is skipped, never closed or removed.
	rotateOnly bool
	notUser    bool // rotateOnly and ReadUser found no user: skipped
	breached   bool
	noPassword bool
	privileged bool
	excepted   bool
	inGroup    bool
	flag       *state.Flag // open ledger row, or nil
	scanned    bool        // reached in the scan loop (not cut off by the window)
	errCode    string
	dec        Decision
	outcome    string
	// lag marks an account whose replica's pwdLastSet does not match the
	// write DC's (or is unknown when it must be known): not decided this
	// run (outcome deferred, detail replication_lag).
	lag    bool
	detail string
	// repl is the worker's result for an account sent to replication.
	repl *replResult
}

// replResult is what one replication worker found for an account.
type replResult struct {
	res       drsr.Result
	breached  bool
	err       error
	lookupErr error // the store bucket failed its sanity check
}

type runner struct {
	ctx   context.Context
	d     Deps
	kind  RunKind
	runID string
	start time.Time

	mode        state.Mode
	cleanRuns   int
	backlogDone bool
	// paused is read at the run's start and again before the write phase
	// (recheckPause; it only ever turns on) (spec 7.1): the run decides
	// and reports as usual but writes nothing to the directory and changes
	// no flag, queue, backlog or clean-run state.
	paused     bool
	privFailed bool // a privileged-group lookup failed: no new enforcement
	// unexpireBrake is set by the first unexpire_failed: no further
	// pwdLastSet clock restart is written this run. held counts the flags
	// it stopped.
	unexpireBrake bool
	held          int
	backlogRan    bool // this run performed backlog selection
	storeVer      string
	verified      hashstore.Verified // the store's files as checkStore found them

	openFlags  map[ad.GUID]*state.Flag
	excepted   map[ad.GUID]bool
	inGroup    map[ad.GUID]bool
	privileged map[ad.GUID]bool

	accounts []*account

	partial    bool // some account was not checked
	blind      bool // the scope or the rotate group could not be read
	ldapErr    bool
	replErr    bool
	pwChecked  int // accounts replicated without error
	noPw       int // of those, accounts with no unicodePwd
	replFailed int // accounts whose replication failed
	lagged     int // accounts deferred for replication_lag
	// lookupLogged counts store_lookup_failed log lines (capped).
	lookupLogged int
	dropped      int // events that failed to build
	sum          Summary
	reportErr    error
}

func (r *runner) logf(format string, args ...any) {
	if r.d.Logf != nil {
		r.d.Logf(format, args...)
	}
}

func (r *runner) now() time.Time { return r.d.Now() }

// Run performs one audit run (design section 6.3). It validates the store
// first and fails closed: with an invalid, stale or rolled-back store it
// emits 1300, writes nothing and returns ErrStoreInvalid.
func Run(ctx context.Context, d Deps, kind RunKind) (Summary, error) {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Bus == nil {
		d.Bus = nopEmitter{}
	}
	r := &runner{ctx: ctx, d: d, kind: kind}
	r.start = r.now()
	r.runID = newRunID(r.start)
	// The pause is read before the 1000 so the 1000 can say the run is
	// paused; the 1921 of an expired pause follows the 1000.
	expired, pauseErr := r.readPause()
	start := map[string]string{"job": "audit-" + kind.String(), "run_id": r.runID}
	if r.paused {
		start["paused"] = "true"
	}
	r.emit(events.EvJobStart, 0, start)
	if pauseErr != nil {
		return r.finish(pauseErr)
	}
	if expired {
		r.emit(events.EvResumed, 0, map[string]string{"detail": "expired", "run_id": r.runID})
	}

	var err error
	if r.mode, r.cleanRuns, err = d.Ledger.Mode(); err != nil {
		return r.finish(fmt.Errorf("audit: reading mode: %w", err))
	}
	if r.backlogDone, err = d.Ledger.BacklogDone(); err != nil {
		return r.finish(fmt.Errorf("audit: reading backlog state: %w", err))
	}

	if detail := r.checkStore(); detail != "" {
		f := map[string]string{"detail": detail, "run_id": r.runID}
		if r.storeVer != "" {
			f["store_version"] = r.storeVer
		}
		r.emit(events.EvStoreInvalid, 0, f)
		r.partial = true
		if kind == Nightly && !r.paused {
			if _, err := d.Ledger.RecordRun(false); err != nil {
				return r.finish(err)
			}
		}
		return r.finish(ErrStoreInvalid)
	}

	if err := r.recordStoreBaseline(); err != nil {
		return r.finish(err)
	}
	if err := r.load(); err != nil {
		return r.finish(err)
	}
	r.scan()
	r.checkSecrets()
	r.checkReplication()
	r.checkLag()
	r.decide()
	if err := r.reconnect(); err != nil {
		return r.finish(err)
	}
	if err := r.recheckPause(); err != nil {
		return r.finish(err)
	}
	if err := r.apply(); err != nil {
		return r.finish(err)
	}
	// Accounts deferred for replication lag are re-checked next run. A few
	// (a password changed at another site within the replication interval)
	// leave the run clean; above the replication_lag alert threshold the
	// run is not clean (no auto-switch credit), though not partial either.
	r.sum.Clean = !r.partial && !r.ldapErr && !r.replErr && !r.sum.BreakerTripped && !r.lagAlert()
	// A paused run leaves the clean-run count, the backlog run and the
	// mode alone. The service still records it as a nightly.
	if kind == Nightly && !r.paused {
		if err := r.recordRun(); err != nil {
			return r.finish(err)
		}
	}
	return r.finish(nil)
}

// readPause reads the pause at the run's start (recheckPause reads it once
// more before the write phase). A pause whose Until
// has passed is cleared here and readPause reports expired (the caller
// emits 1921 detail=expired) and the run goes ahead unpaused; any other
// pause row pauses the whole run, even if it lapses while the run is going.
// The read and the clear are one transaction, so a pause or resume the CLI
// writes at the same moment is never lost.
func (r *runner) readPause() (expired bool, err error) {
	active, expired, err := r.d.Ledger.ExpirePause(r.start, auditCaller)
	if err != nil {
		return false, fmt.Errorf("audit: reading pause: %w", err)
	}
	r.paused = active != nil
	return expired, nil
}

// recheckPause reads the pause again just before the write phase, so a
// pause taken while the run scanned (an operator pausing for an incident
// during the nightly) stops its writes. It only ever adds a pause: a run
// that started paused stays paused even if the pause is resumed meanwhile.
func (r *runner) recheckPause() error {
	if r.paused {
		return nil
	}
	p, err := r.d.Ledger.Pause(r.now())
	if err != nil {
		return fmt.Errorf("audit: reading pause: %w", err)
	}
	r.paused = p != nil
	return nil
}

// reconnect swaps in a fresh directory connection before apply (I-7). The
// DRSR replicator is not touched.
func (r *runner) reconnect() error {
	if r.d.Reconnect == nil || r.inGroup == nil {
		return nil // no connection factory, or apply has nothing to do
	}
	dir, err := r.d.Reconnect(r.ctx)
	if err != nil {
		r.ldapErr = true
		r.sum.Errors++
		return fmt.Errorf("audit: reconnecting before the write phase: %w", err)
	}
	r.d.Dir = dir
	return nil
}

// finish writes the report, emits 1001 and returns the summary.
func (r *runner) finish(err error) (Summary, error) {
	r.sum.Partial = r.partial
	r.sum.PrivilegedLookupFailed = r.privFailed
	r.sum.Blind = r.blind
	if err != nil {
		r.sum.Clean = false
	}
	r.writeReport(err)
	if r.reportErr != nil {
		r.sum.Errors++
	}
	r.sum.Errors += r.dropped
	s := r.sum
	end := map[string]string{
		"job": "audit-" + r.kind.String(), "run_id": r.runID, "mode": r.eventMode(true),
		"counts": fmt.Sprintf("scanned=%d breached=%d flagged=%d cleared=%d queued=%d errors=%d",
			s.Scanned, s.Breached, s.Flagged, s.Cleared, s.Queued, s.Errors),
		"partial":  strconv.FormatBool(s.Partial),
		"duration": r.now().Sub(r.start).Round(time.Second).String(),
	}
	if r.paused {
		end["paused"] = "true"
	}
	r.emit(events.EvJobEnd, 0, end)
	return s, err
}

// checkStore applies ruling 1 and returns a short 1300 detail code, or "".
func (r *runner) checkStore() string {
	st := r.d.Store
	if st == nil {
		return "unavailable"
	}
	cur := st.Manifest()
	r.storeVer = cur.Version
	if r.d.PrevErr != nil {
		return "previous_unreadable"
	}
	prev := r.d.PrevManifest
	if prev == nil && !bootstrapOK(cur, r.d.AllowTestStore) {
		return "no_baseline"
	}
	// The full SHA-256 of ntlm.bin and index.bin runs once per store
	// version: the audit's own record (audit.db, never anything the sync
	// side writes) of a verified version lets a run with unchanged file
	// identities skip it. Every other check runs each time.
	opts := hashstore.ValidateOptions{Hasher: r.d.StoreHasher}
	if known, ok, err := r.d.Ledger.StoreVerified(); err == nil && ok {
		opts.Known = &known
	}
	v, err := hashstore.ValidateWith(cur, prev, opts)
	if err != nil {
		// File-level detail only (sums, sizes, sampled buckets): nothing
		// derived from an account's hash.
		r.logf("audit: store validation: %v", err)
		return "invalid"
	}
	r.verified = v
	if prev != nil && notNewer(cur.Version, prev.Version) {
		return "rollback"
	}
	// The audit's own record of the last accepted store (M-3): the sync
	// identity writes hashes\previous, so it must not be able to lower
	// the shrink baseline. No row (first run): the checks above stand.
	base, ok, err := r.d.Ledger.StoreBaseline()
	if err != nil {
		return "baseline_unreadable"
	}
	if ok {
		bm := hashstore.Manifest{Version: base.Version, Count: base.Count, PrefixBits: base.PrefixBits}
		if err := hashstore.CheckCount(cur, &bm); err != nil {
			return "invalid"
		}
		if cur.Version != base.Version && notNewer(cur.Version, base.Version) {
			return "rollback"
		}
	}
	if r.d.MaxStoreAge <= 0 {
		return "max_age_unset"
	}
	now := r.now()
	if cur.Finished.After(now.Add(maxFutureSkew)) {
		return "future"
	}
	// The version name becomes the audit's rollback baseline, so a name
	// in the future would refuse every later store (N-4).
	stamp, _ := splitVersion(cur.Version)
	vt, err := time.Parse(versionLayout, stamp)
	if err != nil {
		return "invalid"
	}
	if vt.After(now.Add(maxFutureSkew)) {
		return "future"
	}
	if now.Sub(cur.Finished) > r.d.MaxStoreAge {
		return "stale"
	}
	return ""
}

// recordStoreBaseline stores the store that just passed checkStore as the
// audit's shrink and rollback baseline.
func (r *runner) recordStoreBaseline() error {
	m := r.d.Store.Manifest()
	if err := r.d.Ledger.SetStoreBaseline(state.StoreBaseline{
		Version: m.Version, Count: m.Count, PrefixBits: m.PrefixBits, At: r.now(),
	}); err != nil {
		return fmt.Errorf("audit: recording the store baseline: %w", err)
	}
	if err := r.d.Ledger.SetStoreVerified(r.verified); err != nil {
		return fmt.Errorf("audit: recording the verified store: %w", err)
	}
	return nil
}

// bootstrapOK decides whether a store with no recorded previous version may
// be used: it must be production width and plausibly complete. allowTest
// admits narrower test stores of any size.
func bootstrapOK(m hashstore.Manifest, allowTest bool) bool {
	if m.PrefixBits != prodPrefixBits {
		return allowTest
	}
	return m.Count >= minBootstrapCount
}

// versionLayout is the timestamp part of a store version.
const versionLayout = "20060102T150405Z"

// notNewer reports whether store version a is not strictly newer than b.
// Versions are UTC timestamps (20060102T150405Z) with an optional -N suffix.
func notNewer(a, b string) bool {
	ab, an := splitVersion(a)
	bb, bn := splitVersion(b)
	if ab != bb {
		return ab < bb
	}
	return an <= bn
}

func splitVersion(v string) (string, int) {
	base, suf, ok := strings.Cut(v, "-")
	if !ok {
		return v, 1
	}
	n, err := strconv.Atoi(suf)
	if err != nil {
		return v, 1
	}
	return base, n
}

// load reads the ledger, exceptions, rotate group and privileged groups.
func (r *runner) load() error {
	flags, err := r.d.Ledger.Flags()
	if err != nil {
		return fmt.Errorf("audit: reading flags: %w", err)
	}
	r.openFlags = map[ad.GUID]*state.Flag{}
	for i := range flags {
		r.openFlags[flags[i].GUID] = &flags[i]
	}
	exc, err := r.d.Ledger.Exceptions(r.now())
	if err != nil {
		return fmt.Errorf("audit: reading exceptions: %w", err)
	}
	r.excepted = map[ad.GUID]bool{}
	for _, e := range exc {
		r.excepted[e.GUID] = true
	}

	members, err := r.d.Dir.DirectMembers(r.ctx, r.d.RotateGroupDN)
	if err != nil {
		// Without the group's membership no decision is safe: stop here.
		r.logf("audit: rotate group unreadable: %v", err)
		r.ldapErr, r.partial, r.blind = true, true, true
		r.sum.Errors++
		r.inGroup = nil
		r.emit(events.EvStoreInvalid, alertSeverity, map[string]string{
			"detail": "rotate_group_unreadable", "run_id": r.runID,
		})
		return nil
	}
	r.inGroup = map[ad.GUID]bool{}
	for _, g := range members {
		r.inGroup[g] = true
	}
	r.loadPrivileged()
	return nil
}

type privGroup struct {
	dn       string // default DN, used only when the directory cannot look up by SID
	builtin  bool   // RID is under S-1-5-32, otherwise under the domain SID
	rid      uint32
	optional bool // absent outside the forest root domain
}

// privilegedGroupDNs lists the section 6.4 privileged groups: Domain,
// Enterprise and Schema Admins (domain SID + 512, 519, 518) and the builtin
// Administrators, Account, Server and Backup Operators (S-1-5-32-544, 548,
// 549, 551). The DN is the default location; it is only used when the
// directory has no SID lookup. Normally the group is found by SID, so a
// moved or localized group is still found.
func privilegedGroupDNs(domainDN string) []privGroup {
	return []privGroup{
		{"CN=Domain Admins,CN=Users," + domainDN, false, 512, false},
		{"CN=Enterprise Admins,CN=Users," + domainDN, false, 519, true},
		{"CN=Schema Admins,CN=Users," + domainDN, false, 518, true},
		{"CN=Administrators,CN=Builtin," + domainDN, true, 544, false},
		{"CN=Account Operators,CN=Builtin," + domainDN, true, 548, false},
		{"CN=Server Operators,CN=Builtin," + domainDN, true, 549, false},
		{"CN=Backup Operators,CN=Builtin," + domainDN, true, 551, false},
	}
}

// privilegedGroupDN resolves g to the DN to search, verifying that the
// group exists: a missing group is an error, never "no members".
func (r *runner) privilegedGroupDN(g privGroup) (string, error) {
	if f, ok := r.d.Dir.(ad.SIDGroupFinder); ok {
		return f.GroupByRID(r.ctx, g.builtin, g.rid)
	}
	if _, err := r.d.Dir.GUIDOf(r.ctx, g.dn); err != nil {
		return "", err
	}
	return g.dn, nil
}

func (r *runner) loadPrivileged() {
	r.privileged = map[ad.GUID]bool{}
	for _, g := range privilegedGroupDNs(domainDN(r.d.Dom.Name)) {
		dn, err := r.privilegedGroupDN(g)
		var users []ad.User
		if err == nil {
			users, err = r.d.Dir.InChainUsers(r.ctx, dn)
		}
		if err != nil {
			if g.optional && errors.Is(err, ad.ErrNotFound) {
				continue
			}
			// Unknown privilege could give a privileged account a grace
			// period: the run is partial (no clears) and apply suppresses
			// all new enforcement (Flag, FlagNoGrace, EnforceRetry, Adopt).
			r.ldapErr, r.partial, r.privFailed = true, true, true
			r.sum.Errors++
			continue
		}
		for _, u := range users {
			r.privileged[u.GUID] = true
		}
	}
}

// domainDN turns corp.contoso.com into DC=corp,DC=contoso,DC=com.
func domainDN(name string) string {
	parts := strings.Split(strings.Trim(name, "."), ".")
	for i, p := range parts {
		parts[i] = "DC=" + p
	}
	return strings.Join(parts, ",")
}

// scan builds the account list and replicates each account in turn.
func (r *runner) scan() {
	if r.inGroup == nil {
		return
	}
	switch r.kind {
	case Nightly:
		r.buildNightlyScope()
	case Recheck:
		r.buildRecheckScope()
	}
	// Accounts found outside the scope (ledger accounts and rotate-group
	// members) are read now, before the first DRSR call: a long scan can
	// outlast the DC's LDAP idle timeout on the scan connection.
	for _, a := range r.accounts {
		if !a.known {
			r.read(a)
		}
	}
	r.replicateAll()
}

// scanStep is what the scan does with one account.
type scanStep int

const (
	stepSkip  scanStep = iota // not covered by this run
	stepCount                 // counted, no replication needed
	stepRepl                  // replicate and look the hash up
)

// classify decides, without side effects, what the scan does with a.
func (r *runner) classify(a *account) scanStep {
	switch {
	case a.notUser:
		return stepSkip
	case a.deleted || a.errCode == "read_failed":
		return stepCount
	}
	if r.kind == Recheck {
		f := r.openFlags[a.user.GUID]
		if f == nil || !passwordChanged(a.user, f) {
			return stepSkip
		}
	}
	if !a.user.Enabled {
		return stepCount // disabled: no hash needed (Decide closes or ignores it)
	}
	return stepRepl
}

// replicateAll walks the accounts in order and replicates up to
// Deps.Concurrency of them at once. Before each account it checks the
// context and the window: once either is done no new work starts and the
// run is partial. Workers only replicate and look the hash up, each into
// its own buffer, zeroed after every account; their results are applied
// afterwards in account order, so counters, events and decisions do not
// depend on timing.
func (r *runner) replicateAll() {
	n := max(r.d.Concurrency, 1)
	slots := make(chan struct{}, n)
	jobs := make(chan *account, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf [16]byte // this worker's one NT hash buffer
			for a := range jobs {
				a.repl = r.replicate(a.user.GUID, &buf)
				<-slots
			}
		}()
	}
	for _, a := range r.accounts {
		step := r.classify(a)
		acquired := false
		if step == stepRepl {
			select {
			case slots <- struct{}{}:
				acquired = true
			case <-r.ctx.Done():
			}
		}
		if err := r.ctx.Err(); err != nil || !r.d.Window.Contains(r.now()) {
			if acquired {
				<-slots
			}
			r.partial = true
			break
		}
		g := a.user.GUID
		a.flag = r.openFlags[g]
		a.inGroup = r.inGroup[g]
		a.excepted = r.excepted[g]
		a.privileged = r.privileged[g]
		if step == stepSkip {
			continue
		}
		a.scanned = true
		r.sum.Scanned++
		if step == stepRepl {
			jobs <- a
		}
	}
	close(jobs)
	wg.Wait()
	r.collect()
}

// replicate fetches one hash into buf, looks it up and zeroes buf.
func (r *runner) replicate(g ad.GUID, buf *[16]byte) *replResult {
	res, err := r.d.Repl.NTHash(r.ctx, g, buf)
	out := &replResult{res: res, err: err}
	if err == nil && res.HasPwd {
		out.breached, out.lookupErr = r.d.Store.Lookup(buf)
	}
	clear(buf[:])
	return out
}

// maxReplErrLogs bounds the distinct replication errors logged per run.
const maxReplErrLogs = 5

// collect applies the replication results in account order.
func (r *runner) collect() {
	logged := map[string]bool{}
	for _, a := range r.accounts {
		rr := a.repl
		if rr == nil {
			continue
		}
		a.repl = nil
		if rr.err != nil && r.ctx.Err() != nil &&
			(errors.Is(rr.err, context.Canceled) || errors.Is(rr.err, context.DeadlineExceeded)) {
			// Cut off by the stop (or the run's deadline), not refused by
			// the DC: the account was not reached. The run is partial, but
			// this is no replication failure (no replication_failed alert).
			a.scanned = false
			r.sum.Scanned--
			r.partial = true
			continue
		}
		if rr.err != nil {
			r.replErr, r.partial = true, true
			r.sum.Errors++
			r.replFailed++
			a.known = false
			a.errCode = "replication_failed"
			if msg := rr.err.Error(); !logged[msg] && len(logged) < maxReplErrLogs {
				logged[msg] = true
				r.logf("audit: replicate %s: %v", guidHex(a.user.GUID), rr.err)
			}
			continue
		}
		r.pwChecked++
		if rr.lookupErr != nil {
			// A corrupt bucket is never "not breached": nothing is decided
			// for the account and the run is partial.
			r.partial = true
			r.sum.Errors++
			a.known = false
			a.errCode = "store_lookup_failed"
			// A static code only: the lookup's details would derive from
			// the account's hash.
			if r.lookupLogged < maxReplErrLogs {
				r.lookupLogged++
				r.logf("audit: %s: store_lookup_failed", guidHex(a.user.GUID))
			}
			continue
		}
		if replicaLags(a.user, rr.res, r.d.RequireReplPwdLastSet) {
			// The replica may be stale: nothing from it counts (no breach,
			// no missing password) and the account is not decided.
			a.lag, a.detail = true, "replication_lag"
			r.lagged++
			continue
		}
		if !rr.res.HasPwd {
			r.noPw++
			a.noPassword = true
		} else {
			a.breached = rr.breached
		}
		if a.breached {
			r.sum.Breached++
		}
	}
	if r.replFailed > len(logged) {
		r.logf("audit: %d replication failures in this run (%d distinct errors logged)", r.replFailed, len(logged))
	}
}

// replicaLags reports whether the replicated object may be older than what
// the write DC holds: its pwdLastSet differs from the write DC's, or is
// missing when it must be known (replication from another DC). The hash of
// such an account is not trusted for any decision this run.
func replicaLags(u ad.User, res drsr.Result, require bool) bool {
	if res.HavePwdLastSet {
		return res.PwdLastSet != u.PwdLastSet
	}
	return require
}

// buildNightlyScope is the union of the scope groups' in-chain users, every
// open ledger account (section 6.4: flagged accounts stay audited after they
// leave scope) and every direct member of the rotate group, so an adopted
// member outside the scope is adopted or cleared too.
//
// A scope that cannot be read in full makes the run partial (no clears) and
// blind, and raises one alert-severity 1300 scope_unreadable: the accounts
// it would have covered go unaudited.
func (r *runner) buildNightlyScope() {
	seen := map[ad.GUID]*account{}
	unreadable := 0
	if len(r.d.ScopeGroupDNs) != len(r.d.Dom.Audit.Scope) || len(r.d.ScopeGroupDNs) == 0 {
		r.logf("audit: %d scope group(s) resolved for %d configured", len(r.d.ScopeGroupDNs), len(r.d.Dom.Audit.Scope))
		r.ldapErr, r.partial = true, true
		r.sum.Errors++
		unreadable++
	}
	for i, dn := range r.d.ScopeGroupDNs {
		users, err := r.d.Dir.InChainUsers(r.ctx, dn)
		if err != nil {
			r.logf("audit: scope group %d unreadable: %v", i, err)
			r.ldapErr, r.partial = true, true
			r.sum.Errors++
			unreadable++
			continue
		}
		for _, u := range users {
			if _, ok := seen[u.GUID]; !ok {
				a := &account{user: u, known: true}
				seen[u.GUID] = a
				r.accounts = append(r.accounts, a)
			}
		}
	}
	if r.mode == state.ModeReportOnly && !r.addWouldBeScope(seen) {
		unreadable++
	}
	if unreadable > 0 {
		r.blind = true
		r.emit(events.EvStoreInvalid, alertSeverity, map[string]string{
			"detail": "scope_unreadable", "run_id": r.runID,
			"counts": fmt.Sprintf("unreadable=%d scope_groups=%d", unreadable, len(r.d.Dom.Audit.Scope)),
		})
	}
	sort.SliceStable(r.accounts, func(i, j int) bool { return r.accounts[i].user.SAM < r.accounts[j].user.SAM })
	for _, f := range r.sortedFlags() {
		if _, ok := seen[f.GUID]; ok {
			continue
		}
		a := &account{user: ad.User{GUID: f.GUID, SAM: f.SAM}}
		seen[f.GUID] = a
		r.accounts = append(r.accounts, a)
	}
	var rest []ad.GUID
	for g := range r.inGroup {
		if _, ok := seen[g]; !ok {
			rest = append(rest, g)
		}
	}
	sort.Slice(rest, func(i, j int) bool { return bytes.Compare(rest[i][:], rest[j][:]) < 0 })
	for _, g := range rest {
		r.accounts = append(r.accounts, &account{user: ad.User{GUID: g}, rotateOnly: true})
	}
}

// addWouldBeScope adds, in report-only mode, the users the shadow rules
// would put in the scope groups. The sync runs dry in report-only, so on a
// fresh install the scope groups are empty; without this a report-only
// report and auto's clean-run count would cover nobody. The planner reads
// the directory with the audit's own connection and takes nothing the sync
// writes. A failure makes the run partial and returns false.
func (r *runner) addWouldBeScope(seen map[ad.GUID]*account) bool {
	users, err := syncer.WouldBeMembers(r.ctx, r.d.Dir, r.d.Dom)
	if err != nil {
		r.logf("audit: would-be scope unreadable: %v", err)
		r.ldapErr, r.partial = true, true
		r.sum.Errors++
		return false
	}
	for _, u := range users {
		if _, ok := seen[u.GUID]; !ok {
			a := &account{user: u, known: true}
			seen[u.GUID] = a
			r.accounts = append(r.accounts, a)
		}
	}
	return true
}

// buildRecheckScope lists open flags only; check skips those whose password
// has not changed since the flag.
func (r *runner) buildRecheckScope() {
	for _, f := range r.sortedFlags() {
		r.accounts = append(r.accounts, &account{user: ad.User{GUID: f.GUID, SAM: f.SAM}})
	}
}

func (r *runner) sortedFlags() []*state.Flag {
	out := make([]*state.Flag, 0, len(r.openFlags))
	for _, f := range r.openFlags {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].FlaggedAt.Equal(out[j].FlaggedAt) {
			return out[i].FlaggedAt.Before(out[j].FlaggedAt)
		}
		return out[i].SAM < out[j].SAM
	})
	return out
}

// read reads an account not found through the scope (before the scan).
func (r *runner) read(a *account) {
	u, err := r.d.Dir.ReadUser(r.ctx, a.user.GUID)
	switch {
	case errors.Is(err, ad.ErrNotFound) && a.rotateOnly:
		// Not a user (a nested group or computer) or already gone: only
		// ledger accounts take the deleted path.
		a.notUser = true
	case errors.Is(err, ad.ErrNotFound):
		a.deleted = true
	case err != nil:
		r.ldapErr, r.partial = true, true
		r.sum.Errors++
		a.errCode = "read_failed"
	default:
		a.user, a.known = u, true
	}
}

// secretsMissing reports whether too many replicated accounts came back
// without a unicodePwd: more than 1% of them or more than 10, whichever is
// smaller (so also all of them). That points at a missing right
// (Replicating Directory Changes All) or a broken decryption rather than at
// real accounts with no password.
func secretsMissing(noPw, checked int) bool {
	if noPw == 0 {
		return false
	}
	return noPw*100 > checked || noPw > 10
}

// checkSecrets makes the run partial (no clears, not clean) and raises an
// alert-severity 1300 when secretsMissing.
func (r *runner) checkSecrets() {
	if !secretsMissing(r.noPw, r.pwChecked) {
		return
	}
	r.partial = true
	r.emit(events.EvStoreInvalid, alertSeverity, map[string]string{
		"detail": "secrets_missing", "run_id": r.runID,
		"counts": fmt.Sprintf("no_password=%d replicated=%d", r.noPw, r.pwChecked),
	})
}

// checkReplication raises an alert-severity 1300 replication_failed when
// too many replications failed, with the same threshold as secretsMissing
// (more than 1% of the attempts or more than 10, whichever is smaller): a
// DC that refuses replication (a lost Replicating Directory Changes All
// right, ERROR_DS_DRA_ACCESS_DENIED) fails every account, and without the
// alert nightly enforcement would stop silently. The run is already
// partial and not clean.
func (r *runner) checkReplication() {
	attempted := r.pwChecked + r.replFailed
	if !secretsMissing(r.replFailed, attempted) {
		return
	}
	r.emit(events.EvStoreInvalid, alertSeverity, map[string]string{
		"detail": "replication_failed", "run_id": r.runID,
		"counts": fmt.Sprintf("failed=%d attempted=%d", r.replFailed, attempted),
	})
}

// checkLag raises an alert-severity 1300 replication_lag when, with the
// secretsMissing threshold, too many replicated accounts were deferred
// because the replica's pwdLastSet did not match the write DC's: the
// replication DC is badly behind, and those accounts go undecided.
func (r *runner) checkLag() {
	if !r.lagAlert() {
		return
	}
	r.emit(events.EvStoreInvalid, alertSeverity, map[string]string{
		"detail": "replication_lag", "run_id": r.runID,
		"counts": fmt.Sprintf("lagged=%d replicated=%d", r.lagged, r.pwChecked),
	})
}

// lagAlert reports whether the lag-deferred accounts exceed the
// secretsMissing threshold of the replicated accounts.
func (r *runner) lagAlert() bool { return secretsMissing(r.lagged, r.pwChecked) }

// alertSeverity raises an event to the email alert threshold (7).
const alertSeverity = 7

// decide runs the decision table once the scan is over, so RunComplete
// reflects the whole run.
func (r *runner) decide() {
	complete := !r.partial
	now := r.now()
	for _, a := range r.accounts {
		switch {
		case a.deleted:
			a.dec = Decision{Action: Close, Event: evCleared, Reason: "deleted"}
		case !a.scanned, a.lag:
			a.dec = Decision{Action: None}
		default:
			a.dec = Decide(Input{
				User: a.user, Privileged: a.privileged, Breached: a.breached, Excepted: a.excepted,
				InRotateGroup: a.inGroup, RunComplete: complete, Flag: a.flag, Known: a.known,
				NoPassword: a.noPassword, PwdExpired: PasswordExpired(a.user, now),
			})
		}
	}
}

// eventMode is the mode reported on events: "enforced" only when writes are
// allowed for this kind of action.
func (r *runner) eventMode(enforcing bool) string {
	if enforcing && r.mode == state.ModeEnforced {
		return string(state.ModeEnforced)
	}
	return string(state.ModeReportOnly)
}

func (r *runner) emit(id, sev int, fields map[string]string) {
	e, err := events.New(id, fields)
	if err != nil {
		r.dropped++
		return
	}
	if sev > 0 {
		e.Severity = sev
	}
	r.d.Bus.Emit(e)
}

func guidHex(g ad.GUID) string { return hex.EncodeToString(g[:]) }

type nopEmitter struct{}

func (nopEmitter) Emit(events.Event) {}
