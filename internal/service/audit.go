package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/audit"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drsr"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/gmsa"
	"github.com/litobro/ad-hibp-audit/internal/hashstore"
	"github.com/litobro/ad-hibp-audit/internal/schedule"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// ErrOutsideWindow means the audit service was started outside audit.window
// and did nothing (event 1302).
var ErrOutsideWindow = errors.New("service: audit started outside its window")

// decideKind picks the run for an audit started at now (design sections 5.2,
// 6.2 and 6.3). Outside the window: no run. Inside it, a Nightly only once
// this window occurrence's audit time (schedule.audit) has passed and no
// Nightly has completed since it; anything else, such as an early re-check
// triggered before the hash update and audit time, is a Recheck.
func decideKind(w schedule.Window, auditAt schedule.Spec, now, lastNightly time.Time) (audit.RunKind, bool) {
	start, ok := windowStart(w, now)
	if !ok {
		return 0, false
	}
	due := auditAt.Next(start.Add(-time.Nanosecond)) // first audit time at or after the window opened
	if due.IsZero() || now.Before(due) || !lastNightly.Before(due) {
		return audit.Recheck, true
	}
	return audit.Nightly, true
}

// AuditService performs one audit run per service start. The function fields
// are seams; NewAuditService fills them with the real implementations.
type AuditService struct {
	Cfg   *config.Config
	Paths Paths
	Bus   Emitter
	Loc   *time.Location
	Logf  func(format string, args ...any)
	Now   func() time.Time

	PickDC func(ctx context.Context, realm, prefer string, fallbacks []string) (string, error)
	// ReplDC picks the DC replication uses (dc.replicate); on failure it
	// returns the write DC and the reason (ad.ReplicationDC).
	ReplDC       func(ctx context.Context, realm, replicate, writeDC string) (string, error)
	OpenDir      func(ctx context.Context, server, realm string) (ad.Directory, error)
	OpenRepl     func(ctx context.Context, server, realm, principal string, aes256 [32]byte) (drsr.Replicator, error)
	OpenStore    func(root string) (*hashstore.Store, error)
	PrevManifest func(root string) (*hashstore.Manifest, error)
	OpenLedger   func(path string) (*state.AuditDB, error)
	Run          func(ctx context.Context, d audit.Deps, kind audit.RunKind) (audit.Summary, error)
	// Getenv reads the process environment (GOTRACEBACK).
	Getenv func(string) string
	// PrepareSnapshot adjusts the temporary snapshot file before it replaces
	// snapshot.json (on Windows: grants the sync gMSA read on that file
	// only). Nil does nothing.
	PrepareSnapshot func(tmp string) error
}

// NewAuditService wires the production dependencies.
func NewAuditService(cfg *config.Config, p Paths, bus Emitter, loc *time.Location, logf func(string, ...any)) *AuditService {
	return &AuditService{
		Cfg: cfg, Paths: p, Bus: bus, Loc: loc, Logf: logf, Now: time.Now,
		PickDC:       ad.PickDC,
		ReplDC:       ad.ReplicationDC,
		OpenDir:      ad.Open,
		OpenRepl:     drsr.Open,
		OpenStore:    hashstore.Open,
		PrevManifest: hashstore.PreviousManifest,
		OpenLedger:   func(path string) (*state.AuditDB, error) { return state.OpenAudit(path, false) },
		Run:          audit.Run,
		Getenv:       os.Getenv,
		PrepareSnapshot: func(tmp string) error {
			return grantSnapshotRead(tmp, cfg.Domain().Identities.Sync.GMSA)
		},
	}
}

func (a *AuditService) logf(format string, args ...any) {
	if a.Logf != nil {
		a.Logf(format, args...)
	}
}

// RunOnce decides Nightly or Recheck from the window and the ledger, runs it
// and returns. Start arguments play no part (design section 5.2).
func (a *AuditService) RunOnce(ctx context.Context) error {
	if a.Getenv != nil {
		if tb := a.Getenv("GOTRACEBACK"); tracebackUnsafe(tb) {
			return a.setupFailed("traceback", "traceback_unsafe",
				fmt.Errorf("GOTRACEBACK=%s hands a crash to Windows Error Reporting, which can write a dump holding hash material; refusing to run", strings.TrimSpace(tb)))
		}
	}
	dom := a.Cfg.Domain()
	now := a.Now()
	w := AuditWindow(dom, a.Loc)
	// override.json is always read and deleted, so it is used at most once.
	ov := a.takeOverride(now)
	forced := false
	if !w.Contains(now) {
		if ov == nil || !a.announceOverride(ov) {
			emit(a.Bus, a.logf, events.EvRunMissedWindow, map[string]string{"job": "audit", "detail": detailOutsideWindow})
			return ErrOutsideWindow
		}
		// Replace the window by one that holds this run, so audit.Run does
		// not stop at its first account.
		w = overrideWindow(now, ov.Expires, a.Loc)
		forced = true
	}

	ledger, err := a.OpenLedger(a.Paths.AuditDB())
	if err != nil {
		return a.setupFailed("ledger", "", fmt.Errorf("open audit.db: %w", err))
	}
	defer ledger.Close()
	last, err := ledger.LastNightly()
	if err != nil {
		return a.setupFailed("ledger", "", fmt.Errorf("read last nightly: %w", err))
	}
	kind, _ := decideKind(w, schedule.Daily(a.Cfg.Schedule.Audit, a.Loc), now, last)
	if forced {
		kind = audit.Nightly // an administrator asked for a full audit now
	}
	a.logf("audit: %s run", kind)

	dc, err := a.PickDC(ctx, dom.Name, dom.DC.Prefer, dom.DC.Fallbacks)
	if err != nil {
		return a.setupFailed("dc", "", fmt.Errorf("pick DC: %w", err))
	}
	dir, err := a.OpenDir(ctx, dc, dom.Name)
	if err != nil {
		return a.setupFailed("ldap", "", fmt.Errorf("connect %s: %w", dc, err))
	}
	defer func() { dir.Close() }() // whichever connection is current
	// reconnect replaces the scan connection, which may have been dropped
	// while idle through a long scan, with a fresh one for the write phase.
	reconnect := func(ctx context.Context) (ad.Directory, error) {
		nd, err := a.OpenDir(ctx, dc, dom.Name)
		if err != nil {
			return nil, fmt.Errorf("connect %s: %w", dc, err)
		}
		dir.Close()
		dir = nd
		return nd, nil
	}

	rotateDN, scopeDNs, err := resolveGroups(ctx, dir, dom)
	if errors.Is(err, ad.ErrNotFound) || errors.Is(err, ad.ErrAmbiguous) {
		// A renamed or duplicated group stops the audit until the config
		// names it again.
		return a.setupFailed("groups", "group_not_found", err)
	}
	if err != nil {
		return a.setupFailed("groups", "", err)
	}

	store, err := a.OpenStore(a.Paths.Root)
	if err != nil {
		// audit.Run reports a nil store as 1300 "unavailable" and changes nothing.
		a.logf("audit: hash store: %v", err)
		store = nil
	} else {
		defer store.Close()
	}
	prev, prevErr := a.PrevManifest(a.Paths.Root)

	var (
		repl    drsr.Replicator
		conc    int
		lagWary bool
	)
	if store != nil {
		pool, replDC, err := a.openReplication(ctx, dir, dc, dom)
		if err != nil {
			return a.setupFailed("drsr", "", err)
		}
		defer pool.Close()
		repl, conc = pool, pool.Size()
		// Another DC may lag the write DC: a clear needs the replica's
		// pwdLastSet to match (test-run fix item 1).
		lagWary = !ad.SameDC(replDC, dc)
	}

	sum, runErr := a.Run(ctx, audit.Deps{
		Dir: dir, Repl: repl, Store: store, PrevManifest: prev, PrevErr: prevErr,
		Ledger: ledger, Bus: a.Bus, Dom: dom, Window: w, Now: a.Now,
		RotateGroupDN: rotateDN, ScopeGroupDNs: scopeDNs, ReportDir: a.Paths.Reports(),
		MaxStoreAge: a.Cfg.Hashes.MaxAge.Std(), AllowTestStore: false,
		Reconnect:   reconnect,
		Concurrency: conc, RequireReplPwdLastSet: lagWary, Logf: a.logf,
	}, kind)

	if sum.PrivilegedLookupFailed {
		// Sent on every run until the lookup works again.
		emit(a.Bus, a.logf, events.EvPrivLookupFail, map[string]string{
			"job": "audit-" + kind.String(), "errors": strconv.Itoa(sum.Errors),
		})
	}
	// A blind nightly (scope or rotate group unreadable) is not a completed
	// nightly: the nightly watch keeps firing and the next run retries it.
	if kind == audit.Nightly && runErr == nil && !sum.Blind {
		if err := ledger.SetLastNightly(now); err != nil {
			return fmt.Errorf("record nightly run: %w", err)
		}
	}
	if err := a.writeSnapshot(ledger, sum); err != nil {
		// The sync service then works from the previous snapshot; the
		// ledger itself is unaffected.
		a.logf("audit: write snapshot: %v", err)
	}
	return runErr
}

// writeSnapshot publishes the ledger state the sync service needs (design
// ruling: the sync service never opens audit.db).
func (a *AuditService) writeSnapshot(ledger *state.AuditDB, sum audit.Summary) error {
	snap, err := ledger.Snapshot(a.Now(), map[string]int{
		"scanned": sum.Scanned, "breached": sum.Breached, "flagged": sum.Flagged,
		"cleared": sum.Cleared, "queued": sum.Queued, "errors": sum.Errors,
	})
	if err != nil {
		return err
	}
	return state.WriteSnapshot(a.Paths.Snapshot(), snap, a.PrepareSnapshot)
}

// RefreshSnapshot rewrites snapshot.json from the ledger, keeping the last
// run's counts. The CLI calls it after an enforcement-mode change so the
// sync service, which learns the mode only from the snapshot, follows the
// change at its next run rather than after the next audit. On Windows the
// file gets the same read entry for the sync gMSA as the audit service's.
func RefreshSnapshot(p Paths, syncGMSA string, ledger *state.AuditDB, now time.Time) error {
	var counts map[string]int
	if old, err := state.ReadSnapshot(p.Snapshot(), now); err == nil {
		counts = old.Counts
	}
	snap, err := ledger.Snapshot(now, counts)
	if err != nil {
		return err
	}
	return state.WriteSnapshot(p.Snapshot(), snap, func(tmp string) error { return grantSnapshotRead(tmp, syncGMSA) })
}

// openReplication opens the DRSR connections for this run: up to
// audit.replication_concurrency connections to the replication DC
// (dc.replicate; writeDC when that cannot be resolved). If the first
// connection to a replication DC other than writeDC fails, it falls back to
// writeDC. It returns the pool and the DC it replicates from.
func (a *AuditService) openReplication(ctx context.Context, dir ad.Directory, writeDC string, dom *config.Domain) (*drsr.Pool, string, error) {
	n := dom.Audit.ReplicationConcurrency
	if n < 1 {
		n = config.DefaultReplicationConcurrency
	}
	replDC := writeDC
	if a.ReplDC != nil {
		d, err := a.ReplDC(ctx, dom.Name, dom.DC.Replicate, writeDC)
		if err != nil {
			a.logf("audit: dc.replicate %q: %v", dom.DC.Replicate, err)
		}
		if d != "" {
			replDC = d
		}
	}
	pool, err := a.openReplicator(ctx, dir, replDC, dom, n)
	if err != nil && !ad.SameDC(replDC, writeDC) {
		a.logf("audit: replication DC %s: %v; replicating from %s instead", replDC, err, writeDC)
		replDC = writeDC
		pool, err = a.openReplicator(ctx, dir, replDC, dom, n)
	}
	if err != nil {
		return nil, "", err
	}
	a.logf("audit: replicating from %s with %d connection(s); LDAP reads and writes on %s", replDC, pool.Size(), writeDC)
	return pool, replDC, nil
}

// openReplicator reads the service's own gMSA password, derives its keys
// and opens n DRSR connections to dc with the AES256 key, zeroing every
// copy of the secret it holds before returning. The first connection must
// open; later ones that fail are logged and the run uses those that opened.
// A connection that breaks during the scan is replaced through the same
// path (the password is read and the keys derived again, then zeroed);
// see drsr.Pool.
func (a *AuditService) openReplicator(ctx context.Context, dir ad.Directory, dc string, dom *config.Domain, n int) (*drsr.Pool, error) {
	rs, err := a.dialReplicators(ctx, dir, dc, dom, max(n, 1))
	if err != nil {
		return nil, err
	}
	return drsr.NewPoolWithReopen(rs, func(ctx context.Context) (drsr.Replicator, error) {
		rs, err := a.dialReplicators(ctx, dir, dc, dom, 1)
		if err != nil {
			a.logf("audit: reopening a broken replication connection to %s: %v", dc, err)
			return nil, err
		}
		a.logf("audit: replaced a broken replication connection to %s", dc)
		return rs[0], nil
	}), nil
}

// dialReplicators derives the keys once and opens up to n connections.
func (a *AuditService) dialReplicators(ctx context.Context, dir ad.Directory, dc string, dom *config.Domain, n int) ([]drsr.Replicator, error) {
	sam := strings.TrimSuffix(dom.Identities.Audit.GMSA, "$")
	blob, err := dir.ReadManagedPassword(ctx, sam+"$")
	if err != nil {
		return nil, fmt.Errorf("read own msDS-ManagedPassword: %w", err)
	}
	defer clear(blob)
	pw, err := gmsa.ParseManagedPassword(blob)
	if err != nil {
		return nil, fmt.Errorf("parse managed password: %w", err)
	}
	defer clear(pw)
	keys, err := gmsa.DeriveKeys(pw, sam, dom.Name)
	if err != nil {
		return nil, fmt.Errorf("derive keys: %w", err)
	}
	defer keys.Zero()
	principal := sam + "$@" + strings.ToUpper(dom.Name)
	var rs []drsr.Replicator
	for i := 0; i < n; i++ {
		r, err := a.OpenRepl(ctx, dc, dom.Name, principal, keys.AES256)
		if err != nil {
			if i == 0 {
				return nil, fmt.Errorf("drsr open %s: %w", dc, err)
			}
			a.logf("audit: drsr connection %d of %d to %s: %v; continuing with %d", i+1, n, dc, err, i)
			break
		}
		rs = append(rs, r)
	}
	return rs, nil
}

// setupFailed reports a run that could not start: an alert-severity 1300
// (detail, or setup_<stage> when empty), which the sync service relays by
// email, then 1001. It returns err.
func (a *AuditService) setupFailed(stage, detail string, err error) error {
	a.logf("audit: %v", err)
	if detail == "" {
		detail = "setup_" + stage
	}
	emitSev(a.Bus, a.logf, events.EvStoreInvalid, alertSeverity, map[string]string{"job": "audit", "detail": detail})
	emit(a.Bus, a.logf, events.EvJobEnd, map[string]string{
		"job": "audit", "outcome": "failed", "reason": "setup_" + stage, "partial": "true",
	})
	return err
}

// tracebackUnsafe reports a GOTRACEBACK setting under which the Go runtime
// raises a crash to the operating system (crash) or to Windows Error
// Reporting (wer), either of which can write a memory dump of the audit
// process. Every other setting prints a traceback and exits.
func tracebackUnsafe(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "crash", "wer":
		return true
	}
	return false
}

// resolveGroups finds the rotate group and the scope groups by their
// configured names, which are sAMAccountNames and so unique in the domain,
// with the audit's own LDAP search. It does not use the state.db registry:
// that file is writable by the sync identity, which must not be able to
// steer the audit's scope (design section 5.2).
func resolveGroups(ctx context.Context, dir ad.Directory, dom *config.Domain) (string, []string, error) {
	gf, ok := dir.(ad.GroupFinder)
	if !ok {
		return "", nil, errors.New("directory cannot look up groups by name")
	}
	resolve := func(name string) (string, error) {
		dn, err := gf.FindGroup(ctx, name)
		if err != nil {
			return "", fmt.Errorf("find group %q: %w", name, err)
		}
		return dn, nil
	}
	rotate, err := resolve(dom.Policies.Rotate.Group)
	if err != nil {
		return "", nil, err
	}
	scope := make([]string, 0, len(dom.Audit.Scope))
	for _, name := range dom.Audit.Scope {
		dn, err := resolve(name)
		if err != nil {
			return "", nil, err
		}
		scope = append(scope, dn)
	}
	return rotate, scope, nil
}

// announceOverride emits event 1900 (action outside_window) naming the
// administrator who asked for the run. It reports false if the event cannot
// be built, in which case the override is refused: no run goes unrecorded.
func (a *AuditService) announceOverride(o *Override) bool {
	ev, err := events.New(events.EvAdminAction, map[string]string{"caller": o.Caller, "action": "outside_window", "reason": o.Reason})
	if err != nil {
		a.logf("audit: override ignored: %v", err)
		return false
	}
	a.Bus.Emit(ev)
	return true
}

// overrideWindow is a window from the current minute to the override's expiry.
func overrideWindow(now, expires time.Time, loc *time.Location) schedule.Window {
	if loc == nil {
		loc = time.UTC
	}
	end := expires.In(loc)
	if end.Format("15:04") == now.In(loc).Format("15:04") {
		end = end.Add(time.Minute)
	}
	return schedule.Window{Start: now.In(loc).Format("15:04"), End: end.Format("15:04"), Loc: loc}
}
