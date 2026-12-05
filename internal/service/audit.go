package service

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/audit"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drsr"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/gmsa"
	"github.com/litobro/ad-hibp-audit/internal/hashstore"
	"github.com/litobro/ad-hibp-audit/internal/schedule"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/syncer"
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

	PickDC       func(ctx context.Context, realm, prefer string, fallbacks []string) (string, error)
	OpenDir      func(ctx context.Context, server, realm string) (ad.Directory, error)
	OpenRepl     func(ctx context.Context, server, realm, principal string, aes256 [32]byte) (drsr.Replicator, error)
	OpenStore    func(root string) (*hashstore.Store, error)
	PrevManifest func(root string) (*hashstore.Manifest, error)
	OpenRegistry func(path string) (syncer.Registry, func() error, error)
	OpenLedger   func(path string) (*state.AuditDB, error)
	Run          func(ctx context.Context, d audit.Deps, kind audit.RunKind) (audit.Summary, error)
}

// NewAuditService wires the production dependencies.
func NewAuditService(cfg *config.Config, p Paths, bus Emitter, loc *time.Location, logf func(string, ...any)) *AuditService {
	return &AuditService{
		Cfg: cfg, Paths: p, Bus: bus, Loc: loc, Logf: logf, Now: time.Now,
		PickDC:       ad.PickDC,
		OpenDir:      ad.Open,
		OpenRepl:     drsr.Open,
		OpenStore:    hashstore.Open,
		PrevManifest: hashstore.PreviousManifest,
		OpenRegistry: func(path string) (syncer.Registry, func() error, error) {
			db, err := state.OpenStateReadOnly(path)
			if err != nil {
				return nil, nil, err
			}
			return db, db.Close, nil
		},
		OpenLedger: func(path string) (*state.AuditDB, error) { return state.OpenAudit(path, false) },
		Run:        audit.Run,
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
	dom := a.Cfg.Domain()
	now := a.Now()
	w := AuditWindow(dom, a.Loc)
	if !w.Contains(now) {
		emit(a.Bus, a.logf, events.EvRunMissedWindow, map[string]string{"job": "audit", "detail": detailOutsideWindow})
		return ErrOutsideWindow
	}

	ledger, err := a.OpenLedger(a.Paths.AuditDB())
	if err != nil {
		return a.setupFailed("ledger", fmt.Errorf("open audit.db: %w", err))
	}
	defer ledger.Close()
	last, err := ledger.LastNightly()
	if err != nil {
		return a.setupFailed("ledger", fmt.Errorf("read last nightly: %w", err))
	}
	kind, _ := decideKind(w, schedule.Daily(a.Cfg.Schedule.Audit, a.Loc), now, last)
	a.logf("audit: %s run", kind)

	reg, closeReg, err := a.OpenRegistry(a.Paths.StateDB())
	if err != nil {
		return a.setupFailed("registry", fmt.Errorf("open state.db: %w", err))
	}
	defer closeReg()

	dc, err := a.PickDC(ctx, dom.Name, dom.DC.Prefer, dom.DC.Fallbacks)
	if err != nil {
		return a.setupFailed("dc", fmt.Errorf("pick DC: %w", err))
	}
	dir, err := a.OpenDir(ctx, dc, dom.Name)
	if err != nil {
		return a.setupFailed("ldap", fmt.Errorf("connect %s: %w", dc, err))
	}
	defer dir.Close()

	rotateDN, scopeDNs, err := resolveGroups(ctx, dir, reg, dom)
	if errors.Is(err, errRegistryMismatch) {
		// state.db is written by the sync identity: a registry entry that
		// points a configured name at another object is refused outright.
		emit(a.Bus, a.logf, events.EvStoreInvalid, map[string]string{"job": "audit", "detail": "registry_mismatch"})
		return a.setupFailed("groups", err)
	}
	if err != nil {
		return a.setupFailed("groups", err)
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

	var repl drsr.Replicator
	if store != nil {
		repl, err = a.openReplicator(ctx, dir, dc, dom)
		if err != nil {
			return a.setupFailed("drsr", err)
		}
		defer repl.Close()
	}

	sum, runErr := a.Run(ctx, audit.Deps{
		Dir: dir, Repl: repl, Store: store, PrevManifest: prev, PrevErr: prevErr,
		Ledger: ledger, Bus: a.Bus, Dom: dom, Window: w, Now: a.Now,
		RotateGroupDN: rotateDN, ScopeGroupDNs: scopeDNs, ReportDir: a.Paths.Reports(),
		MaxStoreAge: a.Cfg.Hashes.MaxAge.Std(), AllowTestStore: false,
	}, kind)

	if sum.PrivilegedLookupFailed {
		// Sent on every run until the lookup works again.
		emit(a.Bus, a.logf, events.EvPrivLookupFail, map[string]string{
			"job": "audit-" + kind.String(), "errors": strconv.Itoa(sum.Errors),
		})
	}
	if kind == audit.Nightly && runErr == nil {
		if err := ledger.SetLastNightly(now); err != nil {
			return fmt.Errorf("record nightly run: %w", err)
		}
	}
	return runErr
}

// openReplicator reads the service's own gMSA password, derives its keys and
// opens one DRSR connection with the AES256 key, zeroing every copy of the
// secret it holds before returning.
func (a *AuditService) openReplicator(ctx context.Context, dir ad.Directory, dc string, dom *config.Domain) (drsr.Replicator, error) {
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
	principal := sam + "$@" + strings.ToUpper(dom.Name)
	repl, err := a.OpenRepl(ctx, dc, dom.Name, principal, keys.AES256)
	keys.Zero()
	if err != nil {
		return nil, fmt.Errorf("drsr open %s: %w", dc, err)
	}
	return repl, nil
}

// setupFailed emits 1001 for a run that could not start and returns err.
func (a *AuditService) setupFailed(stage string, err error) error {
	a.logf("audit: %v", err)
	emit(a.Bus, a.logf, events.EvJobEnd, map[string]string{
		"job": "audit", "outcome": "failed", "reason": "setup_" + stage, "partial": "true",
	})
	return err
}

// errRegistryMismatch means a registry GUID resolved to an object whose name
// is not the configured one.
var errRegistryMismatch = errors.New("service: registry entry does not match the configured group name")

// resolveGroups maps the rotate group and the scope groups, registered by
// apply under their configured names, to their current DNs by objectGUID.
// The registry lives in state.db, which the sync identity can write, so each
// resolved DN must name the configured group (its CN, case-insensitive).
func resolveGroups(ctx context.Context, dir ad.Directory, reg syncer.Registry, dom *config.Domain) (string, []string, error) {
	objs, err := reg.Registry()
	if err != nil {
		return "", nil, fmt.Errorf("read registry: %w", err)
	}
	byName := map[string]ad.GUID{}
	for _, o := range objs {
		if o.Kind == syncer.KindGroup {
			byName[strings.ToLower(o.Name)] = o.GUID
		}
	}
	resolve := func(name string) (string, error) {
		g, ok := byName[strings.ToLower(name)]
		if !ok {
			return "", fmt.Errorf("group %q is not registered (run apply)", name)
		}
		dn, err := dir.ResolveGUID(ctx, g)
		if err != nil {
			return "", fmt.Errorf("resolve group %q: %w", name, err)
		}
		if cn, ok := firstCN(dn); !ok || !strings.EqualFold(cn, name) {
			return "", fmt.Errorf("%w: %q resolves to %q", errRegistryMismatch, name, dn)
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

// firstCN returns the value of the leading CN RDN of dn.
func firstCN(dn string) (string, bool) {
	p, err := ldap.ParseDN(dn)
	if err != nil || len(p.RDNs) == 0 || len(p.RDNs[0].Attributes) != 1 {
		return "", false
	}
	at := p.RDNs[0].Attributes[0]
	if !strings.EqualFold(at.Type, "CN") {
		return "", false
	}
	return at.Value, true
}
