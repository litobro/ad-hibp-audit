package plan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/syncer"
)

// Plan is the list of changes that bring the domain and host to the config.
type Plan struct {
	Format        int    `json:"format"`
	CfgHash       string `json:"cfg_hash"`
	ADFingerprint string `json:"ad_fingerprint"`
	// DC is the domain controller the plan was made against; apply must
	// bind to the same one (whenChanged is per DC).
	DC string `json:"dc"`
	// ForceAdopt records --force-adopt; apply must be given the same.
	ForceAdopt bool `json:"force_adopt,omitempty"`
	// ResetLedger records --reset-ledger; apply must be given the same.
	ResetLedger bool `json:"reset_ledger,omitempty"`
	// RevertGuards records Options.RevertGuards; apply must be given the
	// same.
	RevertGuards bool `json:"revert_guards,omitempty"`
	// IncludeStaged records Options.IncludeStaged; apply must be given the
	// same. IncludedStaged are the ids of the staged entries the plan
	// applies now: the CLI cancels them after a successful apply.
	IncludeStaged  bool     `json:"include_staged,omitempty"`
	IncludedStaged []string `json:"included_staged,omitempty"`
	// SyncGMSA and AuditGMSA (sAMAccountNames) resolve the {sync} and
	// {audit} tokens in ACL templates.
	SyncGMSA  string   `json:"sync_gmsa"`
	AuditGMSA string   `json:"audit_gmsa"`
	PSOGMSA   string   `json:"pso_gmsa,omitempty"` // {pso}, with policies.staging only
	Changes   []Change `json:"changes"`
	// Staged are the staged PSO settings the plan leaves to adhibp-pso (or
	// with IncludeStaged applies now), one line per setting.
	Staged   []string `json:"staged,omitempty"`
	Warnings []string `json:"warnings"`
	// ExpiryWarnings count passwords that would expire at once when a PSO
	// takes effect (design section 3). The counts move as passwords age, so
	// apply does not compare them; they never block it.
	ExpiryWarnings []string `json:"expiry_warnings,omitempty"`
}

// planFormat is the plan file format version.
const planFormat = 2

// Options adjusts planning.
type Options struct {
	// ForceAdopt lets plan adopt managed paths that already exist with an
	// owner other than SYSTEM, Administrators or TrustedInstaller.
	ForceAdopt bool
	// ResetLedger lets plan move aside service data files (audit.db,
	// state.db, relay.cursor, smtp.secret) that exist, are not recorded in
	// apply.db and fail the trust checks. Without it plan refuses
	// (ErrLedgerReset): moving them aside discards the audit ledger.
	ResetLedger bool
	// RevertGuards (drift revert) turns guard findings on managed groups
	// (a non-tier-0 owner, an explicit delegation that can change the
	// group's membership, DACL or owner) into changes: set owner to Domain
	// Admins and remove ace. Without it they are warnings, so a normal apply
	// never removes someone's delegation silently.
	RevertGuards bool
	// Staged are the entries of staged.json (policies.staging). A setting of
	// an entry not yet due is not desired yet: plan wants the entry's
	// expected value. Once due (until the result is imported), a live value
	// equal to the expected or the staged one is no change.
	Staged []stage.Entry
	// IncludeStaged plans the config as written, staged settings included
	// (plan/apply --include-staged).
	IncludeStaged bool
	// Now is the time staged entries are judged against (zero: the clock).
	// plan and apply must be given the same entries and time.
	Now time.Time
	// desired (DesiredStateAdmin) lets the differ carry on past a group
	// renamed since apply: it keeps the registry objectGUID for the config
	// name, so drift reports the rename instead of failing.
	desired bool
}

// Change is one step. Op carries what apply and --emit-ps1 need.
type Change struct {
	Kind    string `json:"kind"`
	Action  string `json:"action"`
	Target  string `json:"target"`
	Detail  string `json:"detail"`
	NeedsDA bool   `json:"needs_da"`
	Op      *Op    `json:"op,omitempty"`
}

// Op types.
const (
	opKDS            = "kds-root-key"
	opGMSACreate     = "gmsa-create"
	opGMSARetrievers = "gmsa-retrievers"
	opAdopt          = "adopt"
	opRegister       = "register"
	opGroupCreate    = "group-create"
	opPSOCreate      = "pso-create"
	opPSOUpdate      = "pso-update"
	opPSOLink        = "pso-link"
	opACE            = "ace"
	opEventSource    = "eventsource"
	opEventChannel   = "eventchannel"
	opPath           = "path"
	opMoveAside      = "move-aside"
	opAdoptFile      = "adopt-file"
	opInitDB         = "init-db"
	opLogonRight     = "logon-right"
	opService        = "service"
	opRevokeACE      = "revoke-ace"
	opRemoveACE      = "remove-ace"
	opGMSAEnable     = "gmsa-enable"
	opClearSPN       = "clear-spn"
	opSetOwner       = "set-owner"
	opForgetACE      = "forget-ace"
)

// Op is the machine-readable part of a change. Principals are named by
// sAMAccountName and resolved to SIDs when the change runs, because a gMSA
// created earlier in the same apply has no SID at plan time.
type Op struct {
	Type        string          `json:"type"`
	Kind        string          `json:"kind,omitempty"` // registry kind (adopt, register)
	Name        string          `json:"name,omitempty"`
	DN          string          `json:"dn,omitempty"`
	ParentDN    string          `json:"parent_dn,omitempty"`
	GUID        string          `json:"guid,omitempty"` // object found at plan time (adopt, register)
	DNSHostName string          `json:"dns_host_name,omitempty"`
	Retrievers  []string        `json:"retrievers,omitempty"`
	PSO         *ad.PSOSettings `json:"pso,omitempty"`
	GroupDN     string          `json:"group_dn,omitempty"`
	ACE         *ACESpec        `json:"ace,omitempty"`
	Path        *PathSpec       `json:"path,omitempty"`
	Regenerate  bool            `json:"regenerate,omitempty"`
	ForceAdopt  bool            `json:"force_adopt,omitempty"`
	Adopt       bool            `json:"adopt,omitempty"` // path existed before apply
	Service     *ServiceSpec    `json:"service,omitempty"`
	Account     string          `json:"account,omitempty"`
	// Mode is the enforcement mode a new audit database is seeded with.
	Mode string `json:"mode,omitempty"`
	// Ledger marks a move-aside that discards an existing service data file
	// (--reset-ledger).
	Ledger bool `json:"ledger,omitempty"`
	// Entry is the exact ACE a revoke-ace or remove-ace change removes.
	Entry *ad.ACE `json:"entry,omitempty"`
	// SID is the new owner of a set-owner change.
	SID string `json:"sid,omitempty"`
}

// Build compares the config with the directory and host and returns the
// plan. cfgHash is config.Hash of the file cfg was loaded from.
func Build(ctx context.Context, cfg *config.Config, cfgHash string, d ad.Admin, reg Registry, host Host) (*Plan, error) {
	return BuildWith(ctx, cfg, cfgHash, d, reg, host, Options{})
}

// BuildWith is Build with options.
func BuildWith(ctx context.Context, cfg *config.Config, cfgHash string, d ad.Admin, reg Registry, host Host, opts Options) (*Plan, error) {
	p, _, err := build(ctx, cfg, cfgHash, d, reg, host, opts)
	return p, err
}

func build(ctx context.Context, cfg *config.Config, cfgHash string, d ad.Admin, reg Registry, host Host, opts Options) (*Plan, *model, error) {
	df, err := runDiffer(ctx, cfg, d, reg, host, opts)
	if err != nil {
		return nil, nil, err
	}
	m := df.m
	fp, err := fingerprint(ctx, d, df.objs, df.targets)
	if err != nil {
		return nil, nil, err
	}
	return &Plan{Format: planFormat, CfgHash: cfgHash, ADFingerprint: fp, DC: d.Server(), ForceAdopt: opts.ForceAdopt, ResetLedger: opts.ResetLedger,
		RevertGuards: opts.RevertGuards, IncludeStaged: opts.IncludeStaged, IncludedStaged: df.included, Staged: df.staged, Changes: df.changes,
		SyncGMSA: m.Identities[0].SAM, AuditGMSA: m.Identities[1].SAM, PSOGMSA: m.psoSAM(),
		Warnings: append(m.warnings, df.warnings...), ExpiryWarnings: df.expiry}, m, nil
}

// runDiffer derives the model and compares it with the directory and the
// host: the differ holds the changes and what plan resolved on the way
// (SIDs, group DNs and GUIDs, managed PSOs, revoke targets).
func runDiffer(ctx context.Context, cfg *config.Config, d ad.Admin, reg Registry, host Host, opts Options) (*differ, error) {
	m, err := buildModel(ctx, cfg, d, host)
	if err != nil {
		return nil, err
	}
	now := time.Now
	if !opts.Now.IsZero() {
		now = func() time.Time { return opts.Now }
	}
	df := &differ{ctx: ctx, m: m, d: d, reg: reg, host: host, opts: opts, now: now, sids: map[string]string{}, groupDN: m.groupDN, groupGUID: map[string]ad.GUID{}, pending: map[string]bool{}}
	if err := df.run(); err != nil {
		// df is returned with the error: after ErrLedgerReset every step
		// has run, and DesiredStateAdmin uses what it resolved.
		return df, err
	}
	return df, nil
}

// readDACL reads an object's security descriptor and refuses a NULL DACL
// (which grants everyone everything: adding one ACE to it would be wrong in
// either direction).
func readDACL(ctx context.Context, d ad.Admin, dn string) (*ad.SecurityDescriptor, error) {
	sd, err := d.ReadSD(ctx, dn)
	if err != nil {
		return nil, err
	}
	if sd.DACL == nil {
		return nil, fmt.Errorf("%s: %w (it grants everyone full control); fix it by hand first", dn, ad.ErrNilDACL)
	}
	return sd, nil
}

// fingerprint hashes the sorted whenChanged of every directory object in
// the registry, the domain head's security descriptor and the security
// descriptor of every revoke target (include OUs and ACE targets are not
// all in the registry, and a hand edit to their DACLs between plan and
// apply must make the plan stale). whenChanged is per-DC, so plan and
// apply must bind to the same DC (Plan.DC).
func fingerprint(ctx context.Context, d ad.Admin, objs []state.Object, targets []revokeTarget) (string, error) {
	seen := map[ad.GUID]bool{}
	var lines []string
	for _, o := range objs {
		if !adKinds[o.Kind] || o.GUID == (ad.GUID{}) || seen[o.GUID] {
			continue
		}
		seen[o.GUID] = true
		w, err := d.WhenChanged(ctx, o.GUID)
		if errors.Is(err, ad.ErrNotFound) {
			w = "missing"
		} else if err != nil {
			return "", fmt.Errorf("plan: whenChanged of %s %s: %w", o.Kind, o.Name, err)
		}
		lines = append(lines, o.GUID.String()+"="+w)
	}
	for _, t := range targets {
		w := "missing"
		sd, err := d.ReadSD(ctx, t.DN)
		switch {
		case err == nil:
			b, err := sd.Marshal()
			if err != nil {
				return "", err
			}
			sum := sha256.Sum256(b)
			w = hex.EncodeToString(sum[:])
		case !errors.Is(err, ad.ErrNotFound):
			return "", fmt.Errorf("plan: security descriptor of %s: %w", t.DN, err)
		}
		lines = append(lines, "sd:"+dnKey(t.DN)+"="+w)
	}
	sort.Strings(lines)
	sd, err := readDACL(ctx, d, d.DomainDN())
	if err != nil {
		return "", fmt.Errorf("plan: domain head: %w", err)
	}
	b, err := sd.Marshal()
	if err != nil {
		return "", err
	}
	sdSum := sha256.Sum256(b)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n") + "\nsd=" + hex.EncodeToString(sdSum[:])))
	return hex.EncodeToString(sum[:]), nil
}

type differ struct {
	ctx  context.Context
	m    *model
	d    ad.Admin
	reg  Registry
	host Host
	opts Options
	objs []state.Object
	// adminFixed: trustRegistry already planned the admin folder's ACL.
	adminFixed bool
	sids       map[string]string  // lower sAMAccountName → SID, when it exists
	groupDN    map[string]string  // lower group name → DN (planned DN if pending)
	groupGUID  map[string]ad.GUID // lower group name → objectGUID of an existing group
	pending    map[string]bool    // lower DN of objects this plan creates
	changes    []Change
	warnings   []string
	// refused lists service data files that can be neither kept nor, without
	// --reset-ledger, moved aside.
	refused []string
	// expiry holds the mass-expiry counts (Plan.ExpiryWarnings).
	expiry []string
	now    func() time.Time
	// targets are the objects whose DACLs revokes read (revokeTargets).
	targets []revokeTarget
	// staged are the staged-setting lines (Plan.Staged); included the ids
	// of the entries an IncludeStaged plan applies now.
	staged   []string
	included []string
}

func (df *differ) add(c Change) { df.changes = append(df.changes, c) }

func (df *differ) warn(format string, a ...any) {
	df.warnings = append(df.warnings, fmt.Sprintf(format, a...))
}

func (df *differ) registered(kind, name string) *state.Object {
	for i, o := range df.objs {
		if o.Kind == kind && strings.EqualFold(o.Name, name) {
			return &df.objs[i]
		}
	}
	return nil
}

func (df *differ) sid(sam string) (string, error) {
	k := strings.ToLower(sam)
	if s, ok := df.sids[k]; ok {
		return s, nil
	}
	s, err := df.d.SIDOf(df.ctx, sam)
	if err != nil {
		return "", err
	}
	df.sids[k] = s
	return s, nil
}

func (df *differ) run() error {
	// Trust is decided from file metadata alone; apply.db is opened only
	// when it is trusted.
	trust, err := checkRegistry(df.host)
	if err != nil {
		return err
	}
	if trust.trusted {
		df.objs, err = df.reg.Registry()
		switch {
		case errors.Is(err, ErrRegistryUnusable):
			// A trusted file that cannot be recovered or read is set aside,
			// not left to block every plan.
			trust.trusted, trust.reason, trust.dbPresent = false, err.Error(), true
			df.objs = nil
		case err != nil:
			return fmt.Errorf("plan: read registry: %w", err)
		}
	}
	if !trust.trusted {
		if err := df.distrust(trust); err != nil {
			return err
		}
	}
	steps := []func() error{df.kds, df.gmsas, df.paths, df.groups, df.ous, df.psos, df.aces, df.revokes, df.guards, df.eventSource, df.eventChannels, df.logonRights, df.services}
	for _, s := range steps {
		if err := s(); err != nil {
			return err
		}
	}
	if len(df.refused) > 0 {
		return fmt.Errorf("%w: these files exist but fail the trust checks, so they cannot be kept; "+
			"replacing them would discard what they hold:\n  - %s\n"+
			"Fix them by hand and plan again (if a -wal or -shm file is the problem, a clean start and stop of the adhibp service that owns the database checkpoints the -wal into it and removes both; "+
			"a crashed service leaves them behind, and the -wal may hold committed ledger rows, so never delete a -wal by hand), "+
			"or plan and apply with --reset-ledger -m <reason> to move them aside and start new ones",
			ErrLedgerReset, strings.Join(df.refused, "\n  - "))
	}
	return nil
}

// registryTrust is the verdict on admin\apply.db.
type registryTrust struct {
	trusted   bool
	reason    string
	dir       PathInfo
	dbPresent bool // apply.db or any of its side files exists
}

// checkRegistry decides, from metadata only (nothing is opened or parsed),
// whether apply.db can be believed:
//   - admin\ must exist (or neither it nor apply.db), have a trusted owner,
//     exactly the admin-only ACL, a real DACL and no untrusted writer;
//   - apply.db and each existing side file (-wal, -shm, -journal) must have
//     a trusted owner, a real DACL, no explicit entries (only what admin\
//     passes down) and no untrusted writer, inherited entries included.
//
// A reparse point anywhere is an error. Any other failure makes the
// registry untrusted, so the main file and all side files are moved aside
// unread.
func checkRegistry(host Host) (registryTrust, error) {
	root := host.Root()
	dir, db := adminDir(root), applyDBPath(root)
	var t registryTrust
	var err error
	if t.dir, err = host.PathInfo(dir); err != nil {
		return t, fmt.Errorf("plan: %s: %w", dir, err)
	}
	if t.dir.Reparse {
		return t, fmt.Errorf("%w: %s is a reparse point; remove it", ErrUntrustedPath, dir)
	}
	type file struct {
		path string
		info PathInfo
	}
	var files []file
	for _, sfx := range append([]string{""}, sideFiles...) {
		fi, err := host.PathInfo(db + sfx)
		if err != nil {
			return t, fmt.Errorf("plan: %s: %w", db+sfx, err)
		}
		if fi.Reparse {
			return t, fmt.Errorf("%w: %s is a reparse point; remove it", ErrUntrustedPath, db+sfx)
		}
		if fi.Exists {
			files = append(files, file{db + sfx, fi})
			t.dbPresent = true
		}
	}
	if !t.dir.Exists && !t.dbPresent {
		t.trusted = true
		return t, nil
	}
	wantDir, err := host.NormalizeSDDL(adminSDDL)
	if err != nil {
		return t, err
	}
	switch {
	case !t.dir.Exists:
		t.reason = "admin folder missing"
		return t, nil
	case !trustedOwner(t.dir.Owner):
		t.reason = "admin folder owned by " + t.dir.Owner
		return t, nil
	case t.dir.NullDACL:
		t.reason = "admin folder has a NULL DACL"
		return t, nil
	case t.dir.SDDL != wantDir:
		t.reason = "admin folder ACL is not administrators-only"
		return t, nil
	case len(t.dir.Writers) > 0:
		t.reason = "admin folder is writable by " + strings.Join(t.dir.Writers, ", ")
		return t, nil
	}
	for _, f := range files {
		if t.reason, err = fileProblem(host, baseName(f.path), f.info, none, none); err != nil || t.reason != "" {
			return t, err
		}
	}
	t.trusted = true
	return t, nil
}

func none(string) bool { return false }

func baseName(path string) string { return path[strings.LastIndex(path, `\`)+1:] }

// fileProblem is the direct trust check of an existing file, the one
// checkRegistry applies to apply.db: not a reparse point, a trusted owner
// (or one ownerOK accepts), a real DACL, no writer but those writerOK
// accepts (inherited entries included), and no explicit entries: only what
// its folder, whose protected DACL apply sets, passes down. It returns ""
// when the file passes, otherwise why not.
func fileProblem(host Host, name string, info PathInfo, ownerOK, writerOK func(sid string) bool) (string, error) {
	switch {
	case info.Reparse:
		return name + " is a reparse point", nil
	case !trustedOwner(info.Owner) && !ownerOK(info.Owner):
		return name + " owned by " + info.Owner, nil
	case info.NullDACL:
		return name + " has a NULL DACL", nil
	}
	var bad []string
	for _, w := range info.Writers {
		if !writerOK(w) {
			bad = append(bad, w)
		}
	}
	if len(bad) > 0 {
		return name + " is writable by " + strings.Join(bad, ", "), nil
	}
	want, err := host.NormalizeSDDL("O:" + info.Owner + "D:")
	if err != nil {
		return "", err
	}
	if info.SDDL != want {
		return name + " has explicit ACL entries", nil
	}
	return "", nil
}

// distrust ignores apply.db without reading it: the first changes fix
// admin\'s ACL and move apply.db and its side files aside, unparsed.
func (df *differ) distrust(t registryTrust) error {
	root := df.host.Root()
	dir, db := adminDir(root), applyDBPath(root)
	df.warn("%s is not trusted (%s): it is not read, and it is moved aside", db, t.reason)
	if t.dir.Exists {
		if err := checkExisting(dir, t.dir, df.opts.ForceAdopt); err != nil {
			return err
		}
		spec := PathSpec{Path: dir, Init: InitDir, SDDL: adminSDDL, Note: "apply.db: SYSTEM and Administrators only"}
		df.add(Change{Kind: "path", Action: "set-acl", Target: dir, Detail: adminSDDL + " (before apply.db is moved aside)",
			Op: &Op{Type: opPath, Path: &spec, ForceAdopt: !trustedOwner(t.dir.Owner), Adopt: true}})
		df.adminFixed = true
	}
	if t.dbPresent {
		df.moveAside(db, "not trusted as apply's registry, not read")
	}
	return nil
}

// moveAside plans renaming path and any side files to *.preexisting-<ts>.
func (df *differ) moveAside(path, why string) {
	df.add(Change{Kind: "path", Action: "move-aside", Target: path,
		Detail: why + ": renamed to *.preexisting-<timestamp> with any -wal, -shm and -journal",
		Op:     &Op{Type: opMoveAside, Name: path}})
}

// ledgerLoss says what moving a service data file aside discards.
func ledgerLoss(path string) string {
	switch baseName(path) {
	case "audit.db":
		return "the audit ledger: flags, exceptions, offences and the enforcement mode"
	case "state.db":
		return "the sync state"
	case "relay.cursor":
		return "the relay position: events already relayed are sent again or skipped"
	case "smtp.secret":
		return "the SMTP password: alert email stops until it is set again"
	case "drift.json":
		return "the open drift findings; each is raised again as 1400 at the next check"
	}
	return "service data"
}

// AuditResetWarning is the warning a plan that moves audit.db aside carries.
const AuditResetWarning = "this discards flags, exceptions, offences and the enforcement mode"

// ledgerFile decides an existing service data file that apply.db does not
// record as kept: it is kept if problem is empty; otherwise it is moved
// aside with --reset-ledger, and refused without it.
func (df *differ) ledgerFile(path, problem string) {
	if problem == "" {
		return
	}
	if !df.opts.ResetLedger {
		df.refused = append(df.refused, fmt.Sprintf("%s: %s (it holds %s)", path, problem, ledgerLoss(path)))
		return
	}
	if baseName(path) == "audit.db" {
		df.warn("--reset-ledger: %s is moved aside and a new one created with the config's mode (%s): %s", path, df.m.SeedMode, AuditResetWarning)
	} else {
		df.warn("--reset-ledger: %s is moved aside: this discards %s", path, ledgerLoss(path))
	}
	df.add(Change{Kind: "path", Action: "move-aside", Target: path,
		Detail: "--reset-ledger (" + problem + "): renamed to *.preexisting-<timestamp> with any -wal, -shm and -journal",
		Op:     &Op{Type: opMoveAside, Name: path, Ledger: true}})
}

// serviceSID is the SID of the gMSA that writes the files in folder p ("" if
// unknown or none).
func (df *differ) serviceSID(p PathSpec) string {
	switch {
	case p.DBKind == DBState:
		return df.sids[strings.ToLower(df.m.Identities[0].SAM)]
	case p.DBKind == DBAudit:
		return df.sids[strings.ToLower(df.m.Identities[1].SAM)]
	}
	return ""
}

func isSID(sid string) func(string) bool {
	return func(s string) bool { return sid != "" && strings.EqualFold(s, sid) }
}

func (df *differ) kds() error {
	keys, err := df.d.KDSRootKeys(df.ctx)
	if err != nil {
		return fmt.Errorf("plan: read KDS root keys: %w", err)
	}
	if len(keys) == 0 {
		df.add(Change{Kind: "kds-root-key", Action: "create", Target: "forest",
			Detail: "no KDS root key: Add-KdsRootKey -EffectiveImmediately, then wait 10 hours before apply creates gMSAs", NeedsDA: true,
			Op: &Op{Type: opKDS}})
		df.warn("no KDS root key exists: apply stops at the first change until one has been created and is 10 hours old")
		return nil
	}
	now := time.Now()
	var newest time.Time
	for _, k := range keys {
		if now.Sub(k.Created) >= kdsMinAge && !k.UseStart.After(now) {
			return nil
		}
		if k.Created.After(newest) {
			newest = k.Created
		}
	}
	df.warn("the newest KDS root key was created %s, less than 10 hours ago: gMSA passwords may not be retrievable until it is 10 hours old",
		newest.UTC().Format(time.RFC3339))
	return nil
}

func (df *differ) gmsas() error {
	for _, id := range df.m.identities() {
		info, err := df.d.FindGMSA(df.ctx, id.SAM)
		reg := df.registered(KindGMSA, id.SAM)
		if errors.Is(err, ad.ErrNotFound) {
			if reg != nil {
				df.warn("registered gMSA %s (objectGUID %s) no longer exists: it will be created again", id.SAM, reg.GUID)
			}
			for _, r := range id.Retrievers {
				if strings.EqualFold(r, id.SAM) {
					continue
				}
				if _, err := df.sid(r); err != nil {
					return fmt.Errorf("plan: password retriever %s of %s: %w", r, id.SAM, err)
				}
			}
			df.add(Change{Kind: "gmsa", Action: "create", Target: id.SAM, NeedsDA: true,
				Detail: fmt.Sprintf("in %s; dNSHostName %s.%s; AES only; may retrieve its password: %s",
					id.ParentDN, id.Name, id.DNSDomain, strings.Join(id.Retrievers, ", ")),
				Op: &Op{Type: opGMSACreate, Name: id.Name, ParentDN: id.ParentDN, DNSHostName: id.Name + "." + id.DNSDomain, Retrievers: id.Retrievers}})
			continue
		}
		if err != nil {
			return fmt.Errorf("plan: find gMSA %s: %w", id.SAM, err)
		}
		df.sids[strings.ToLower(id.SAM)] = info.SID
		if reg == nil {
			df.adopt(KindGMSA, id.SAM, info.DN, info.GUID, true)
		} else if reg.GUID != info.GUID {
			return fmt.Errorf("plan: gMSA %s has objectGUID %s but the registry holds %s: refusing to guess", id.SAM, info.GUID, reg.GUID)
		}
		want := map[string]string{} // SID → name
		for _, r := range id.Retrievers {
			s, err := df.sid(r)
			if err != nil {
				return fmt.Errorf("plan: password retriever %s of %s: %w", r, id.SAM, err)
			}
			want[s] = r
		}
		st, err := df.d.ReadGMSAStateAdmin(df.ctx, info.GUID)
		if err != nil {
			return fmt.Errorf("plan: read gMSA %s: %w", id.SAM, err)
		}
		exact := info.RetrieversExact && st.RetrieversExact
		if !sameSet(info.Retrievers, keys(want)) || !exact {
			cur := make([]string, 0, len(info.Retrievers))
			for _, s := range info.Retrievers {
				if n, ok := want[s]; ok {
					cur = append(cur, n)
				} else {
					cur = append(cur, s)
				}
			}
			detail := fmt.Sprintf("PrincipalsAllowedToRetrieveManagedPassword %s → %s", list(cur), strings.Join(id.Retrievers, ", "))
			if !exact {
				detail += " (msDS-GroupMSAMembership is not in the form apply writes: it is rewritten in full)"
			}
			df.add(Change{Kind: "gmsa", Action: "update", Target: id.SAM, NeedsDA: true,
				Detail: detail,
				Op:     &Op{Type: opGMSARetrievers, Name: id.Name, DN: info.DN, Retrievers: id.Retrievers}})
		}
		if !st.Enabled {
			df.add(Change{Kind: "gmsa", Action: "enable", Target: id.SAM, NeedsDA: true,
				Detail: "userAccountControl: clear ACCOUNTDISABLE (the service cannot log on while it is disabled)",
				Op:     &Op{Type: opGMSAEnable, Name: id.Name, DN: info.DN}})
		}
		if len(st.SPNs) > 0 {
			spns := slices.Clone(st.SPNs)
			slices.Sort(spns)
			df.add(Change{Kind: "spn", Action: "clear", Target: id.SAM, NeedsDA: true,
				Detail: "remove servicePrincipalName " + strings.Join(spns, ", ") + " (adhibp's gMSAs need none)",
				Op:     &Op{Type: opClearSPN, Name: id.Name, DN: info.DN}})
		}
	}
	return nil
}

func list(s []string) string {
	if len(s) == 0 {
		return "(none)"
	}
	return strings.Join(s, ", ")
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	for i := range x {
		x[i] = strings.ToUpper(x[i])
	}
	for i := range y {
		y[i] = strings.ToUpper(y[i])
	}
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

// adopt records an existing, unregistered object.
func (df *differ) adopt(kind, name, dn string, g ad.GUID, warn bool) {
	if warn {
		df.warn("%s %s exists but is not in the registry: apply adopts it; check its owner, ACL and members first", kind, name)
	}
	df.add(Change{Kind: kind, Action: "adopt", Target: name, Detail: fmt.Sprintf("%s (objectGUID %s)", dn, g),
		Op: &Op{Type: opAdopt, Kind: kind, Name: name, DN: dn, GUID: g.String()}})
}

func (df *differ) groups() error {
	for _, name := range df.m.Groups {
		if err := df.group(name, true); err != nil {
			return err
		}
	}
	for _, name := range df.m.ScopeOnly {
		if err := df.group(name, false); err != nil {
			return err
		}
	}
	rot, ok := df.groupGUID[strings.ToLower(df.m.Rotate.Group)]
	for _, sh := range df.m.Shadow {
		if g, has := df.groupGUID[strings.ToLower(sh)]; ok && has && g == rot {
			return fmt.Errorf("plan: shadow group %s and rotate group %s are the same object (objectGUID %s)", sh, df.m.Rotate.Group, g)
		}
	}
	return nil
}

// group finds a group by its domain-unique sAMAccountName, never from a
// registry. Where apply.db holds a GUID for the name, it must be the same
// object: a mismatch is an error.
func (df *differ) group(name string, create bool) error {
	reg := df.registered(KindGroup, name)
	dn, err := df.d.FindGroup(df.ctx, name)
	switch {
	case err == nil:
		g, err := df.d.GUIDOf(df.ctx, dn)
		if err != nil {
			return fmt.Errorf("plan: group %s: %w", name, err)
		}
		if reg != nil && reg.GUID != g {
			return fmt.Errorf("plan: group %s is objectGUID %s but apply.db recorded %s: the name now belongs to another object; resolve by hand", name, g, reg.GUID)
		}
		if err := df.checkGrantable(name, dn); err != nil {
			return err
		}
		if reg == nil {
			df.adopt(KindGroup, name, dn, g, true)
		}
		if create {
			a, err := df.d.ReadGroupAttrs(df.ctx, g)
			if err != nil {
				return fmt.Errorf("plan: read group %s: %w", name, err)
			}
			if a.GroupType != ad.GroupTypeGlobalSecurity {
				df.warn("group %s is not a global security group (PSOs apply only to global security groups)", name)
			}
		}
		df.groupDN[strings.ToLower(name)] = dn
		df.groupGUID[strings.ToLower(name)] = g
		return nil
	case errors.Is(err, ad.ErrAmbiguous):
		return fmt.Errorf("plan: group %s: %w", name, err)
	case !errors.Is(err, ad.ErrNotFound):
		return fmt.Errorf("plan: find group %s: %w", name, err)
	}
	if reg != nil {
		if old, err := df.d.ResolveGUID(df.ctx, reg.GUID); err == nil {
			if df.opts.desired {
				// Renamed: the registry object is the one drift compares.
				df.groupDN[strings.ToLower(name)] = old
				df.groupGUID[strings.ToLower(name)] = reg.GUID
				return nil
			}
			return fmt.Errorf("plan: group %s (objectGUID %s) is now %s: update the config to its new name", name, reg.GUID, old)
		}
		df.warn("group %s (objectGUID %s, recorded in apply.db) no longer exists: it will be created again", name, reg.GUID)
	}
	if !create {
		return fmt.Errorf("plan: audit scope group %s does not exist (only shadow, baseline and rotate groups are created)", name)
	}
	parent := groupContainer + "," + df.m.DomainDN
	dn = "CN=" + escapeRDN(name) + "," + parent
	df.groupDN[strings.ToLower(name)] = dn
	df.pending[strings.ToLower(dn)] = true
	df.add(Change{Kind: "group", Action: "create", Target: name, NeedsDA: true,
		Detail: "global security group " + dn, Op: &Op{Type: opGroupCreate, Name: name, ParentDN: parent, DN: dn}})
	return nil
}

// checkGrantable refuses to hand member write on a privileged group: a
// shadow group (sync writes member) or the rotate group (audit writes
// member) must never be one AdminSDHolder protects or a built-in admin
// group.
func (df *differ) checkGrantable(name, dn string) error {
	gets := strings.EqualFold(name, df.m.Rotate.Group)
	for _, s := range df.m.Shadow {
		gets = gets || strings.EqualFold(s, name)
	}
	if !gets {
		return nil
	}
	info, err := df.d.ReadGroup(df.ctx, dn)
	if err != nil {
		return fmt.Errorf("plan: read group %s: %w", name, err)
	}
	if info.AdminCount || ad.IsPrivilegedSID(info.SID) {
		return fmt.Errorf("plan: group %s (%s) is privileged (adminCount=1 or a built-in admin group): refusing to grant member write on it", name, info.SID)
	}
	// DnsAdmins has no well-known RID; it is found by name.
	dns, err := df.d.FindGroup(df.ctx, "DnsAdmins")
	switch {
	case errors.Is(err, ad.ErrNotFound):
	case err != nil:
		return fmt.Errorf("plan: cannot rule out DnsAdmins for group %s: %w", name, err)
	case strings.EqualFold(strings.Join(splitDN(dns), ","), strings.Join(splitDN(dn), ",")):
		return fmt.Errorf("plan: group %s is DnsAdmins: refusing to grant member write on it", name)
	}
	return nil
}

func escapeRDN(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `,`, `\,`, `+`, `\+`, `"`, `\"`, `<`, `\<`, `>`, `\>`, `;`, `\;`, `=`, `\=`)
	s = r.Replace(s)
	if strings.HasPrefix(s, " ") || strings.HasPrefix(s, "#") {
		s = `\` + s
	}
	return s
}

func (df *differ) ous() error {
	for _, ou := range df.m.IncludeOUs {
		g, err := df.d.GUIDOf(df.ctx, ou)
		if errors.Is(err, ad.ErrNotFound) {
			return fmt.Errorf("plan: include OU %s does not exist", ou)
		}
		if err != nil {
			return fmt.Errorf("plan: OU %s: %w", ou, err)
		}
		reg := df.registered(KindOU, ou)
		if reg != nil && reg.GUID == g {
			continue
		}
		if reg != nil {
			df.warn("OU %s now has objectGUID %s, but the registry holds %s (deleted and recreated?): the sync refuses it until it is registered again",
				ou, g, reg.GUID)
		}
		df.add(Change{Kind: "ou", Action: "register", Target: ou, Detail: fmt.Sprintf("record objectGUID %s (no directory change)", g),
			Op: &Op{Type: opRegister, Kind: KindOU, Name: ou, DN: ou, GUID: g.String()}})
	}
	return nil
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(strings.Join(splitDN(x), ","), strings.Join(splitDN(s), ",")) {
			return true
		}
	}
	return false
}

func (df *differ) psos() error {
	all, err := df.d.ListPSOs(df.ctx)
	if err != nil {
		return fmt.Errorf("plan: list PSOs: %w", err)
	}
	b, r := df.m.Baseline.Precedence, df.m.Rotate.Precedence
	if b == r {
		return fmt.Errorf("%w: baseline and rotate both have precedence %d", ErrPrecedenceTie, b)
	}
	if r > b {
		return fmt.Errorf("%w: rotate precedence %d must be lower (stronger) than baseline %d, or flagged users keep the baseline policy", ErrPrecedenceTie, r, b)
	}
	chosen := map[ad.GUID]bool{}
	for _, role := range []struct {
		name string
		p    config.PSO
	}{{"baseline", df.m.Baseline}, {"rotate", df.m.Rotate}} {
		g, err := df.pso(role.name, role.p, all)
		if err != nil {
			return err
		}
		// A staged max age is not applied yet: count against what is.
		p := role.p
		p.MaxAge = config.Duration(df.m.psoTargets[len(df.m.psoTargets)-1].Want.MaxAge)
		var cur *ad.PSOInfo
		for i := range all {
			if g != (ad.GUID{}) && all[i].GUID == g {
				cur = &all[i]
			}
		}
		df.countExpiry(role.name, p, cur)
		if g != (ad.GUID{}) {
			if chosen[g] {
				return fmt.Errorf("%w: one PSO (objectGUID %s) serves both baseline and rotate; they must be separate PSOs", ErrPrecedenceTie, g)
			}
			chosen[g] = true
		}
	}
	for _, p := range all {
		if chosen[p.GUID] {
			continue
		}
		if p.Settings.Precedence == b || p.Settings.Precedence == r {
			return fmt.Errorf("%w: PSO %s already has precedence %d; PSO ties are broken by objectGUID, so choose a unique precedence",
				ErrPrecedenceTie, p.Name, p.Settings.Precedence)
		}
	}
	return nil
}

// countExpiry warns how many passwords expire at once when the role's PSO
// takes effect with the config's max age (AD expires a password whose
// pwdLastSet is older than the max age that now applies to it). It only
// reads, and a failed read is a warning too: it never blocks the plan.
//   - Current members of the group (in chain) are counted when the PSO is
//     new or its max age is being lowered (an adopted v1 rotate PSO dropping
//     to grace_days).
//   - For the baseline, the users its shadow rules would add who are not
//     members yet are counted: the sync adds them all in its first non-dry
//     run.
//
// pwdLastSet 0 (must change already) and never-expiring passwords are not
// counted.
func (df *differ) countExpiry(role string, p config.PSO, cur *ad.PSOInfo) {
	maxAge := p.MaxAge.Std()
	if maxAge <= 0 {
		return
	}
	cutoff := df.now().Add(-maxAge)
	stale := func(u ad.User) bool {
		return !u.PwdNeverExpires && u.PwdLastSet > 0 && !fileTime(u.PwdLastSet).After(cutoff)
	}
	members := map[ad.GUID]bool{}
	if dn := df.groupDN[strings.ToLower(p.Group)]; dn != "" && !df.pending[strings.ToLower(dn)] {
		users, err := df.d.InChainUsers(df.ctx, dn)
		if err != nil {
			df.expiry = append(df.expiry, fmt.Sprintf("could not count the passwords the %s PSO would expire at once (members of %s): %v", role, p.Group, err))
			return
		}
		// A password already past the current max age expired before
		// apply; only those between the two limits expire because of it.
		var oldAge time.Duration
		if cur != nil {
			oldAge = cur.Settings.MaxAge
		}
		oldCutoff := df.now().Add(-oldAge)
		expired := func(u ad.User) bool {
			return oldAge > 0 && !u.PwdNeverExpires && u.PwdLastSet > 0 && !fileTime(u.PwdLastSet).After(oldCutoff)
		}
		n, already := 0, 0
		for _, u := range users {
			members[u.GUID] = true
			switch {
			case expired(u):
				already++
			case stale(u):
				n++
			}
		}
		if lowered := oldAge == 0 || oldAge > maxAge; lowered && n > 0 {
			msg := fmt.Sprintf("%d passwords of current members of %s will expire at once when apply sets the %s PSO's maximum password age to %s (their pwdLastSet is older than that)",
				n, p.Group, role, fmtDur(maxAge, "never"))
			if already > 0 {
				msg += fmt.Sprintf("; %d more had already expired under the current maximum age (%s)", already, fmtDur(oldAge, "never"))
			}
			df.expiry = append(df.expiry, msg)
		}
	}
	if role != "baseline" {
		return
	}
	users, err := syncer.WouldBeMembersOf(df.ctx, df.d, df.m.dom, []string{p.Group})
	if err != nil {
		df.expiry = append(df.expiry, fmt.Sprintf("could not count the passwords the baseline PSO would expire at once (shadow rules of %s): %v", p.Group, err))
		return
	}
	n := 0
	for _, u := range users {
		if !members[u.GUID] && stale(u) {
			n++
		}
	}
	if n > 0 {
		df.expiry = append(df.expiry, fmt.Sprintf("%d passwords will expire at once when the sync first writes the baseline group: in-scope users not yet in %s whose pwdLastSet is older than baseline.max_age (%s)",
			n, p.Group, fmtDur(maxAge, "never")))
	}
}

// fileTime converts a FILETIME (100 ns ticks since 1601) to a time.
func fileTime(ft int64) time.Time {
	return time.Unix(0, (ft-116444736000000000)*100)
}

// pso plans one PSO and returns the GUID of the existing PSO it manages
// (zero when it will be created).
func (df *differ) pso(role string, p config.PSO, all []ad.PSOInfo) (ad.GUID, error) {
	groupDN := df.groupDN[strings.ToLower(p.Group)]
	want := psoSettings(p)
	byGUID := map[ad.GUID]*ad.PSOInfo{}
	for i := range all {
		byGUID[all[i].GUID] = &all[i]
	}
	var cands []*ad.PSOInfo
	for _, o := range df.objs {
		if o.Kind != KindPSO {
			continue
		}
		info := byGUID[o.GUID]
		if info == nil {
			df.warn("registered PSO %s (objectGUID %s) no longer exists", o.Name, o.GUID)
			continue
		}
		if containsFold(info.AppliesTo, groupDN) || strings.EqualFold(info.Name, p.Group) {
			cands = append(cands, info)
		}
	}
	if len(cands) > 1 {
		names := make([]string, len(cands))
		for i, c := range cands {
			names[i] = c.Name
		}
		return ad.GUID{}, fmt.Errorf("plan: %d registered PSOs apply to the %s group %s (%s): resolve by hand", len(cands), role, p.Group, strings.Join(names, ", "))
	}
	var pick *ad.PSOInfo
	if len(cands) == 1 {
		pick = cands[0]
	} else {
		for i := range all {
			if strings.EqualFold(all[i].Name, p.Group) {
				pick = &all[i]
				break
			}
		}
		if pick == nil && groupDN != "" {
			// A PSO already applied to the group (a v1 install names its
			// PSOs freely) is the role's PSO: adopt it rather than create a
			// second one beside it. More than one is for the operator.
			var applied []*ad.PSOInfo
			for i := range all {
				if containsFold(all[i].AppliesTo, groupDN) {
					applied = append(applied, &all[i])
				}
			}
			if len(applied) > 1 {
				names := make([]string, len(applied))
				for i, a := range applied {
					names[i] = a.Name
				}
				return ad.GUID{}, fmt.Errorf("plan: %d PSOs apply to the %s group %s (%s): remove all but one, or register the one to keep", len(applied), role, p.Group, strings.Join(names, ", "))
			}
			if len(applied) == 1 {
				pick = applied[0]
			}
		}
		if pick != nil {
			df.adopt(KindPSO, pick.Name, pick.DN, pick.GUID, true)
		}
	}
	if pick == nil {
		df.warnOrphanStaged(role, ad.GUID{})
		dn := "CN=" + escapeRDN(p.Group) + "," + ad.PSOContainer(df.m.DomainDN)
		df.pending[strings.ToLower(dn)] = true
		df.m.psoTargets = append(df.m.psoTargets, psoTarget{Name: p.Group, DN: dn, Want: want})
		df.add(Change{Kind: "pso", Action: "create", Target: p.Group, NeedsDA: true,
			Detail: describePSO(want) + "; applies to " + p.Group,
			Op:     &Op{Type: opPSOCreate, Name: p.Group, ParentDN: ad.PSOContainer(df.m.DomainDN), PSO: &want, GroupDN: groupDN}})
		return ad.GUID{}, nil
	}
	df.warnOrphanStaged(role, pick.GUID)
	var rows []drift.StagedWant
	want, rows = df.stagedSettings(role, pick, want)
	df.m.psoTargets = append(df.m.psoTargets, psoTarget{Name: pick.Name, DN: pick.DN, Want: want, Staged: rows})
	if diffs := psoDiff(pick.Settings, want); len(diffs) > 0 {
		df.add(Change{Kind: "pso", Action: "update", Target: pick.Name, NeedsDA: true, Detail: strings.Join(diffs, "; "),
			Op: &Op{Type: opPSOUpdate, Name: pick.Name, DN: pick.DN, PSO: &want}})
	}
	if !containsFold(pick.AppliesTo, groupDN) {
		df.add(Change{Kind: "pso", Action: "link", Target: pick.Name, NeedsDA: true, Detail: "msDS-PSOAppliesTo += " + groupDN,
			Op: &Op{Type: opPSOLink, Name: pick.Name, DN: pick.DN, GroupDN: groupDN}})
	}
	for _, a := range pick.AppliesTo {
		if !strings.EqualFold(a, groupDN) {
			df.warn("PSO %s also applies to %s", pick.Name, a)
		}
	}
	return pick.GUID, nil
}

// stagedSettings applies the staged entries (Options.Staged) for role's
// PSO pick to yaml, the config's settings, and returns what plan wants and
// the staged settings as drift rows. An entry for another PSO (its
// objectGUID differs) is left to adhibp-pso, which refuses it.
//   - Not yet due: the setting is not desired yet; the entry's expected
//     value is wanted.
//   - Due (its result not imported yet): a live value equal to the
//     expected or the staged value is wanted as it is, so plan neither
//     applies the change early nor reverts it; any other is planned
//     against the config.
//   - IncludeStaged: the config is wanted as written and the entry is
//     recorded as included (Plan.IncludedStaged).
//
// A config value that differs from the staged one is a warning, never a
// change.
func (df *differ) stagedSettings(role string, pick *ad.PSOInfo, yaml ad.PSOSettings) (ad.PSOSettings, []drift.StagedWant) {
	guid := hex.EncodeToString(pick.GUID[:])
	now := df.now()
	want := yaml
	var rows []drift.StagedWant
	var pending []stage.Entry
	for _, e := range df.opts.Staged {
		for _, c := range e.PSOs {
			if c.Role != role || !strings.EqualFold(c.GUID, guid) {
				continue
			}
			due := !e.Due.After(now)
			if !due && !df.opts.IncludeStaged {
				pending = append(pending, stage.Entry{ID: e.ID, PSOs: []stage.PSOChange{c}})
			}
			if df.opts.IncludeStaged && !slices.Contains(df.included, e.ID) {
				df.included = append(df.included, e.ID)
			}
			for _, attr := range c.Attrs {
				f := stage.Field(attr)
				line := fmt.Sprintf("staged  pso %s  %s %s → %s", pick.Name, f, drift.FormatPSOValue(f, c.Expected), drift.FormatPSOValue(f, c.New))
				switch {
				case df.opts.IncludeStaged:
					df.staged = append(df.staged, fmt.Sprintf("%s included in this apply (%s)", line, e.ID))
					continue
				case due:
					df.staged = append(df.staged, fmt.Sprintf("%s (%s) due, awaiting adhibp-pso", line, e.ID))
					if stage.SameValue(attr, pick.Settings, c.Expected) || stage.SameValue(attr, pick.Settings, c.New) {
						want = withAttr(role, attr, want, pick.Settings)
					}
				default:
					df.staged = append(df.staged, fmt.Sprintf("%s for %s (%s)", line, e.Due.Local().Format("2006-01-02 15:04 MST"), e.ID))
				}
				if !stage.SameValue(attr, c.New, yaml) {
					df.warn("staged change %s sets %s to %s, the config now says %s: cancel and re-stage to change it",
						e.ID, f, drift.FormatPSOValue(f, c.New), drift.FormatPSOValue(f, yaml))
				}
				rows = append(rows, drift.StagedWant{Attr: f, Value: drift.FormatPSOValue(f, c.New), Due: e.Due, ID: e.ID})
			}
		}
	}
	return stage.Effective(role, want, pending), rows
}

// warnOrphanStaged warns about each staged entry for role made for another
// PSO than the role's live one (live; zero when plan creates it): the PSO
// was deleted and recreated, so plan ignores the entry and adhibp-pso
// will refuse it.
func (df *differ) warnOrphanStaged(role string, live ad.GUID) {
	want := hex.EncodeToString(live[:])
	for _, e := range df.opts.Staged {
		for _, c := range e.PSOs {
			if c.Role != role || (live != (ad.GUID{}) && strings.EqualFold(c.GUID, want)) {
				continue
			}
			old := c.GUID
			if b, err := hex.DecodeString(c.GUID); err == nil && len(b) == len(ad.GUID{}) {
				old = ad.GUID(b).String()
			}
			df.warn("staged change %s was staged for PSO %s (objectGUID %s), which no longer exists: it is ignored here and adhibp-pso will refuse it as drifted; cancel it (adhibp stage cancel %s) and re-stage",
				e.ID, c.Name, old, e.ID)
		}
	}
}

// withAttr returns s with the stageable attribute attr taken from src.
func withAttr(role, attr string, s, src ad.PSOSettings) ad.PSOSettings {
	return stage.Effective(role, s, []stage.Entry{{PSOs: []stage.PSOChange{{Role: role, Attrs: []string{attr}, Expected: src}}}})
}

// fmtDur renders a duration for display; drift uses the same formatter so
// plan and drift never disagree.
func fmtDur(d time.Duration, zero string) string { return drift.FormatDuration(d, zero) }

func describePSO(s ad.PSOSettings) string {
	v := func(f string) string { return drift.FormatPSOValue(f, s) }
	return fmt.Sprintf("precedence %s, min length %s, complexity %s, history %s, max age %s, min age %s, lockout %s / %s / %s, reversible false",
		v("precedence"), v("min_length"), v("complexity"), v("history"), v("max_age"), v("min_age"),
		v("lockout.threshold"), v("lockout.duration"), v("lockout.window"))
}

func psoDiff(cur, want ad.PSOSettings) []string {
	var out []string
	num := func(attr string, a, b int) {
		if a != b {
			out = append(out, fmt.Sprintf("%s %d → %d", attr, a, b))
		}
	}
	flag := func(attr string, a, b bool) {
		if a != b {
			out = append(out, fmt.Sprintf("%s %t → %t", attr, a, b))
		}
	}
	dur := func(attr, field string, a, b time.Duration) {
		if a != b {
			out = append(out, fmt.Sprintf("%s %s → %s", attr, drift.FormatPSOValue(field, cur), drift.FormatPSOValue(field, want)))
		}
	}
	num("msDS-PasswordSettingsPrecedence", cur.Precedence, want.Precedence)
	num("msDS-MinimumPasswordLength", cur.MinLength, want.MinLength)
	flag("msDS-PasswordComplexityEnabled", cur.Complexity, want.Complexity)
	flag("msDS-PasswordReversibleEncryptionEnabled", cur.Reversible, want.Reversible)
	num("msDS-PasswordHistoryLength", cur.History, want.History)
	dur("msDS-MaximumPasswordAge", "max_age", cur.MaxAge, want.MaxAge)
	dur("msDS-MinimumPasswordAge", "min_age", cur.MinAge, want.MinAge)
	num("msDS-LockoutThreshold", cur.LockoutThreshold, want.LockoutThreshold)
	dur("msDS-LockoutDuration", "lockout.duration", cur.LockoutDuration, want.LockoutDuration)
	dur("msDS-LockoutObservationWindow", "lockout.window", cur.LockoutWindow, want.LockoutWindow)
	return out
}

func (df *differ) aces() error {
	for _, a := range WantedACEs(df.m) {
		sid := df.sids[strings.ToLower(a.Trustee)]
		if sid != "" && !df.pending[strings.ToLower(a.TargetDN)] {
			sd, err := readDACL(df.ctx, df.d, a.TargetDN)
			if err != nil {
				return fmt.Errorf("plan: read ACL of %s: %w", a.TargetDN, err)
			}
			if hasExact(sd, a.ace(sid)) {
				continue
			}
		}
		shown := sid
		if shown == "" {
			shown = "<" + a.Trustee + ">"
		}
		spec := a
		// The domain head and the Password Settings Container (under
		// CN=System) need Domain Admins.
		da := a.TargetDN == df.m.DomainDN || a.Right == rightListPSOContainer
		df.add(Change{Kind: "ace", Action: "grant", Target: a.TargetName, NeedsDA: da,
			Detail: fmt.Sprintf("%s to %s %s", a.Right, a.Trustee, a.ace(shown).SDDL()), Op: &Op{Type: opACE, ACE: &spec}})
	}
	return nil
}

// hasExact reports whether sd holds want exactly as an explicit ACE. An
// inherited copy does not count (drift requires the explicit grant on each
// target), nor does a broader ACE: it is revoked, and want granted in its
// place, so the DACL ends as the config says (and as drift compares it).
func hasExact(sd *ad.SecurityDescriptor, want ad.ACE) bool {
	if sd.DACL == nil {
		return false
	}
	for _, a := range sd.DACL.ACEs {
		if a.Raw == nil && a.Flags&ad.AceInherited == 0 {
			if a.Equal(want) {
				return true
			}
		}
	}
	return false
}

func (df *differ) eventSource() error {
	ok, err := df.host.EventSource(EventSourceName)
	if err != nil {
		return fmt.Errorf("plan: event source: %w", err)
	}
	if !ok {
		df.add(Change{Kind: "eventlog", Action: "create", Target: "Application/" + EventSourceName,
			Detail: "register the Event Log source", Op: &Op{Type: opEventSource, Name: EventSourceName}})
	}
	return nil
}

// eventChannels plans the two dedicated Event Log channels.
func (df *differ) eventChannels() error {
	for _, log := range []string{outputs.LogOperational, outputs.LogAdmin} {
		ok, err := df.host.EventChannel(log)
		if err != nil {
			return fmt.Errorf("plan: event channel %s: %w", log, err)
		}
		if !ok {
			df.add(Change{Kind: "eventlog", Action: "create", Target: log,
				Detail: "register the Event Log " + log + " with source " + outputs.SourceOf(log), Op: &Op{Type: opEventChannel, Name: log}})
		}
	}
	return nil
}

// resolveSDDL replaces {sync}, {audit} and {pso}; ok is false if a gMSA has
// no SID yet (or, for {pso}, staging is off).
func (df *differ) resolveSDDL(t string) (string, bool) {
	return substituteSIDs(t, df.sids[strings.ToLower(df.m.Identities[0].SAM)], df.sids[strings.ToLower(df.m.Identities[1].SAM)], df.psoSID())
}

// psoSID is the PSO gMSA's SID, "" if staging is off or it does not exist.
func (df *differ) psoSID() string {
	if df.m.PSO == nil {
		return ""
	}
	return df.sids[strings.ToLower(df.m.PSO.SAM)]
}

func substituteSIDs(t, syncSID, auditSID, psoSID string) (string, bool) {
	if (strings.Contains(t, "{sync}") && syncSID == "") || (strings.Contains(t, "{audit}") && auditSID == "") ||
		(strings.Contains(t, "{pso}") && psoSID == "") {
		return "", false
	}
	return strings.NewReplacer("{sync}", syncSID, "{audit}", auditSID, "{pso}", psoSID).Replace(t), true
}

// displaySDDL shows a template with account names in place of the tokens.
func (df *differ) displaySDDL(t string) string {
	return strings.NewReplacer("{sync}", "<"+df.m.Identities[0].SAM+">", "{audit}", "<"+df.m.Identities[1].SAM+">", "{pso}", "<"+df.m.psoSAM()+">").Replace(t)
}

var initText = map[Init]string{InitDir: "folder", InitRandom32: "32 random bytes", InitNone: "file", InitText: "file"}

// paths plans every managed folder and file. A missing path is created
// with its descriptor in one step. An existing one must not be a reparse
// point, and must be owned by SYSTEM, Administrators or TrustedInstaller
// unless --force-adopt. A path apply.db does not record as apply's is
// adopted: names.key is regenerated, and the service data files in the
// folder (relay.cursor, smtp.secret; databases in database) are kept if
// they pass the direct trust checks, otherwise moved aside only with
// --reset-ledger. Each folder's ACL is planned before anything inside it
// is moved.
func (df *differ) paths() error {
	for _, p := range df.m.Paths {
		if p.Path == adminDir(df.host.Root()) && df.adminFixed {
			continue
		}
		info, err := df.host.PathInfo(p.Path)
		if err != nil {
			return fmt.Errorf("plan: %s: %w", p.Path, err)
		}
		spec := p
		detail := df.displaySDDL(p.SDDL) + " (" + p.Note + ")"
		adopt := false
		if !info.Exists {
			if p.Init == InitNone {
				if strings.HasSuffix(p.Path, `\adhibp.yaml`) {
					df.warn("%s does not exist: the services read their config there", p.Path)
				}
				continue
			}
			df.add(Change{Kind: "path", Action: "create", Target: p.Path, Detail: initText[p.Init] + " created with its ACL; " + detail,
				Op: &Op{Type: opPath, Path: &spec}})
		} else {
			if err := checkExisting(p.Path, info, df.opts.ForceAdopt); err != nil {
				return err
			}
			untrusted := !trustedOwner(info.Owner)
			adopt = df.registered(KindPath, p.Path) == nil
			regenerate := p.Init == InitRandom32 && (adopt || untrusted)
			same := false
			if want, ok := df.resolveSDDL(p.SDDL); ok {
				norm, err := df.host.NormalizeSDDL(want)
				if err != nil {
					return fmt.Errorf("plan: SDDL for %s: %w", p.Path, err)
				}
				same = norm == info.SDDL
			}
			if !same || adopt || untrusted || regenerate {
				action := "set-acl"
				switch {
				case regenerate:
					action = "regenerate"
					detail = "new random contents; " + detail
				case adopt:
					action = "adopt"
				}
				if untrusted {
					detail = "FORCED: owned by " + info.Owner + "; " + detail
					df.warn("%s is owned by %s and is adopted only because of --force-adopt", p.Path, info.Owner)
				}
				df.add(Change{Kind: "path", Action: action, Target: p.Path, Detail: detail,
					Op: &Op{Type: opPath, Path: &spec, Regenerate: regenerate, ForceAdopt: untrusted, Adopt: adopt}})
			}
			if adopt {
				// The service writes these files under its own gMSA, so that
				// owner is accepted; anything else must pass as apply.db does.
				svc := df.serviceSID(p)
				for _, c := range p.Contents {
					f := p.Path + `\` + c
					fi, err := df.host.PathInfo(f)
					if err != nil {
						return fmt.Errorf("plan: %s: %w", f, err)
					}
					if !fi.Exists {
						continue
					}
					problem := "its folder is owned by " + info.Owner
					if !untrusted {
						if problem, err = fileProblem(df.host, c, fi, isSID(svc), isSID(svc)); err != nil {
							return err
						}
					}
					df.ledgerFile(f, problem)
				}
			}
		}
		if p.DB != "" {
			if err := df.database(p, info.Exists && !trustedOwner(info.Owner)); err != nil {
				return err
			}
		}
	}
	return nil
}

// database plans one service database. A file apply.db records (as
// created by apply, or adopted by a plan that found it trusted) is kept
// while its owner is trusted. A file it does not record (apply.db lost,
// distrusted or never written) is adopted and kept if it and its side
// files pass the direct trust checks (fileProblem; side files must have a
// trusted owner, as checkInit requires of SQLite's own). Otherwise it can
// be replaced only with --reset-ledger, which moves it aside; side files
// with no database hold no ledger and are moved aside without it.
func (df *differ) database(p PathSpec, folderForced bool) error {
	db := p.Path + `\` + p.DB
	info, err := df.host.PathInfo(db)
	if err != nil {
		return fmt.Errorf("plan: %s: %w", db, err)
	}
	if info.Exists && info.Reparse {
		return fmt.Errorf("%w: %s is a reparse point; remove it", ErrUntrustedPath, db)
	}
	reg := df.registered(KindPath, db)
	if info.Exists && reg != nil && trustedOwner(info.Owner) {
		return nil
	}
	sidesPresent := false
	var problem string
	if info.Exists {
		switch {
		case folderForced:
			problem = "its folder has an untrusted owner"
		case reg != nil:
			problem = p.DB + " owned by " + info.Owner + ", not an administrator"
		default:
			svc := isSID(df.serviceSID(p))
			if problem, err = fileProblem(df.host, p.DB, info, none, svc); err != nil {
				return err
			}
		}
	}
	for _, sfx := range sideFiles {
		fi, err := df.host.PathInfo(db + sfx)
		if err != nil {
			return fmt.Errorf("plan: %s: %w", db+sfx, err)
		}
		if !fi.Exists {
			continue
		}
		sidesPresent = true
		if info.Exists && problem == "" {
			if problem, err = fileProblem(df.host, p.DB+sfx, fi, none, isSID(df.serviceSID(p))); err != nil {
				return err
			}
		}
	}
	if info.Exists {
		if problem == "" {
			df.add(Change{Kind: "path", Action: "adopt", Target: db,
				Detail: "kept: not recorded in apply.db, but it and its side files pass the trust checks (trusted owner, inherited ACL only, no reparse point); it keeps its own contents and mode",
				Op:     &Op{Type: opAdoptFile, Name: db}})
			return nil
		}
		df.ledgerFile(db, problem)
		if !df.opts.ResetLedger {
			return nil
		}
	} else if sidesPresent {
		df.moveAside(db, "side files without the database")
	}
	spec := p
	detail := "empty " + string(p.DBKind) + " database, created by apply and recorded in apply.db"
	op := &Op{Type: opInitDB, Name: db, Path: &spec}
	if p.DBKind == DBAudit {
		// The config's mode seeds a new ledger only; an existing one keeps
		// its own mode (adhibp enforce changes it).
		op.Mode = df.m.SeedMode
		detail += "; enforcement mode seeded from the config: " + op.Mode
	}
	df.add(Change{Kind: "path", Action: "create", Target: db, Detail: detail, Op: op})
	return nil
}

func (df *differ) logonRights() error {
	for _, id := range df.m.identities() {
		if sid := df.sids[strings.ToLower(id.SAM)]; sid != "" {
			ok, err := df.host.HasLogonRight(sid)
			if err != nil {
				return fmt.Errorf("plan: user rights of %s: %w", id.SAM, err)
			}
			if ok {
				continue
			}
		}
		df.add(Change{Kind: "logon-right", Action: "grant", Target: id.SAM, Detail: "Log on as a service (SeServiceLogonRight), local policy",
			Op: &Op{Type: opLogonRight, Account: id.SAM}})
	}
	gpo, err := df.host.LogonRightFromGPO()
	if err != nil {
		df.warn("could not tell whether a GPO defines Log on as a service: %v", err)
	} else if gpo {
		var sams []string
		for _, id := range df.m.identities() {
			sams = append(sams, id.SAM)
		}
		last := len(sams) - 1
		df.warn("a GPO defines Log on as a service on this host and replaces local grants at the next refresh: add %s and %s to that GPO",
			strings.Join(sams[:last], ", "), sams[last])
	}
	return nil
}

func (df *differ) services() error {
	for _, s := range df.m.Services {
		cur, exists, err := df.host.Service(s.Name)
		if err != nil {
			return fmt.Errorf("plan: service %s: %w", s.Name, err)
		}
		spec := s
		if !exists {
			df.add(Change{Kind: "service", Action: "create", Target: s.Name, Detail: df.describeService(s), Op: &Op{Type: opService, Service: &spec}})
			continue
		}
		var diffs []string
		cmp := func(field, a, b string) {
			if a != b {
				diffs = append(diffs, fmt.Sprintf("%s %s → %s", field, a, b))
			}
		}
		cmp("command", cur.Command, s.Command)
		cmp("account", cur.Account, s.Account)
		cmp("start", string(cur.StartType), string(s.StartType))
		cmp("display name", cur.DisplayName, s.DisplayName)
		cmp("description", cur.Description, s.Description)
		cmp("recovery", fmtRecovery(cur.Recovery, cur.ResetPeriod), fmtRecovery(s.Recovery, s.ResetPeriod))
		if s.SDDL != "" {
			want, ok := df.resolveSDDL(s.SDDL)
			norm := ""
			if ok {
				if norm, err = df.host.NormalizeSDDL(want); err != nil {
					return fmt.Errorf("plan: SDDL for %s: %w", s.Name, err)
				}
			}
			if !ok || norm != cur.SDDL {
				diffs = append(diffs, "sddl → "+df.displaySDDL(s.SDDL))
			}
		}
		if len(diffs) > 0 {
			df.add(Change{Kind: "service", Action: "update", Target: s.Name, Detail: strings.Join(diffs, "; "), Op: &Op{Type: opService, Service: &spec}})
		}
	}
	if df.m.PSO == nil {
		// Staging was turned off (or identities.pso removed): plan revokes
		// the PSO gMSA's ACEs, but removing a service is left to the
		// administrator, as uninstall leaves every removal.
		cur, exists, err := df.host.Service(PSOService)
		if err != nil {
			return fmt.Errorf("plan: service %s: %w", PSOService, err)
		}
		if exists {
			acct := cur.Account
			if acct == "" {
				acct = "its gMSA"
			}
			root := df.host.Root()
			df.warn("service %s is installed but policies.staging is off (or identities.pso is removed): stop and delete it by hand (sc.exe stop %s, sc.exe delete %s), "+
				"then remove by hand, if nothing else uses them, the \"log on as a service\" right of %s, %s itself and the folders %s, %s and %s (adhibp uninstall --plan lists them)",
				PSOService, PSOService, PSOService, acct, acct, root+`\state\pso`, root+`\events\pso`, root+`\logs\pso`)
		}
	}
	return nil
}

func fmtRecovery(r []time.Duration, reset time.Duration) string {
	parts := make([]string, len(r))
	for i, d := range r {
		parts[i] = "restart " + fmtDur(d, "0")
	}
	return strings.Join(parts, ", ") + " (reset " + fmtDur(reset, "0") + ")"
}

func (df *differ) describeService(s ServiceSpec) string {
	d := fmt.Sprintf("start %s; account %s; command %s; recovery %s", s.StartType, s.Account, s.Command, fmtRecovery(s.Recovery, s.ResetPeriod))
	if s.SDDL != "" {
		d += "; sddl " + df.displaySDDL(s.SDDL)
	}
	return d
}

// dnKey normalises a DN for comparison.
func dnKey(dn string) string { return strings.ToLower(strings.Join(splitDN(dn), ",")) }

// revokeTarget is an object whose DACL plan reads for adhibp ACEs the
// config no longer calls for, by its objectGUID (a legacy KindACE row
// without a GUID is resolved by the DN in its name).
type revokeTarget struct {
	DN, Name string
	GUID     ad.GUID
}

// revokeTargets lists, sorted by DN, the objects whose DACLs plan reads for
// ACEs to revoke (design 6.4): the domain head; every registry group, PSO
// and OU; every include OU of the current config; and the object of every
// KindACE registry row, resolved by its objectGUID so a moved or renamed
// OU is still checked (so an include OU that was removed from the config is
// still checked). A registry group, PSO or OU that no longer exists is
// skipped with a warning; a KindACE row whose object no longer exists is
// returned in gone, for plan to forget.
func revokeTargets(ctx context.Context, m *model, reg []state.Object, d ad.Admin) (out []revokeTarget, gone []state.Object, err error) {
	// Targets are one per object: keyed by objectGUID, never by DN (a
	// config DN may be spelled otherwise than AD spells it).
	seen := map[ad.GUID]bool{}
	add := func(dn, name string, g ad.GUID) {
		if !seen[g] {
			seen[g] = true
			out = append(out, revokeTarget{DN: dn, Name: name, GUID: g})
		}
	}
	guid := func(dn string) (ad.GUID, error) {
		g, err := d.GUIDOf(ctx, dn)
		if err != nil {
			return ad.GUID{}, fmt.Errorf("plan: %s: %w", dn, err)
		}
		return g, nil
	}
	head, err := guid(m.DomainDN)
	if err != nil {
		return nil, nil, err
	}
	add(m.DomainDN, "domain head", head)
	for _, o := range reg {
		var name string
		switch o.Kind {
		case KindGroup:
			name = "group " + o.Name
		case KindPSO:
			name = "PSO " + o.Name
		case KindOU:
			name = o.Name
		default:
			continue
		}
		dn, err := d.ResolveGUID(ctx, o.GUID)
		if errors.Is(err, ad.ErrNotFound) {
			m.warn("registered %s %s (objectGUID %s) no longer exists: its ACEs are not checked for revocation", o.Kind, o.Name, o.GUID)
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("plan: resolve %s %s: %w", o.Kind, o.Name, err)
		}
		add(dn, name, o.GUID)
	}
	for _, ou := range m.IncludeOUs {
		g, err := guid(ou)
		if err != nil {
			return nil, nil, err
		}
		add(ou, ou, g)
	}
	for _, o := range reg {
		if o.Kind != KindACE {
			continue
		}
		if o.GUID == (ad.GUID{}) {
			// No GUID recorded: fall back to the DN in the row's name.
			_, dn, _, ok := parseACEName(o.Name)
			if !ok {
				m.warn("registered ACE %q has no objectGUID and cannot be parsed: its target is not checked for revocation", o.Name)
				continue
			}
			g, err := d.GUIDOf(ctx, dn)
			if errors.Is(err, ad.ErrNotFound) {
				gone = append(gone, o)
				continue
			} else if err != nil {
				return nil, nil, fmt.Errorf("plan: %s: %w", dn, err)
			}
			add(dn, dn, g)
			continue
		}
		dn, err := d.ResolveGUID(ctx, o.GUID)
		if errors.Is(err, ad.ErrNotFound) {
			gone = append(gone, o)
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("plan: resolve the object of ACE %q: %w", o.Name, err)
		}
		add(dn, dn, o.GUID)
	}
	sort.Slice(out, func(i, j int) bool { return dnKey(out[i].DN) < dnKey(out[j].DN) })
	return out, gone, nil
}

// revokes plans, after the grants:
//   - a revoke ace change for every explicit allow ACE on a revoke target
//     whose trustee is an adhibp gMSA (sync, audit, pso, or one apply.db
//     records that the config no longer names) and which is not exactly a
//     WantedACEs entry for that target. Because the gMSAs are adhibp's,
//     every such ACE is treated as adhibp's, recorded or not. Grants run
//     first, so a broader ACE is replaced, never lost: the exact one is
//     written before the broader one is removed.
//   - for an explicit deny ACE naming a gMSA, a warning, or with
//     Options.RevertGuards a remove ace change.
//   - a forget ace change (registry only) for each KindACE row whose object
//     no longer exists.
//
// Inherited ACEs are never revoked on the child (they are revoked at their
// source, which is a target when adhibp put them there), ACEs of other
// trustees are never touched, and ACEs this package cannot decode cannot be
// attributed (drift reports them).
func (df *differ) revokes() error {
	ts, gone, err := revokeTargets(df.ctx, df.m, df.objs, df.d)
	if err != nil {
		return err
	}
	df.targets = ts
	for _, o := range gone {
		df.add(Change{Kind: "ace", Action: "forget", Target: o.Name,
			Detail: fmt.Sprintf("its object (objectGUID %s) no longer exists: forget the registry row (no directory change)", o.GUID),
			Op:     &Op{Type: opForgetACE, Name: o.Name}})
	}
	sams := map[string]string{} // upper SID → sAMAccountName
	for _, id := range df.m.identities() {
		if sid := df.sids[strings.ToLower(id.SAM)]; sid != "" {
			sams[strings.ToUpper(sid)] = id.SAM
		}
	}
	// A gMSA apply created that the config no longer names (the PSO gMSA
	// once policies.staging is turned off) is still adhibp's: its ACEs are
	// revoked like any other the config does not call for. It must still be
	// the object apply created (same objectGUID), never a later account
	// with its name. An adopted gMSA existed before apply and may hold
	// delegations of its own, so its ACEs are left alone, with a warning.
	for _, o := range df.objs {
		if o.Kind != KindGMSA || slices.ContainsFunc(df.m.identities(), func(id identity) bool { return strings.EqualFold(id.SAM, o.Name) }) {
			continue
		}
		if o.Adopted {
			df.warn("adopted gMSA %s is no longer named by the config: adhibp does not revoke its ACEs (it existed before apply); remove what adhibp granted it by hand", o.Name)
			continue
		}
		info, err := df.d.FindGMSA(df.ctx, o.Name)
		if errors.Is(err, ad.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("plan: find registered gMSA %s: %w", o.Name, err)
		}
		if info.GUID != o.GUID {
			df.warn("registered gMSA %s (objectGUID %s) is gone and its name now belongs to objectGUID %s: its ACEs are not revoked", o.Name, o.GUID, info.GUID)
			continue
		}
		sams[strings.ToUpper(info.SID)] = o.Name
	}
	if len(sams) == 0 {
		return nil
	}
	// Wanted ACEs by the objectGUID of their target: config DNs are
	// resolved once, so a target matches whatever its DN spelling.
	wanted := map[ad.GUID][]ad.ACE{}
	guids := map[string]ad.GUID{}
	for _, a := range WantedACEs(df.m) {
		sid := df.sids[strings.ToLower(a.Trustee)]
		if sid == "" || a.TargetDN == "" || df.pending[strings.ToLower(a.TargetDN)] {
			continue
		}
		g, ok := guids[a.TargetDN]
		if !ok {
			var err error
			g, err = df.d.GUIDOf(df.ctx, a.TargetDN)
			if errors.Is(err, ad.ErrNotFound) {
				continue
			}
			if err != nil {
				return fmt.Errorf("plan: %s: %w", a.TargetDN, err)
			}
			guids[a.TargetDN] = g
		}
		wanted[g] = append(wanted[g], a.ace(sid))
	}
	for _, t := range ts {
		sd, err := df.d.ReadSD(df.ctx, t.DN)
		if errors.Is(err, ad.ErrNotFound) {
			df.warn("%s no longer exists: its ACEs are not checked for revocation", t.DN)
			continue
		}
		if err != nil {
			return fmt.Errorf("plan: read ACL of %s: %w", t.DN, err)
		}
		if sd.DACL == nil {
			df.warn("%s has a NULL DACL (it grants everyone full control): fix it by hand", t.DN)
			continue
		}
		da := dnKey(t.DN) == dnKey(df.m.DomainDN) || dnKey(t.DN) == dnKey(ad.PSOContainer(df.m.DomainDN))
		var done []ad.ACE
	next:
		for _, e := range sd.DACL.ACEs {
			sam, ours := sams[strings.ToUpper(e.SID)]
			if e.Raw != nil || !ours || e.Flags&ad.AceInherited != 0 {
				continue
			}
			for _, w := range done {
				if e.Equal(w) {
					continue next
				}
			}
			switch e.Type {
			case ad.AceAccessDenied, ad.AceAccessDeniedObject:
				done = append(done, e)
				if df.opts.RevertGuards {
					entry := e
					df.add(Change{Kind: "ace", Action: "remove", Target: t.Name, NeedsDA: da,
						Detail: fmt.Sprintf("explicit deny for %s %s", sam, e.SDDL()),
						Op:     &Op{Type: opRemoveACE, DN: t.DN, Entry: &entry}})
				} else {
					df.warn("%s: explicit deny for %s (%s); adhibp drift revert removes it", t.Name, sam, e.SDDL())
				}
				continue
			case ad.AceAccessAllowed, ad.AceAccessAllowedObject:
			default:
				continue
			}
			for _, w := range wanted[t.GUID] {
				if e.Equal(w) {
					continue next
				}
			}
			done = append(done, e)
			entry := e
			df.add(Change{Kind: "ace", Action: "revoke", Target: t.Name, NeedsDA: da,
				Detail: fmt.Sprintf("from %s %s (not called for by the config)", sam, e.SDDL()),
				Op:     &Op{Type: opRevokeACE, DN: t.DN, Account: sam, Name: df.aceRow(t, sam, e), Entry: &entry}})
		}
	}
	return nil
}

// aceRow returns the name of the KindACE registry row that records e on
// target t for sam, or "" if none does. A row matches by objectGUID (or,
// without one, by the DN in its name), trustee and a catalog right that
// builds exactly e.
func (df *differ) aceRow(t revokeTarget, sam string, e ad.ACE) string {
	for _, o := range df.objs {
		if o.Kind != KindACE {
			continue
		}
		right, target, trustee, ok := parseACEName(o.Name)
		spec, known := rightCatalog[right]
		same := (t.GUID != (ad.GUID{}) && o.GUID == t.GUID) || (ok && dnKey(target) == dnKey(t.DN))
		if ok && known && same && strings.EqualFold(trustee, sam) && spec.ace(e.SID).Equal(e) {
			return o.Name
		}
	}
	return ""
}

// guards checks each managed group (the shadow, baseline and rotate groups
// of the config, m.Groups: the groups drift compares) for a non-tier-0
// owner and for explicit ACEs that let a non-tier-0 trustee change its
// membership, DACL or owner, by the same rules as drift
// (drift.IsPrivileged, drift.GuardHole). Without Options.RevertGuards each
// is a warning; with it (drift revert) the owner is set to Domain Admins
// and each such ACE is removed. An ACE this package cannot parse is always
// a warning: revert never removes it. An audit scope group the config does
// not manage (registry kind group too, once adopted) is not desired state:
// it is never checked here, as drift never compares it.
func (df *differ) guards() error {
	var da string
	for _, name := range df.m.Groups {
		g, ok := df.groupGUID[strings.ToLower(name)]
		if !ok {
			continue // created by this plan
		}
		dn, err := df.d.ResolveGUID(df.ctx, g)
		if errors.Is(err, ad.ErrNotFound) {
			continue // groups() already said so
		}
		if err != nil {
			return fmt.Errorf("plan: resolve group %s: %w", name, err)
		}
		sd, err := df.d.ReadSD(df.ctx, dn)
		if err != nil {
			return fmt.Errorf("plan: read security descriptor of group %s: %w", name, err)
		}
		if da == "" {
			dom, err := df.d.DomainSID(df.ctx)
			if err != nil {
				return fmt.Errorf("plan: domain SID: %w", err)
			}
			da = dom + "-512"
		}
		syncSID, auditSID := df.sids[strings.ToLower(df.m.Identities[0].SAM)], df.sids[strings.ToLower(df.m.Identities[1].SAM)]
		target := "group " + name
		if !drift.IsPrivileged(sd.Owner, da) {
			owner := sd.Owner
			if owner == "" {
				owner = "none"
			}
			if df.opts.RevertGuards {
				df.add(Change{Kind: "owner", Action: "set", Target: target, NeedsDA: true,
					Detail: fmt.Sprintf("%s → %s (Domain Admins)", owner, da), Op: &Op{Type: opSetOwner, DN: dn, SID: da}})
			} else {
				df.warn("%s: owner %s is not tier 0; adhibp drift revert sets it to Domain Admins", target, owner)
			}
		}
		if sd.DACL == nil {
			df.warn("%s has a NULL DACL (everyone has full control): fix it by hand", target)
			continue
		}
		for _, e := range sd.DACL.ACEs {
			hole, shown := drift.GuardHole(e, syncSID, auditSID, df.psoSID(), da)
			if !hole {
				continue
			}
			if e.Raw != nil {
				// Never removed, even by drift revert: what it grants (or,
				// for a callback deny, denies) cannot be told.
				df.warn("%s: explicit ACE adhibp cannot parse (%s); drift revert does not remove it: check it and remove it by hand", target, shown)
				continue
			}
			who, right := e.SID, guardRight(e)
			if df.opts.RevertGuards {
				entry := e
				df.add(Change{Kind: "ace", Action: "remove", Target: target,
					Detail: fmt.Sprintf("%s can %s (explicit ACE, not tier 0): %s", who, right, shown),
					Op:     &Op{Type: opRemoveACE, DN: dn, Entry: &entry}})
			} else {
				df.warn("%s: %s can %s (explicit ACE, not tier 0); adhibp drift revert removes it", target, who, right)
			}
		}
	}
	return nil
}

// guardRight names the rights that make e a guard finding.
func guardRight(e ad.ACE) string {
	var out []string
	for _, r := range []struct {
		bit  uint32
		name string
	}{{ad.RightWriteDAC, "WriteDACL"}, {ad.RightWriteOwner, "WriteOwner"}, {ad.RightGenericAll, "GenericAll"}, {ad.RightGenericWrite, "GenericWrite"}} {
		if e.Mask&r.bit != 0 {
			out = append(out, r.name)
		}
	}
	typed := e.Type == ad.AceAccessAllowedObject && e.ObjectFlags&ad.AceObjectTypePresent != 0
	for _, r := range []struct {
		bit        uint32
		all, which string
	}{{ad.RightDSWriteProperty, "write every property", "write "}, {ad.RightDSSelf, "every validated write", "validated write "}} {
		switch {
		case e.Mask&r.bit == 0:
		case !typed:
			out = append(out, r.all)
		case e.ObjectType == ad.AttrMember:
			out = append(out, r.which+"member")
		default:
			out = append(out, r.which+e.ObjectType.String())
		}
	}
	return strings.Join(out, ", ")
}
