// Package plan computes the changes that install adhibp in a domain and on
// its tier-0 host (design sections 5.1, 5.2 and 7.1), applies them, renders
// them as an equivalent PowerShell script, and lists what uninstall would
// remove. Every object apply creates or adopts is recorded by objectGUID in
// the state.db registry; nothing is tagged in AD.
package plan

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Registry kinds. group, ou and pso are read by the sync service and
// import-v1; the others let uninstall list everything apply created.
const (
	KindGMSA        = "gmsa"
	KindGroup       = "group"
	KindPSO         = "pso"
	KindOU          = "ou"
	KindACE         = "ace"
	KindPath        = "path"
	KindService     = "service"
	KindLogonRight  = "logon-right"
	KindEventSource = "eventsource"
	// KindEventChannel is a dedicated Event Log (outputs.LogOperational or
	// outputs.LogAdmin) with its source.
	KindEventChannel = "eventchannel"
)

// adKinds are registry kinds whose GUID is a directory object.
var adKinds = map[string]bool{KindGMSA: true, KindGroup: true, KindPSO: true, KindOU: true, KindACE: true}

// Names fixed by the design.
const (
	SyncService     = "adhibp-sync"
	AuditService    = "adhibp-audit"
	PSOService      = "adhibp-pso" // applies due staged PSO changes (policies.staging only)
	EventSourceName = "adhibp"
)

// Default containers for objects apply creates.
const (
	groupContainer = "CN=Users"
	gmsaContainer  = "CN=Managed Service Accounts"
)

// kdsMinAge is how long a new KDS root key takes to become usable.
const kdsMinAge = 10 * time.Hour

const userFilter = "(&(objectCategory=person)(objectClass=user))"

var (
	// ErrStalePlan means the config, the directory or the host changed
	// since the plan was made.
	ErrStalePlan = errors.New("plan: stale plan: the config, directory or host changed since it was made; run plan again")
	// ErrPrecedenceTie means two PSOs would share a precedence, or the
	// rotate PSO would not beat the baseline.
	ErrPrecedenceTie = errors.New("plan: PSO precedence conflict")
	// ErrUntrustedRegistry means apply.db failed the trust check.
	ErrUntrustedRegistry = errors.New("plan: apply.db is not trusted")
	// ErrLedgerReset means plan would have to move aside an existing service
	// data file (the audit ledger, the sync state, the relay cursor or the
	// SMTP secret), which needs --reset-ledger.
	ErrLedgerReset = errors.New("plan: refusing to discard the ledger")
	// ErrKDSMissing stops apply until a KDS root key exists.
	ErrKDSMissing = errors.New("plan: no KDS root key: run Add-KdsRootKey -EffectiveImmediately on a domain controller and wait 10 hours before apply")
)

// Registry is the object registry in state.db.
type Registry interface {
	Registry() ([]state.Object, error)
	Register(kind, name string, g ad.GUID, adopted bool) error
}

// Unregisterer is implemented by registries that can forget an object;
// apply needs it to forget a revoked ACE.
type Unregisterer interface {
	Unregister(kind, name string) error
}

var _ Unregisterer = (*ApplyRegistry)(nil)

// identity is one service gMSA.
type identity struct {
	Role       string // sync | audit | pso
	Name       string // without $
	SAM        string // with $
	HostSAM    string // computer account, with $
	SelfRead   bool   // the gMSA may read its own password (audit)
	DNSDomain  string
	ParentDN   string
	Retrievers []string // sAMAccountNames, display order
}

// ACESpec is one ACE apply grants to a gMSA.
type ACESpec struct {
	TargetDN   string  `json:"target_dn"`
	TargetName string  `json:"target_name"`
	Trustee    string  `json:"trustee"` // sAMAccountName
	Right      string  `json:"right"`   // display name
	Mask       uint32  `json:"mask"`
	ObjectType ad.GUID `json:"object_type"`
	// InheritUsers makes the ACE inherit-only to user objects below.
	InheritUsers bool `json:"inherit_users"`
}

// ace is the ACE a spec grants. A spec without an object type that is not
// inherited to users is a plain allow ACE (the PSO read grant).
func (a ACESpec) ace(sid string) ad.ACE {
	if a.ObjectType == (ad.GUID{}) && !a.InheritUsers {
		return ad.ACE{Type: ad.AceAccessAllowed, Mask: a.Mask, SID: sid}
	}
	e := ad.ACE{Type: ad.AceAccessAllowedObject, Mask: a.Mask, ObjectFlags: ad.AceObjectTypePresent, ObjectType: a.ObjectType, SID: sid}
	if a.InheritUsers {
		e.Flags = ad.AceContainerInherit | ad.AceInheritOnly
		e.ObjectFlags |= ad.AceInheritedObjectTypePresent
		e.InheritedObjectType = ad.ClassUser
	}
	return e
}

func (a ACESpec) registryName() string { return a.Right + " on " + a.TargetDN + " for " + a.Trustee }

// parseACEName splits a KindACE registry name ("<Right> on <TargetDN> for
// <Trustee>"). The trustee follows the last " for " (a DN holds commas but
// never " for "). Right names may themselves hold " on " ("reset password
// on descendant users"), and so may a DN's values, so the target starts at
// the first " on " that is followed by an attribute type and "=" (an
// attribute type has no spaces).
func parseACEName(name string) (right, target, trustee string, ok bool) {
	i := strings.LastIndex(name, " for ")
	if i < 0 {
		return "", "", "", false
	}
	head, trustee := name[:i], name[i+len(" for "):]
	for off := 0; ; {
		j := strings.Index(head[off:], " on ")
		if j < 0 {
			return "", "", "", false
		}
		j += off
		if rest := head[j+len(" on "):]; startsWithAttrType(rest) {
			return head[:j], rest, trustee, true
		}
		off = j + 1
	}
}

func startsWithAttrType(s string) bool {
	k, _, ok := strings.Cut(s, "=")
	if !ok || k == "" {
		return false
	}
	for i, c := range k {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		case i > 0 && (c >= '0' && c <= '9' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// Right names, as recorded in KindACE registry names. rightCatalog holds
// every right adhibp grants or has granted, so a revoked ACE can be matched
// to its registry row.
const (
	rightReplGetChanges    = "DS-Replication-Get-Changes"
	rightReplGetChangesAll = "DS-Replication-Get-Changes-All"
	rightWriteMember       = "write member"
	rightWritePwdLastSet   = "write pwdLastSet on descendant users"
	rightResetPassword     = "reset password on descendant users"
	rightReadPSO           = "read PSO"
	// rightListPSOContainer lets the sync gMSA see the PSOs in the
	// Password Settings Container (object visibility needs List Contents on
	// the parent; hardened domains remove the default list access) and read
	// the container's DACL (Read Control), so the hourly check can tell a
	// deleted PSO from one it cannot see.
	rightListPSOContainer = "list PSO container"
	// rightUnexpirePassword was granted on the domain head by early v2
	// builds; Reset Password on the include OUs replaced it.
	rightUnexpirePassword = "Unexpire-Password"
	// rightReadPSOSettings lets the PSO gMSA read a managed PSO, and
	// rightWritePSO+<attribute> write one of its settings
	// (ad.StageableAttributes, policies.staging only).
	rightReadPSOSettings = "read PSO settings"
	rightWritePSO        = "write PSO "
)

// psoSettingAttrs are the schema GUIDs of ad.StageableAttributes: the only
// attributes the PSO gMSA may write. Never precedence, msDS-PSOAppliesTo,
// reversible encryption, the DACL or the owner.
var psoSettingAttrs = map[string]ad.GUID{
	"msDS-MinimumPasswordLength":     ad.AttrMinPwdLength,
	"msDS-PasswordHistoryLength":     ad.AttrPwdHistoryLength,
	"msDS-PasswordComplexityEnabled": ad.AttrPwdComplexity,
	"msDS-MaximumPasswordAge":        ad.AttrMaxPwdAge,
	"msDS-MinimumPasswordAge":        ad.AttrMinPwdAge,
	"msDS-LockoutThreshold":          ad.AttrLockoutThreshold,
	"msDS-LockoutDuration":           ad.AttrLockoutDuration,
	"msDS-LockoutObservationWindow":  ad.AttrLockoutWindow,
}

var rightCatalog = map[string]ACESpec{
	rightReplGetChanges:    {Right: rightReplGetChanges, Mask: ad.RightDSControlAccess, ObjectType: ad.RightReplGetChanges},
	rightReplGetChangesAll: {Right: rightReplGetChangesAll, Mask: ad.RightDSControlAccess, ObjectType: ad.RightReplGetChangesAll},
	rightWriteMember:       {Right: rightWriteMember, Mask: ad.RightDSWriteProperty, ObjectType: ad.AttrMember},
	rightWritePwdLastSet:   {Right: rightWritePwdLastSet, Mask: ad.RightDSWriteProperty, ObjectType: ad.AttrPwdLastSet, InheritUsers: true},
	rightResetPassword:     {Right: rightResetPassword, Mask: ad.RightDSControlAccess, ObjectType: ad.RightResetPassword, InheritUsers: true},
	rightReadPSO:           {Right: rightReadPSO, Mask: ad.RightGenericRead},
	rightListPSOContainer:  {Right: rightListPSOContainer, Mask: ad.RightDSListChildren | ad.RightReadControl},
	rightUnexpirePassword:  {Right: rightUnexpirePassword, Mask: ad.RightDSControlAccess, ObjectType: ad.MustGUID("ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501")},
	rightReadPSOSettings:   {Right: rightReadPSOSettings, Mask: ad.RightGenericRead},
}

// The write right of each stageable PSO attribute: write property on that
// attribute alone.
func init() {
	if len(psoSettingAttrs) != len(ad.StageableAttributes) {
		panic("plan: psoSettingAttrs does not match ad.StageableAttributes")
	}
	for _, a := range ad.StageableAttributes {
		g, ok := psoSettingAttrs[a]
		if !ok {
			panic("plan: no schema GUID for " + a)
		}
		r := rightWritePSO + a
		rightCatalog[r] = ACESpec{Right: r, Mask: ad.RightDSWriteProperty, ObjectType: g}
	}
}

// grant returns the catalog right placed on a target for a trustee.
func grant(right, targetDN, targetName, trustee string) ACESpec {
	a := rightCatalog[right]
	a.TargetDN, a.TargetName, a.Trustee = targetDN, targetName, trustee
	return a
}

// WantedACEs lists every ACE the config calls for, in grant order: the
// audit gMSA's replication rights on the domain head, member write on the
// shadow groups (sync) and the rotate group (audit), pwdLastSet write and
// Reset Password inherited to users of each pwdLastSet target (audit), and
// read on each managed PSO and List Contents plus Read Control on the
// Password Settings Container (sync, for the hourly drift check), and with
// policies.staging read plus write property on each of
// ad.StageableAttributes of each managed PSO and List Contents plus Read
// Control on the Password Settings Container (pso), nothing else. It is the one
// source for grant, revoke and the desired state. Group and PSO DNs are
// those the plan found or will create.
func WantedACEs(m *model) []ACESpec {
	sync, audit := m.Identities[0], m.Identities[1]
	specs := []ACESpec{
		grant(rightReplGetChanges, m.DomainDN, "domain head", audit.SAM),
		grant(rightReplGetChangesAll, m.DomainDN, "domain head", audit.SAM),
	}
	for _, g := range m.Shadow {
		specs = append(specs, grant(rightWriteMember, m.groupDN[strings.ToLower(g)], "group "+g, sync.SAM))
	}
	specs = append(specs, grant(rightWriteMember, m.groupDN[strings.ToLower(m.Rotate.Group)], "group "+m.Rotate.Group, audit.SAM))
	for _, t := range m.PwdTargets {
		specs = append(specs, grant(rightWritePwdLastSet, t, t, audit.SAM))
		// Domain controllers also require Reset Password on the user before
		// they accept the pwdLastSet writes (0, then -1). The audit never
		// sets a password; the right is held only by the audit gMSA.
		specs = append(specs, grant(rightResetPassword, t, t, audit.SAM))
	}
	for _, p := range m.psoTargets {
		specs = append(specs, grant(rightReadPSO, p.DN, "PSO "+p.Name, sync.SAM))
	}
	specs = append(specs, grant(rightListPSOContainer, ad.PSOContainer(m.DomainDN), pscName, sync.SAM))
	if m.PSO != nil {
		for _, p := range m.psoTargets {
			specs = append(specs, grant(rightReadPSOSettings, p.DN, "PSO "+p.Name, m.PSO.SAM))
			for _, a := range ad.StageableAttributes {
				specs = append(specs, grant(rightWritePSO+a, p.DN, "PSO "+p.Name, m.PSO.SAM))
			}
		}
		// As for the sync gMSA: without List Contents on the container a
		// hardened domain hides the PSOs from it.
		specs = append(specs, grant(rightListPSOContainer, ad.PSOContainer(m.DomainDN), pscName, m.PSO.SAM))
	}
	return specs
}

// model is the desired state derived from the config and a read of the
// directory (scope members decide where the pwdLastSet ACE goes).
type model struct {
	Domain      string
	DomainDN    string
	Identities  []identity // sync, audit
	PSO         *identity  // the PSO gMSA with policies.staging, else nil; not in Identities
	Groups      []string   // groups apply creates or adopts, in order
	Shadow      []string   // shadow groups (sync writes member)
	ScopeOnly   []string   // audit scope groups that must already exist
	Baseline    config.PSO
	Rotate      config.PSO
	IncludeOUs  []string
	PwdTargets  []string // DNs that get the inherited pwdLastSet ACE
	StatusGroup string
	Paths       []PathSpec
	SeedMode    string // enforcement.mode, written into a new audit.db only
	// LegacyApplicationLog is outputs.eventlog.legacy_application_log while
	// the Event Log output is on.
	LegacyApplicationLog bool
	dom                  *config.Domain
	Services             []ServiceSpec
	warnings             []string
	// groupDN maps a lower-case group name to its DN (planned DN if the
	// plan creates it); psoTargets are the managed PSOs, filled as the plan
	// decides them.
	groupDN    map[string]string
	psoTargets []psoTarget
}

// identities returns every service gMSA: sync, audit and, with
// policies.staging, the PSO gMSA.
func (m *model) identities() []identity {
	if m.PSO == nil {
		return m.Identities
	}
	return append(append([]identity(nil), m.Identities...), *m.PSO)
}

// psoSAM is the PSO gMSA's sAMAccountName, "" unless policies.staging.
func (m *model) psoSAM() string {
	if m.PSO == nil {
		return ""
	}
	return m.PSO.SAM
}

// pscName names the Password Settings Container as a grant target.
const pscName = "Password Settings Container"

// psoTarget is a managed PSO by name and DN (planned DN if the plan
// creates it).
type psoTarget struct {
	Name, DN string
	// Want is what plan wants the PSO's settings to be: the config's,
	// with staged settings not yet desired (Options.Staged) left as they
	// are; Staged are those settings as drift rows.
	Want   ad.PSOSettings
	Staged []drift.StagedWant
}

func (m *model) warn(format string, a ...any) {
	m.warnings = append(m.warnings, fmt.Sprintf(format, a...))
}

func samOf(name string) string { return strings.TrimSuffix(name, "$") + "$" }

func dnsFromDN(dn string) string {
	var parts []string
	for _, rdn := range splitDN(dn) {
		if k, v, ok := strings.Cut(rdn, "="); ok && strings.EqualFold(k, "DC") {
			parts = append(parts, strings.ToLower(v))
		}
	}
	return strings.Join(parts, ".")
}

// splitDN splits a DN into RDNs, honouring backslash escapes.
func splitDN(dn string) []string {
	var out []string
	var b strings.Builder
	for i := 0; i < len(dn); i++ {
		switch c := dn[i]; {
		case c == '\\' && i+1 < len(dn):
			b.WriteByte(c)
			b.WriteByte(dn[i+1])
			i++
		case c == ',':
			out = append(out, strings.TrimSpace(b.String()))
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	if b.Len() > 0 {
		out = append(out, strings.TrimSpace(b.String()))
	}
	return out
}

func parentDN(dn string) string {
	r := splitDN(dn)
	if len(r) < 2 {
		return ""
	}
	return strings.Join(r[1:], ",")
}

func cnOf(dn string) string {
	r := splitDN(dn)
	if len(r) == 0 {
		return ""
	}
	_, v, _ := strings.Cut(r[0], "=")
	return strings.ReplaceAll(v, `\`, "")
}

// isUnder reports whether dn is anc or below it.
func isUnder(dn, anc string) bool {
	d, a := strings.ToLower(strings.Join(splitDN(dn), ",")), strings.ToLower(strings.Join(splitDN(anc), ","))
	return d == a || strings.HasSuffix(d, ","+a)
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if k := strings.ToLower(s); s != "" && !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	return out
}

func checkPSO(role string, p config.PSO) error {
	var errs []error
	if p.Precedence < 1 {
		errs = append(errs, fmt.Errorf("%s PSO precedence must be at least 1", role))
	}
	if p.MaxAge != 0 && p.MaxAge <= p.MinAge {
		errs = append(errs, fmt.Errorf("%s PSO max_age must exceed min_age", role))
	}
	l := p.Lockout
	if l.Window <= 0 {
		errs = append(errs, fmt.Errorf("%s PSO lockout.window must be greater than 0", role))
	}
	if l.Duration != 0 && l.Window > l.Duration {
		errs = append(errs, fmt.Errorf("%s PSO lockout.window must not exceed lockout.duration", role))
	}
	return errors.Join(errs...)
}

func psoSettings(p config.PSO) ad.PSOSettings {
	return ad.PSOSettings{Precedence: p.Precedence, MinLength: p.MinLength, History: p.History, Complexity: p.Complexity,
		MaxAge: p.MaxAge.Std(), MinAge: p.MinAge.Std(), LockoutThreshold: p.Lockout.Threshold,
		LockoutDuration: p.Lockout.Duration.Std(), LockoutWindow: p.Lockout.Window.Std()}
}

// buildModel derives the desired state.
func buildModel(ctx context.Context, cfg *config.Config, d ad.Admin, host Host) (*model, error) {
	dom := cfg.Domain()
	m := &model{Domain: dom.Name, DomainDN: d.DomainDN(), StatusGroup: dom.StatusGroup, dom: dom, groupDN: map[string]string{}}
	dnsDomain := dnsFromDN(m.DomainDN)
	if !strings.EqualFold(dnsDomain, strings.Trim(dom.Name, ".")) {
		return nil, fmt.Errorf("plan: connected to %s but the config names %s", dnsDomain, dom.Name)
	}
	for _, id := range []struct {
		role string
		c    config.Identity
	}{{"sync", dom.Identities.Sync}, {"audit", dom.Identities.Audit}} {
		name := strings.TrimSuffix(id.c.GMSA, "$")
		if len(name) > config.MaxGMSANameLen {
			return nil, fmt.Errorf("plan: gMSA %s is longer than %d characters", name, config.MaxGMSANameLen)
		}
		i := identity{Role: id.role, Name: name, SAM: name + "$", HostSAM: samOf(id.c.Host), SelfRead: id.role == "audit",
			DNSDomain: dnsDomain, ParentDN: gmsaContainer + "," + m.DomainDN}
		i.Retrievers = []string{i.HostSAM}
		if i.SelfRead {
			i.Retrievers = append(i.Retrievers, i.SAM)
		}
		m.Identities = append(m.Identities, i)
	}
	if strings.EqualFold(m.Identities[0].Name, m.Identities[1].Name) {
		return nil, errors.New("plan: the sync and audit identities must be different gMSAs")
	}
	hosts := []string{m.Identities[0].HostSAM, m.Identities[1].HostSAM}
	if dom.Policies.Staging {
		c := dom.Identities.PSO
		name := strings.TrimSuffix(c.GMSA, "$")
		switch {
		case name == "" || c.Host == "":
			return nil, errors.New("plan: policies.staging needs identities.pso (gmsa and host)")
		case len(name) > config.MaxGMSANameLen:
			return nil, fmt.Errorf("plan: gMSA %s is longer than %d characters", name, config.MaxGMSANameLen)
		case strings.EqualFold(name, m.Identities[0].Name) || strings.EqualFold(name, m.Identities[1].Name):
			return nil, errors.New("plan: the pso identity must be a gMSA other than the sync and audit identities")
		}
		// The host alone retrieves its password: never the gMSA itself.
		i := identity{Role: "pso", Name: name, SAM: name + "$", HostSAM: samOf(c.Host), DNSDomain: dnsDomain, ParentDN: gmsaContainer + "," + m.DomainDN}
		i.Retrievers = []string{i.HostSAM}
		m.PSO = &i
		hosts = append(hosts, i.HostSAM)
	}
	if cn, err := host.ComputerName(); err == nil {
		for _, h := range uniq(hosts) {
			if !strings.EqualFold(cn+"$", h) {
				m.warn("this host is %s but the config names host %s: run apply on the audit host", cn, h)
			}
		}
	}

	var shadowGroups []string
	for _, s := range dom.Shadow {
		shadowGroups = append(shadowGroups, s.Group)
		for _, inc := range s.Include {
			m.IncludeOUs = append(m.IncludeOUs, inc.OU)
		}
	}
	m.IncludeOUs = uniq(m.IncludeOUs)
	m.Shadow = uniq(shadowGroups)
	m.Baseline, m.Rotate = dom.ResolvedPolicies()
	if err := errors.Join(checkPSO("baseline", m.Baseline), checkPSO("rotate", m.Rotate)); err != nil {
		return nil, fmt.Errorf("plan: %w", err)
	}
	for _, g := range shadowGroups {
		if strings.EqualFold(g, m.Rotate.Group) {
			return nil, fmt.Errorf("plan: shadow group %s is the rotate group: the sync identity would get member write on it", g)
		}
	}
	m.Groups = uniq(append(append(shadowGroups, m.Baseline.Group), m.Rotate.Group))
	managed := map[string]bool{}
	for _, g := range m.Groups {
		managed[strings.ToLower(g)] = true
	}
	for _, g := range dom.Audit.Scope {
		if !managed[strings.ToLower(g)] {
			m.ScopeOnly = append(m.ScopeOnly, g)
		}
	}
	if err := m.pwdLastSetTargets(ctx, dom, d); err != nil {
		return nil, err
	}
	m.Paths = layout(host.Root())
	if m.PSO != nil {
		m.Paths = withStaging(host.Root(), m.Paths)
	}
	m.SeedMode = dom.Enforcement.Mode
	if cfg.Outputs.EventLog.Enabled && cfg.Outputs.EventLog.LegacyApplicationLog {
		m.LegacyApplicationLog = true
		m.warn("outputs.eventlog.legacy_application_log is true: events are written to both the Application log and %s; set it to false once SIEM collection reads %s", outputs.LogOperational, outputs.LogOperational)
	}

	bin, err := host.BinaryPath()
	if err != nil {
		return nil, fmt.Errorf("plan: locate adhibp.exe: %w", err)
	}
	if w := host.BinaryWarning(); w != "" {
		m.warn("%s", w)
	}
	nb, err := host.DomainNetBIOS()
	if err != nil {
		return nil, fmt.Errorf("plan: domain NetBIOS name: %w", err)
	}
	syncCmd := `"` + bin + `" service sync`
	if m.StatusGroup != "" {
		sid, err := d.SIDOf(ctx, m.StatusGroup)
		if err != nil {
			return nil, fmt.Errorf("plan: status_group %s: %w", m.StatusGroup, err)
		}
		syncCmd += " --status-group " + sid
	}
	recovery := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute}
	m.Services = []ServiceSpec{
		{Name: SyncService, DisplayName: "adhibp sync", Description: "adhibp: shadow group sync, hash store updates, outputs and status",
			Command: syncCmd, Account: nb + `\` + m.Identities[0].SAM, StartType: StartAutoDelayed, Recovery: recovery, ResetPeriod: 24 * time.Hour},
		{Name: AuditService, DisplayName: "adhibp audit", Description: "adhibp: breached-password audit (started by adhibp-sync)",
			Command: `"` + bin + `" service audit`, Account: nb + `\` + m.Identities[1].SAM, StartType: StartDemand,
			SDDL: auditServiceSDDL, Recovery: recovery, ResetPeriod: 24 * time.Hour},
	}
	if m.PSO != nil {
		// Like the audit service: demand start, started by the sync gMSA
		// only (the same DACL), and it ignores start arguments.
		m.Services = append(m.Services, ServiceSpec{Name: PSOService, DisplayName: "adhibp pso",
			Description: "adhibp: applies due staged PSO changes (started by adhibp-sync)",
			Command:     `"` + bin + `" service pso`, Account: nb + `\` + m.PSO.SAM, StartType: StartDemand,
			SDDL: auditServiceSDDL, Recovery: recovery, ResetPeriod: 24 * time.Hour})
	}
	if others, err := host.OtherServices(); err != nil {
		m.warn("could not list other services on this host: %v", err)
	} else if len(others) > 0 {
		m.warn("this tier-0 host also runs other services: %s", strings.Join(others, ", "))
	}
	return m, nil
}

// isDefaultContainer reports whether dn is the domain head, the Domain
// Controllers OU or a built-in container directly below the domain head
// (CN=Users, CN=Computers, CN=System, ...). An inherited ACE there would
// reach far more than the audit scope.
func isDefaultContainer(dn, domainDN string) bool {
	d, dom := strings.ToLower(strings.Join(splitDN(dn), ",")), strings.ToLower(strings.Join(splitDN(domainDN), ","))
	if d == dom || d == "ou=domain controllers,"+dom {
		return true
	}
	return strings.HasPrefix(d, "cn=") && parentDN(d) == dom
}

// pwdLastSetTargets puts the inherited pwdLastSet ACE on the include OUs of
// the shadow rules of scope groups, and nowhere else. Scope members are
// the users those rules select plus the current members of the scope
// groups; members the ACE cannot reach (outside every include OU, under
// blocked inheritance, or protected by AdminSDHolder) are listed in a
// warning.
func (m *model) pwdLastSetTargets(ctx context.Context, dom *config.Domain, d ad.Admin) error {
	type member struct {
		u      ad.User
		anchor string // "" when outside every include OU
	}
	members := map[ad.GUID]member{}
	var targets []string
	for _, g := range dom.Audit.Scope {
		for _, s := range dom.Shadow {
			if !strings.EqualFold(s.Group, g) {
				continue
			}
			for _, inc := range s.Include {
				if isDefaultContainer(inc.OU, m.DomainDN) {
					return fmt.Errorf("plan: include OU %s is the domain head or a default container; the pwdLastSet ACE would reach far beyond the audit scope", inc.OU)
				}
				targets = append(targets, inc.OU)
				us, err := d.SearchUsers(ctx, inc.OU, userFilter, s.OnlyEnabled())
				if err != nil {
					return fmt.Errorf("plan: search %s: %w", inc.OU, err)
				}
			next:
				for _, u := range us {
					for _, ex := range s.Exclude {
						if isUnder(u.DN, ex.OU) {
							continue next
						}
					}
					if _, ok := members[u.GUID]; !ok {
						members[u.GUID] = member{u, inc.OU}
					}
				}
			}
		}
	}
	targets = uniq(targets)
	for _, g := range dom.Audit.Scope {
		dn, err := d.FindGroup(ctx, g)
		if errors.Is(err, ad.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("plan: find scope group %s: %w", g, err)
		}
		us, err := d.InChainUsers(ctx, dn)
		if err != nil {
			return fmt.Errorf("plan: members of %s: %w", g, err)
		}
		for _, u := range us {
			if _, ok := members[u.GUID]; ok {
				continue
			}
			anchor := ""
			for _, t := range targets {
				if isUnder(u.DN, t) {
					anchor = t
					break
				}
			}
			members[u.GUID] = member{u, anchor}
		}
	}
	sort.Slice(targets, func(i, j int) bool { return strings.ToLower(targets[i]) < strings.ToLower(targets[j]) })
	m.PwdTargets = targets

	prot := map[string][]string{}
	for _, t := range targets {
		p, err := d.ProtectedUnder(ctx, t)
		if err != nil {
			return fmt.Errorf("plan: inheritance check under %s: %w", t, err)
		}
		prot[strings.ToLower(t)] = p
	}
	var outside, unreachable []string
	for _, mb := range members {
		switch {
		case mb.anchor == "":
			outside = append(outside, mb.u.SAM+" ("+mb.u.DN+")")
		case mb.u.AdminCount:
			unreachable = append(unreachable, mb.u.SAM+" (adminCount=1: AdminSDHolder resets its ACL)")
		default:
			for _, p := range prot[strings.ToLower(mb.anchor)] {
				if isUnder(mb.u.DN, p) && !strings.EqualFold(strings.Join(splitDN(p), ","), strings.Join(splitDN(mb.anchor), ",")) {
					unreachable = append(unreachable, mb.u.SAM+" (inheritance blocked at "+p+")")
					break
				}
			}
		}
	}
	if len(outside) > 0 {
		m.warn("%d scope member(s) are outside every include OU, so the audit cannot start their grace period (no ACE is granted outside the include OUs): %s",
			len(outside), capList(outside))
	}
	if len(unreachable) > 0 {
		m.warn("the inherited pwdLastSet ACE cannot reach %d scope member(s), so the audit cannot start their grace period: %s",
			len(unreachable), capList(unreachable))
	}
	return nil
}

// capList sorts and joins at most 20 entries, then a count of the rest.
func capList(l []string) string {
	sort.Strings(l)
	const show = 20
	if len(l) <= show {
		return strings.Join(l, "; ")
	}
	return strings.Join(l[:show], "; ") + fmt.Sprintf(" and %d more", len(l)-show)
}
