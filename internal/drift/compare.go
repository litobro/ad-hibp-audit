package drift

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// Finding is one difference between the live state and the desired state.
type Finding struct {
	Object, Attribute, Expected, Found string
	// Key is Kind + "|" + Object + "|" + Attribute, plus "|" + the ACE
	// SDDL for ace, extra ace and guard rows: a stable id across checks.
	Key       string
	Kind      string // pso | group | ace | gmsa | service | path | logon-right | eventsource | eventchannel
	Adoptable bool   // only PSO setting rows and precedence
	Hourly    bool   // the sync identity can check it
}

// CheckError is a row that could not be checked. It is never drift.
type CheckError struct {
	Row    string // "<kind> <name> <attribute>"
	Detail string // "not_readable" | "not_found_error" | error text
}

// CheckError details.
const (
	DetailNotReadable = "not_readable"
	// DetailNotFoundError: an object that was read earlier in the same check
	// was not found on a later read (deleted while the check ran).
	DetailNotFoundError = "not_found_error"
)

const (
	expectTier0Owner = "a tier-0 owner (Domain Admins)"
	nullDACL         = "NULL DACL (everyone has full control)"
)

// Compare compares the live state read through r (and h, for host rows)
// with want. Findings come back sorted by Key, check errors by Row. A
// managed object that no longer exists is one "exists" finding and its other
// rows are skipped; an attribute r cannot read is a CheckError, never a
// finding. Host rows are skipped when h is nil. adminRows selects the rows
// only an administrator can read (host rows; every AD row is hourly).
func Compare(ctx context.Context, want Desired, r ad.ObjectReader, h HostReader, adminRows bool) ([]Finding, []CheckError) {
	return CompareAt(ctx, time.Now(), want, r, h, adminRows)
}

// CompareAt is Compare with now as the time staged values are judged
// against (PSOWant.Staged: accepted once due).
func CompareAt(ctx context.Context, now time.Time, want Desired, r ad.ObjectReader, h HostReader, adminRows bool) ([]Finding, []CheckError) {
	c := &comparer{ctx: ctx, now: now, want: want, r: r, found: map[string]Finding{},
		missing: map[ad.GUID]bool{}, seen: map[ad.GUID]bool{}, sds: map[ad.GUID]sdResult{}, invisible: map[ad.GUID]bool{},
		wantedAny: map[string]map[ad.GUID]bool{}}
	for _, t := range want.Targets {
		for _, a := range t.ACEs {
			if inheritableSDDL(a) {
				k := strings.ToUpper(a)
				if c.wantedAny[k] == nil {
					c.wantedAny[k] = map[ad.GUID]bool{}
				}
				c.wantedAny[k][t.GUID] = true
			}
		}
	}
	c.run()
	if h != nil {
		c.hostRows(h, adminRows)
	}
	out := make([]Finding, 0, len(c.found))
	for _, f := range c.found {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b Finding) int { return strings.Compare(a.Key, b.Key) })
	slices.SortStableFunc(c.errs, func(a, b CheckError) int { return strings.Compare(a.Row, b.Row) })
	return out, c.errs
}

type sdResult struct {
	sd  *ad.SecurityDescriptor
	err error
}

type comparer struct {
	ctx     context.Context
	now     time.Time // staged values are accepted once due (PSOWant.Staged)
	want    Desired
	r       ad.ObjectReader
	found   map[string]Finding
	errs    []CheckError
	missing map[ad.GUID]bool // objects found missing: their other rows are skipped
	seen    map[ad.GUID]bool // objects read at least once in this check
	sds     map[ad.GUID]sdResult
	// invisible: objects not found that the sync identity may simply not
	// see (a PSO when the Password Settings Container is not visible).
	invisible map[ad.GUID]bool
	stopped   bool
	// wantedAny maps every inheritable (CI and IO) wanted ACE (upper-cased
	// SDDL) to the targets that want it: an inherited adhibp ACE matching
	// one wanted on another target is adhibp's own grant inherited from
	// there. A non-inheritable wanted ACE never arrives by inheritance, so
	// it is not here.
	wantedAny map[string]map[ad.GUID]bool
}

func (c *comparer) run() {
	for _, p := range c.want.PSOs {
		if c.alive() {
			c.pso(p)
		}
	}
	for _, g := range c.want.Groups {
		if c.alive() {
			c.group(g)
		}
	}
	for _, g := range c.want.GMSAs {
		if c.alive() {
			c.gmsa(g)
		}
	}
	for _, t := range c.want.Targets {
		if c.alive() {
			c.target(t)
		}
	}
}

// alive reports whether the check may continue; a cancelled context ends it
// with one CheckError.
// inheritableSDDL reports whether an ACE string "(type;flags;...)" has
// both the CI and IO flags.
func inheritableSDDL(s string) bool {
	parts := strings.Split(strings.TrimPrefix(s, "("), ";")
	if len(parts) < 2 {
		return false
	}
	var ci, io bool
	for f := strings.ToUpper(parts[1]); len(f) >= 2; f = f[2:] {
		ci = ci || f[:2] == "CI"
		io = io || f[:2] == "IO"
	}
	return ci && io
}

func (c *comparer) alive() bool {
	if c.stopped {
		return false
	}
	if err := c.ctx.Err(); err != nil {
		c.errs = append(c.errs, CheckError{Row: stoppedRow, Detail: err.Error()})
		c.stopped = true
		return false
	}
	return true
}

func (c *comparer) add(f Finding) {
	f.Key = f.Kind + "|" + f.Object + "|" + f.Attribute
	if f.Attribute == "ace" || f.Attribute == "extra ace" || f.Attribute == "guard" {
		sddl := f.Found
		if f.Attribute == "ace" {
			sddl = f.Expected
		}
		f.Key += "|" + sddl
	}
	f.Hourly = true
	c.found[f.Key] = f
}

// readErr handles a read error for object g; it returns true when the
// caller must skip the rows that depend on the read.
func (c *comparer) readErr(g ad.GUID, kind, name, attr string, err error) bool {
	if err == nil {
		c.seen[g] = true
		return false
	}
	row := kind + " " + name + " " + attr
	switch {
	case errors.Is(err, ad.ErrNotFound) && c.invisible[g]:
		c.errs = append(c.errs, CheckError{Row: row, Detail: DetailNotReadable})
	case errors.Is(err, ad.ErrNotFound) && c.seen[g]:
		c.errs = append(c.errs, CheckError{Row: row, Detail: DetailNotFoundError})
	case errors.Is(err, ad.ErrNotFound):
		c.missing[g] = true
		c.add(Finding{Object: name, Attribute: "exists", Expected: "present", Found: "missing", Kind: kind})
	case errors.Is(err, ad.ErrNotReadable):
		c.seen[g] = true
		c.errs = append(c.errs, CheckError{Row: row, Detail: DetailNotReadable})
	default:
		c.errs = append(c.errs, CheckError{Row: row, Detail: err.Error()})
	}
	return true
}

// containerGranted reports whether the Password Settings Container's DACL
// holds, as explicit ACEs, every ACE desired state wants there (the sync
// identity's List Contents and Read Control).
func (c *comparer) containerGranted() (bool, error) {
	sd, err := c.readSD(c.want.PSOContainer)
	if err != nil {
		return false, err
	}
	if sd.DACL == nil {
		return true, nil // a NULL DACL grants everything; the target row reports it
	}
	have := map[string]bool{}
	for _, e := range sd.DACL.ACEs {
		if e.Raw == nil && e.Flags&ad.AceInherited == 0 {
			have[aceKey(e)] = true
		}
	}
	for _, t := range c.want.Targets {
		if t.GUID != c.want.PSOContainer {
			continue
		}
		for _, a := range t.ACEs {
			if !have[strings.ToUpper(a)] {
				return false, nil
			}
		}
	}
	return true, nil
}

func (c *comparer) readSD(g ad.GUID) (*ad.SecurityDescriptor, error) {
	if r, ok := c.sds[g]; ok {
		return r.sd, r.err
	}
	sd, err := c.r.ReadSDByGUID(c.ctx, g)
	c.sds[g] = sdResult{sd, err}
	return sd, err
}

func (c *comparer) pso(w PSOWant) {
	p, err := c.r.ReadPSOByGUID(c.ctx, w.GUID)
	if errors.Is(err, ad.ErrNotFound) && !c.seen[w.GUID] && c.want.PSOContainer != (ad.GUID{}) {
		// Not found may mean not visible: without List Contents on the
		// Password Settings Container the sync identity sees no PSO there.
		// It is a missing PSO only while the container still holds that
		// grant; otherwise its rows cannot be checked (and the container's
		// own row reports the grant missing).
		if granted, gerr := c.containerGranted(); !granted {
			detail := DetailNotReadable
			if gerr != nil && !errors.Is(gerr, ad.ErrNotFound) && !errors.Is(gerr, ad.ErrNotReadable) {
				detail = gerr.Error()
			}
			c.invisible[w.GUID] = true
			c.errs = append(c.errs, CheckError{Row: "pso " + w.Name + " exists", Detail: detail})
			return
		}
	}
	if c.readErr(w.GUID, "pso", w.Name, "settings", err) {
		return
	}
	if !strings.EqualFold(p.Name, w.Name) {
		c.add(Finding{Object: w.Name, Attribute: "name", Expected: w.Name, Found: p.Name, Kind: "pso"})
	}
	fields := slices.Clone(w.Fields)
	if !slices.Contains(fields, "precedence") {
		fields = append(fields, "precedence")
	}
	for _, f := range fields {
		wv, ok := psoValue(f, w.Settings)
		if !ok {
			c.errs = append(c.errs, CheckError{Row: "pso " + w.Name + " " + f, Detail: "unknown field"})
			continue
		}
		if lv, _ := psoValue(f, p.Settings); lv != wv && !c.stagedDue(w, f, p.Settings) {
			c.add(Finding{Object: w.Name, Attribute: f, Expected: FormatPSOValue(f, w.Settings),
				Found: FormatPSOValue(f, p.Settings), Kind: "pso", Adoptable: true})
		}
	}
	// Reversible encryption is never configurable: always compared, never
	// adoptable.
	if p.Settings.Reversible != w.Settings.Reversible {
		c.add(Finding{Object: w.Name, Attribute: "reversible", Expected: FormatPSOValue("reversible", w.Settings),
			Found: FormatPSOValue("reversible", p.Settings), Kind: "pso"})
	}
	// Compared by objectGUID: a moved or renamed group is the same link.
	wantG := map[ad.GUID]string{}
	var expected, found []string
	for _, a := range w.AppliesTo {
		wantG[a.GUID] = a.Name
		expected = append(expected, a.Name)
	}
	liveG := map[ad.GUID]bool{}
	same := len(p.AppliesToGUIDs) == len(p.AppliesTo)
	for i, dn := range p.AppliesTo {
		var g ad.GUID
		if i < len(p.AppliesToGUIDs) {
			g = p.AppliesToGUIDs[i]
		}
		name, ok := wantG[g]
		if !ok || g == (ad.GUID{}) {
			same, name = false, dn
		}
		liveG[g] = true
		found = append(found, name)
	}
	for g := range wantG {
		same = same && liveG[g]
	}
	if !same {
		c.add(Finding{Object: w.Name, Attribute: "applies_to", Expected: list(expected, "; "),
			Found: list(found, "; "), Kind: "pso"})
	}
}

// stagedDue reports whether live holds the value a staged change of w sets
// for field f whose due time has passed: the PSO service may have written
// it before apply records it (before due, the old value alone is desired).
func (c *comparer) stagedDue(w PSOWant, f string, live ad.PSOSettings) bool {
	for _, s := range w.Staged {
		if s.Attr == f && !s.Due.After(c.now) && FormatPSOValue(f, live) == s.Value {
			return true
		}
	}
	return false
}

func (c *comparer) group(w GroupWant) {
	a, err := c.r.ReadGroupAttrs(c.ctx, w.GUID)
	if !c.readErr(w.GUID, "group", w.Name, "attributes", err) {
		if !strings.EqualFold(a.Name, w.Name) {
			c.add(Finding{Object: w.Name, Attribute: "name", Expected: w.Name, Found: a.Name, Kind: "group"})
		}
		if a.GroupType != w.GroupType {
			c.add(Finding{Object: w.Name, Attribute: "group_type", Expected: strconv.Itoa(int(w.GroupType)),
				Found: strconv.Itoa(int(a.GroupType)), Kind: "group"})
		}
	}
	if c.missing[w.GUID] {
		return
	}
	sd, err := c.readSD(w.GUID)
	if c.readErr(w.GUID, "group", w.Name, "security_descriptor", err) {
		return
	}
	if !c.privileged(sd.Owner) {
		found := sd.Owner
		if found == "" {
			found = "none"
		}
		c.add(Finding{Object: w.Name, Attribute: "owner", Expected: expectTier0Owner, Found: found, Kind: "group"})
	}
	if sd.DACL == nil {
		c.add(Finding{Object: w.Name, Attribute: "guard", Expected: "none", Found: nullDACL, Kind: "group"})
		return
	}
	for _, e := range sd.DACL.ACEs {
		if found := c.guardHole(e); found != "" {
			c.add(Finding{Object: w.Name, Attribute: "guard", Expected: "none", Found: found, Kind: "group"})
		}
	}
}

func (c *comparer) privileged(sid string) bool { return IsPrivileged(sid, c.want.DomainAdminsSID) }

// IsPrivileged reports whether sid is a tier-0 trustee: SYSTEM; the
// built-in Administrators, Account, Server, Print or Backup Operators; the
// managed domain's Domain Admins (domainAdminsSID); or Domain Admins (512),
// Schema Admins (518), Enterprise Admins (519) or Group Policy Creator
// Owners (520) of the managed domain only (the domain prefix of
// domainAdminsSID). The same RIDs of another domain are not privileged, so
// this does not use ad.IsPrivilegedSID (RID-only). plan uses it for its
// guard warnings and changes, so drift and plan never disagree.
func IsPrivileged(sid, domainAdminsSID string) bool {
	switch strings.ToUpper(sid) {
	case "S-1-5-18", "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551":
		return true
	}
	if domainAdminsSID != "" && strings.EqualFold(sid, domainAdminsSID) {
		return true
	}
	prefix := domainPrefix(domainAdminsSID)
	if prefix == "" {
		return false
	}
	i := strings.LastIndex(sid, "-")
	if i < 0 || !strings.EqualFold(sid[:i], prefix) {
		return false
	}
	switch sid[i+1:] {
	case "512", "518", "519", "520":
		return true
	}
	return false
}

// domainPrefix returns sid without its last sub-authority, or "" when sid
// is not a domain account SID.
func domainPrefix(sid string) string {
	i := strings.LastIndex(sid, "-")
	if i < 0 || !strings.HasPrefix(strings.ToUpper(sid), "S-1-5-21-") {
		return ""
	}
	return sid[:i]
}

// attrMembership is the Membership property set (contains member).
var attrMembership = ad.MustGUID("bc0ac240-79a9-11d0-9020-00c04fc2d4cf")

// harmlessWriteTypes are object types whose WriteProperty/Self cannot
// change membership or security. Deliberately empty: any other object type
// (an unknown property, property set or validated write) is treated as a
// membership write.
var harmlessWriteTypes = map[ad.GUID]bool{}

// unparsed renders an ACE this package does not decode, for display.
func unparsed(e ad.ACE) string {
	return fmt.Sprintf("unparsed ACE type %#02x %x", e.Type, e.Raw)
}

func (c *comparer) guardHole(e ad.ACE) string {
	_, found := GuardHole(e, c.want.SyncSID, c.want.AuditSID, c.want.PSOSID, c.want.DomainAdminsSID)
	return found
}

// GuardHole reports whether e is an explicit ACE that lets a non-tier-0
// trustee other than the adhibp identities (syncSID, auditSID, psoSID; an
// empty SID matches nothing) change a managed group's membership, DACL or
// owner, and returns its display.
// Inherited ACEs (domain-wide delegations) and inherit-only ACEs (they
// grant nothing on the group itself) are ignored. An ACE this package
// cannot decode (callback types, application data) fails closed: its
// trustee cannot be ruled out. plan uses it for its guard warnings and
// changes.
func GuardHole(e ad.ACE, syncSID, auditSID, psoSID, domainAdminsSID string) (bool, string) {
	if e.Flags&(ad.AceInherited|ad.AceInheritOnly) != 0 {
		return false, ""
	}
	if e.Raw != nil {
		return true, unparsed(e)
	}
	if e.Type != ad.AceAccessAllowed && e.Type != ad.AceAccessAllowedObject {
		return false, ""
	}
	if IsPrivileged(e.SID, domainAdminsSID) || isSID(e.SID, syncSID) || isSID(e.SID, auditSID) || isSID(e.SID, psoSID) {
		return false, ""
	}
	if e.Mask&(ad.RightWriteDAC|ad.RightWriteOwner|ad.RightGenericAll|ad.RightGenericWrite) != 0 {
		return true, e.SDDL()
	}
	if e.Mask&(ad.RightDSWriteProperty|ad.RightDSSelf) != 0 {
		typed := e.Type == ad.AceAccessAllowedObject && e.ObjectFlags&ad.AceObjectTypePresent != 0
		if !typed || e.ObjectType == ad.AttrMember || e.ObjectType == attrMembership || !harmlessWriteTypes[e.ObjectType] {
			return true, e.SDDL()
		}
	}
	return false, ""
}

func isSID(sid, want string) bool { return want != "" && strings.EqualFold(sid, want) }

func (c *comparer) isAdhibp(sid string) bool {
	return isSID(sid, c.want.SyncSID) || isSID(sid, c.want.AuditSID) || isSID(sid, c.want.PSOSID)
}

// wantedElsewhere reports whether the inheritable ACE key is wanted on a
// target other than g.
func (c *comparer) wantedElsewhere(key string, g ad.GUID) bool {
	for t := range c.wantedAny[key] {
		if t != g {
			return true
		}
	}
	return false
}

// aceKey is the SDDL of e with the inherited marker cleared, upper-cased.
func aceKey(e ad.ACE) string {
	e.Flags &^= ad.AceInherited
	return strings.ToUpper(e.SDDL())
}

func (c *comparer) target(w TargetWant) {
	if c.missing[w.GUID] {
		return
	}
	sd, err := c.readSD(w.GUID)
	if c.readErr(w.GUID, "ace", w.Name, "security_descriptor", err) {
		return
	}
	var live []ad.ACE
	if sd.DACL != nil {
		live = sd.DACL.ACEs
	}
	// A wanted ACE is present only as an explicit ACE: an inherited copy
	// does not stand in for it (it comes from elsewhere and goes with it).
	have := map[string]bool{}
	for _, e := range live {
		if e.Raw == nil && e.Flags&ad.AceInherited == 0 {
			have[aceKey(e)] = true
		}
	}
	wanted := map[string]bool{}
	for _, s := range w.ACEs {
		wanted[strings.ToUpper(s)] = true
		if !have[strings.ToUpper(s)] {
			c.add(Finding{Object: w.Name, Attribute: "ace", Expected: s, Found: "missing", Kind: "ace"})
		}
	}
	for _, e := range live {
		switch {
		case e.Raw != nil:
			// Its trustee cannot be ruled out: fail closed on explicit ones.
			if e.Flags&ad.AceInherited == 0 {
				c.add(Finding{Object: w.Name, Attribute: "extra ace", Expected: "none", Found: unparsed(e), Kind: "ace"})
			}
		case !c.isAdhibp(e.SID):
		case e.Flags&ad.AceInherited == 0 && wanted[aceKey(e)]:
		case e.Flags&ad.AceInherited != 0 && c.wantedElsewhere(aceKey(e), w.GUID):
			// adhibp's own grant on another target, inherited here.
		default:
			c.add(Finding{Object: w.Name, Attribute: "extra ace", Expected: "none", Found: e.SDDL(), Kind: "ace"})
		}
	}
}

func (c *comparer) gmsa(w GMSAWant) {
	s, err := c.r.ReadGMSAState(c.ctx, w.GUID)
	if c.readErr(w.GUID, "gmsa", w.SAM, "state", err) {
		return
	}
	if !sameSet(w.Retrievers, s.Retrievers) || !s.RetrieversExact {
		found := list(s.Retrievers, ", ")
		if !s.RetrieversExact {
			found = "non-standard descriptor: " + found
		}
		c.add(Finding{Object: w.SAM, Attribute: "retrievers", Expected: list(w.Retrievers, ", "), Found: found, Kind: "gmsa"})
	}
	if !s.Enabled {
		c.add(Finding{Object: w.SAM, Attribute: "enabled", Expected: "true", Found: "false", Kind: "gmsa"})
	}
	if len(s.SPNs) > 0 {
		c.add(Finding{Object: w.SAM, Attribute: "spns", Expected: "none", Found: list(s.SPNs, ", "), Kind: "gmsa"})
	}
}

// sameSet compares two lists as case-insensitive sets.
func sameSet(a, b []string) bool {
	norm := func(s []string) []string {
		out := make([]string, 0, len(s))
		for _, x := range s {
			out = append(out, strings.ToUpper(x))
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

// list renders s sorted case-insensitively, or "none" when empty.
func list(s []string, sep string) string {
	if len(s) == 0 {
		return "none"
	}
	s = slices.Clone(s)
	slices.SortFunc(s, func(a, b string) int {
		if c := strings.Compare(strings.ToUpper(a), strings.ToUpper(b)); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	return strings.Join(s, sep)
}
