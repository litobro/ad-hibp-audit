package drift

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// Finding is one difference between the live state and the desired state.
type Finding struct {
	Object, Attribute, Expected, Found string
	// Key is Object + "|" + Attribute, plus "|" + the ACE SDDL for ace,
	// extra ace and guard rows: a stable id across checks.
	Key       string
	Kind      string // pso | group | ace | gmsa | service | path | logon-right | eventsource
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
	c := &comparer{ctx: ctx, want: want, r: r, found: map[string]Finding{},
		missing: map[ad.GUID]bool{}, seen: map[ad.GUID]bool{}, sds: map[ad.GUID]sdResult{}}
	c.run()
	_ = h         // host rows: Task 3
	_ = adminRows // host rows: Task 3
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
	want    Desired
	r       ad.ObjectReader
	found   map[string]Finding
	errs    []CheckError
	missing map[ad.GUID]bool // objects found missing: their other rows are skipped
	seen    map[ad.GUID]bool // objects read at least once in this check
	sds     map[ad.GUID]sdResult
	stopped bool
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
func (c *comparer) alive() bool {
	if c.stopped {
		return false
	}
	if err := c.ctx.Err(); err != nil {
		c.errs = append(c.errs, CheckError{Row: "drift check", Detail: err.Error()})
		c.stopped = true
		return false
	}
	return true
}

func (c *comparer) add(f Finding) {
	f.Key = f.Object + "|" + f.Attribute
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
		if lv, _ := psoValue(f, p.Settings); lv != wv {
			c.add(Finding{Object: w.Name, Attribute: f, Expected: FormatPSOValue(f, w.Settings),
				Found: FormatPSOValue(f, p.Settings), Kind: "pso", Adoptable: true})
		}
	}
	if !sameSet(w.AppliesTo, p.AppliesTo) {
		c.add(Finding{Object: w.Name, Attribute: "applies_to", Expected: list(w.AppliesTo, "; "),
			Found: list(p.AppliesTo, "; "), Kind: "pso"})
	}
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
		if c.isGuardHole(e) {
			c.add(Finding{Object: w.Name, Attribute: "guard", Expected: "none", Found: e.SDDL(), Kind: "group"})
		}
	}
}

// privileged reports whether sid is a tier-0 trustee: a privileged RID,
// SYSTEM, Administrators or the domain's Domain Admins.
func (c *comparer) privileged(sid string) bool {
	return ad.IsPrivilegedSID(sid) || sid == "S-1-5-18" || sid == "S-1-5-32-544" ||
		(c.want.DomainAdminsSID != "" && strings.EqualFold(sid, c.want.DomainAdminsSID))
}

// isGuardHole reports whether e is an explicit allow ACE that lets a
// non-tier-0 trustee other than the adhibp identities change the group's
// membership, DACL or owner. Inherited ACEs (domain-wide delegations) and
// inherit-only ACEs (they grant nothing on the group itself) are ignored.
func (c *comparer) isGuardHole(e ad.ACE) bool {
	if e.Raw != nil || e.Flags&(ad.AceInherited|ad.AceInheritOnly) != 0 {
		return false
	}
	if e.Type != ad.AceAccessAllowed && e.Type != ad.AceAccessAllowedObject {
		return false
	}
	if c.privileged(e.SID) || c.isAdhibp(e.SID) {
		return false
	}
	if e.Mask&(ad.RightWriteDAC|ad.RightWriteOwner|ad.RightGenericAll|ad.RightGenericWrite) != 0 {
		return true
	}
	if e.Mask&(ad.RightDSWriteProperty|ad.RightDSSelf) != 0 {
		noType := e.Type == ad.AceAccessAllowed || e.ObjectFlags&ad.AceObjectTypePresent == 0
		return noType || e.ObjectType == ad.AttrMember
	}
	return false
}

func (c *comparer) isAdhibp(sid string) bool {
	return (c.want.SyncSID != "" && strings.EqualFold(sid, c.want.SyncSID)) ||
		(c.want.AuditSID != "" && strings.EqualFold(sid, c.want.AuditSID))
}

// aceKey is the SDDL of e with the inherited marker cleared, upper-cased:
// a wanted ACE is present whether it is explicit or inherited.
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
	have := map[string]bool{}
	for _, e := range live {
		if e.Raw == nil {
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
		// Only explicit ACEs: an inherited one belongs to the object it is
		// set on, which is itself a target when adhibp granted it.
		if e.Raw != nil || e.Flags&ad.AceInherited != 0 || !c.isAdhibp(e.SID) || wanted[aceKey(e)] {
			continue
		}
		c.add(Finding{Object: w.Name, Attribute: "extra ace", Expected: "none", Found: e.SDDL(), Kind: "ace"})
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
