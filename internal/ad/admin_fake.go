package ad

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
)

// FakeAdmin is an in-memory Admin for tests. Directory reads and group
// membership come from the embedded Fake; gMSAs, PSOs, OUs, SIDs and
// security descriptors are held here. Every write bumps the target's
// whenChanged, as AD does.
type FakeAdmin struct {
	*Fake
	mu        sync.Mutex
	funcLevel int
	domainDN  string
	sids      map[string]string // lower sAMAccountName → SID
	gmsas     map[string]*GMSAInfo
	psos      map[string]*PSOInfo // lower DN
	ous       map[string]fakeOU   // lower DN
	sds       map[string]*SecurityDescriptor
	protected map[string]bool
	changed   map[GUID]int
	kds       []KDSKey
	nextRID   int
	nextID    byte
	failOn    map[string]error
	adminCnt  map[string]bool // lower group DN
	inexact   map[string]bool // lower gMSA sAMAccountName
	// noMembership marks gMSAs whose msDS-GroupMSAMembership is absent
	// (lower sAMAccountName), see ClearGMSAMembership.
	noMembership map[string]bool
	gmsaX        map[GUID]*gmsaExtra
	// ServerName is what Server returns.
	ServerName string
	// AdminCalls records writes, e.g. "create-group:CN=X,...".
	AdminCalls []string
}

var _ Admin = (*FakeAdmin)(nil)

type fakeOU struct {
	dn   string
	guid GUID
}

// NewFakeAdmin returns an empty domain named by domainDN.
func NewFakeAdmin(domainDN string) *FakeAdmin {
	f := &FakeAdmin{Fake: NewFake(), domainDN: domainDN, sids: map[string]string{}, gmsas: map[string]*GMSAInfo{},
		psos: map[string]*PSOInfo{}, ous: map[string]fakeOU{}, sds: map[string]*SecurityDescriptor{},
		protected: map[string]bool{}, changed: map[GUID]int{}, nextRID: 1100, failOn: map[string]error{},
		adminCnt: map[string]bool{}, inexact: map[string]bool{}, noMembership: map[string]bool{}, gmsaX: map[GUID]*gmsaExtra{}, ServerName: "dc1.corp.contoso.com"}
	f.AddOU(domainDN)               // the domain head
	f.AddOU(PSOContainer(domainDN)) // always present in AD
	return f
}

func (f *FakeAdmin) newGUID() GUID {
	f.nextID++
	var g GUID
	g[0], g[1] = 0xA0, f.nextID
	return g
}

func (f *FakeAdmin) newSID(sam string) string {
	f.nextRID++
	s := fmt.Sprintf("%s-%d", FakeDomainSID, f.nextRID)
	f.sids[strings.ToLower(sam)] = s
	return s
}

// AddPrincipal registers a sAMAccountName (computer, group, user) and returns its SID.
func (f *FakeAdmin) AddPrincipal(sam string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.newSID(sam)
}

// AddOU creates an OU (or container) and returns its GUID.
func (f *FakeAdmin) AddOU(dn string) GUID {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.newGUID()
	f.ous[CanonicalDN(dn)] = fakeOU{dn, g}
	return g
}

// RemoveOU deletes an OU added with AddOU, as if it were deleted from the
// directory.
func (f *FakeAdmin) RemoveOU(dn string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.ous, CanonicalDN(dn))
}

// AddGroupNamed creates a group (CN = sAMAccountName = name) under parent
// and gives it a SID.
func (f *FakeAdmin) AddGroupNamed(name, parent string) GUID {
	dn := "CN=" + name + "," + parent
	g := f.Fake.AddGroup(dn)
	f.mu.Lock()
	f.newSID(name)
	f.mu.Unlock()
	// A global security group, as CreateGroup makes it.
	f.Fake.SetGroupAttrs(g, GroupAttrs{DN: dn, Name: name, GroupType: groupTypeGlobalSecurity})
	return g
}

// AddGMSA creates a gMSA with the given retriever SIDs.
func (f *FakeAdmin) AddGMSA(name string, retrievers []string) GMSAInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addGMSA(GMSASpec{Name: name, ParentDN: "CN=Managed Service Accounts," + f.domainDN, Retrievers: retrievers})
}

func (f *FakeAdmin) addGMSA(s GMSASpec) GMSAInfo {
	sam := s.Name + "$"
	info := &GMSAInfo{GUID: f.newGUID(), DN: "CN=" + s.Name + "," + s.ParentDN, SAM: sam, DNSHostName: s.DNSHostName,
		Retrievers: slices.Clone(s.Retrievers)}
	info.SID = f.newSID(sam)
	f.gmsas[strings.ToLower(sam)] = info
	return *info
}

// AddPSO creates a PSO.
func (f *FakeAdmin) AddPSO(name string, s PSOSettings, appliesTo ...string) GUID {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addPSO(name, s, appliesTo)
}

func (f *FakeAdmin) addPSO(name string, s PSOSettings, appliesTo []string) GUID {
	dn := "CN=" + name + "," + PSOContainer(f.domainDN)
	p := &PSOInfo{GUID: f.newGUID(), DN: dn, Name: name, Settings: s, AppliesTo: slices.Clone(appliesTo)}
	f.psos[CanonicalDN(dn)] = p
	return p.GUID
}

// SetDomainFunctionality sets the level DomainFunctionality reports (default 7).
func (f *FakeAdmin) SetDomainFunctionality(n int) { f.mu.Lock(); f.funcLevel = n; f.mu.Unlock() }

// DomainFunctionality returns the configured level.
func (f *FakeAdmin) DomainFunctionality(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.funcLevel == 0 {
		return 7, nil
	}
	return f.funcLevel, nil
}

// SetKDSKeys replaces the KDS root keys.
func (f *FakeAdmin) SetKDSKeys(k ...KDSKey) { f.mu.Lock(); f.kds = k; f.mu.Unlock() }

// SetProtected marks dn's DACL as blocking inheritance.
func (f *FakeAdmin) SetProtected(dn string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.protected[CanonicalDN(dn)] = true
}

// SetSD stores a security descriptor for dn.
func (f *FakeAdmin) SetSD(dn string, sd *SecurityDescriptor) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sds[CanonicalDN(dn)] = sd
}

// Touch simulates an out-of-band change to the object.
func (f *FakeAdmin) Touch(g GUID) { f.mu.Lock(); f.changed[g]++; f.mu.Unlock() }

// FailOn makes the named operation (e.g. "CreatePSO") return err.
func (f *FakeAdmin) FailOn(op string, err error) { f.mu.Lock(); f.failOn[op] = err; f.mu.Unlock() }

func (f *FakeAdmin) fail(op string) error { return f.failOn[op] }

func (f *FakeAdmin) DomainDN() string { return f.domainDN }

func (f *FakeAdmin) Server() string { f.mu.Lock(); defer f.mu.Unlock(); return f.ServerName }

// SetAdminCount marks a group as protected by AdminSDHolder.
func (f *FakeAdmin) SetAdminCount(dn string) {
	f.mu.Lock()
	f.adminCnt[CanonicalDN(dn)] = true
	f.mu.Unlock()
}

// SetGMSAInexact makes the gMSA's membership descriptor report drift
// (e.g. an extra deny ACE or the wrong mask) without changing its SIDs.
// ClearGMSAMembership removes msDS-GroupMSAMembership from a gMSA, as
// clearing PrincipalsAllowedToRetrieveManagedPassword does: FindGMSA and
// ReadGMSAStateAdmin then read no retrievers (not in apply's form), and
// ReadGMSAState reports the attribute as not readable, as LDAP does for an
// absent attribute. SetGMSARetrievers writes it again.
func (f *FakeAdmin) ClearGMSAMembership(sam string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if g, ok := f.gmsas[strings.ToLower(sam)]; ok {
		g.Retrievers = nil
		f.noMembership[strings.ToLower(sam)] = true
	}
}

func (f *FakeAdmin) SetGMSAInexact(sam string) {
	f.mu.Lock()
	f.inexact[strings.ToLower(sam)] = true
	f.mu.Unlock()
}

// SetSIDFor overrides the SID of a sAMAccountName (e.g. a privileged RID).
func (f *FakeAdmin) SetSIDFor(sam, sid string) {
	f.mu.Lock()
	f.sids[strings.ToLower(sam)] = sid
	f.mu.Unlock()
}

func (f *FakeAdmin) ReadGroup(ctx context.Context, dn string) (GroupInfo, error) {
	if _, err := f.Fake.GUIDOf(ctx, dn); err != nil {
		return GroupInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	sid, ok := f.sids[strings.ToLower(cnOfDN(dn))]
	if !ok {
		return GroupInfo{}, fmt.Errorf("fake: no SID for %s", dn)
	}
	return GroupInfo{SID: sid, AdminCount: f.adminCnt[CanonicalDN(dn)]}, nil
}

func cnOfDN(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	_, v, _ := strings.Cut(first, "=")
	return v
}

// FakeDomainSID is the domain SID of every FakeAdmin; the SIDs it hands
// out are below it.
const FakeDomainSID = "S-1-5-21-1000-2000-3000"

// DomainSID returns FakeDomainSID.
func (f *FakeAdmin) DomainSID(context.Context) (string, error) { return FakeDomainSID, nil }

func (f *FakeAdmin) SIDOf(_ context.Context, sam string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.sids[strings.ToLower(sam)]; ok {
		return s, nil
	}
	return "", ErrNotFound
}

func (f *FakeAdmin) KDSRootKeys(context.Context) ([]KDSKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.kds), nil
}

func (f *FakeAdmin) FindGMSA(_ context.Context, sam string) (GMSAInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g, ok := f.gmsas[strings.ToLower(sam)]
	if !ok {
		return GMSAInfo{}, ErrNotFound
	}
	c := *g
	c.Retrievers = slices.Clone(g.Retrievers)
	c.RetrieversExact = !f.inexact[strings.ToLower(sam)] && !f.noMembership[strings.ToLower(sam)]
	return c, nil
}

func (f *FakeAdmin) CreateGMSA(_ context.Context, s GMSASpec) (GUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("CreateGMSA"); err != nil {
		return GUID{}, err
	}
	if _, ok := f.gmsas[strings.ToLower(s.Name+"$")]; ok {
		return GUID{}, fmt.Errorf("fake: gMSA %s exists", s.Name)
	}
	f.AdminCalls = append(f.AdminCalls, "create-gmsa:"+s.Name)
	return f.addGMSA(s).GUID, nil
}

func (f *FakeAdmin) SetGMSARetrievers(_ context.Context, dn string, sids []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, g := range f.gmsas {
		if CanonicalDN(g.DN) == CanonicalDN(dn) {
			g.Retrievers = slices.Clone(sids)
			delete(f.inexact, strings.ToLower(g.SAM))
			delete(f.noMembership, strings.ToLower(g.SAM))
			f.changed[g.GUID]++
			f.AdminCalls = append(f.AdminCalls, "set-retrievers:"+g.SAM)
			return nil
		}
	}
	return ErrNotFound
}

func (f *FakeAdmin) CreateGroup(_ context.Context, name, parentDN string) (GUID, error) {
	if err := f.fail("CreateGroup"); err != nil {
		return GUID{}, err
	}
	if _, err := f.Fake.FindGroup(context.Background(), name); err == nil {
		return GUID{}, fmt.Errorf("fake: group %s exists", name)
	}
	g := f.AddGroupNamed(name, parentDN)
	f.mu.Lock()
	f.AdminCalls = append(f.AdminCalls, "create-group:"+name)
	f.mu.Unlock()
	return g, nil
}

func (f *FakeAdmin) ListPSOs(context.Context) ([]PSOInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []PSOInfo
	for _, p := range f.psos {
		c := *p
		c.AppliesTo = slices.Clone(p.AppliesTo)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DN < out[j].DN })
	return out, nil
}

func (f *FakeAdmin) CreatePSO(_ context.Context, name string, s PSOSettings, appliesTo []string) (GUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("CreatePSO"); err != nil {
		return GUID{}, err
	}
	f.AdminCalls = append(f.AdminCalls, "create-pso:"+name)
	return f.addPSO(name, s, appliesTo), nil
}

func (f *FakeAdmin) UpdatePSO(_ context.Context, dn string, s PSOSettings) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.psos[CanonicalDN(dn)]
	if !ok {
		return ErrNotFound
	}
	p.Settings = s
	f.changed[p.GUID]++
	f.AdminCalls = append(f.AdminCalls, "update-pso:"+p.Name)
	return nil
}

// UpdatePSOSettings replaces only the named attributes of the PSO.
func (f *FakeAdmin) UpdatePSOSettings(_ context.Context, dn string, s PSOSettings, attrs []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("UpdatePSOSettings"); err != nil {
		return err
	}
	p, ok := f.psos[CanonicalDN(dn)]
	if !ok {
		return ErrNotFound
	}
	m, err := mergeStageable(p.Settings, s, attrs)
	if err != nil {
		return err
	}
	p.Settings = m
	f.changed[p.GUID]++
	f.AdminCalls = append(f.AdminCalls, "update-pso-settings:"+p.Name)
	return nil
}

func (f *FakeAdmin) LinkPSO(_ context.Context, psoDN, groupDN string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.psos[CanonicalDN(psoDN)]
	if !ok {
		return ErrNotFound
	}
	for _, a := range p.AppliesTo {
		if CanonicalDN(a) == CanonicalDN(groupDN) {
			return nil
		}
	}
	p.AppliesTo = append(p.AppliesTo, groupDN)
	f.changed[p.GUID]++
	f.AdminCalls = append(f.AdminCalls, "link-pso:"+p.Name)
	return nil
}

func (f *FakeAdmin) ReadSD(_ context.Context, dn string) (*SecurityDescriptor, error) {
	if _, err := f.guidOf(dn); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	sd, ok := f.sds[CanonicalDN(dn)]
	if !ok {
		sd = &SecurityDescriptor{Control: SEDACLAutoInherited, Owner: "S-1-5-32-544", DACL: &ACL{Revision: aclRevisionDS}}
	}
	if f.protected[CanonicalDN(dn)] {
		sd.Control |= SEDACLProtected
	}
	b, err := sd.Marshal()
	if err != nil {
		return nil, err
	}
	return ParseSD(b) // a deep copy
}

func (f *FakeAdmin) WriteDACL(_ context.Context, dn string, sd *SecurityDescriptor) error {
	g, err := f.guidOf(dn)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("WriteDACL"); err != nil {
		return err
	}
	b, err := sd.Marshal()
	if err != nil {
		return err
	}
	c, _ := ParseSD(b)
	c.Owner, c.Group = "S-1-5-32-544", ""
	if old, ok := f.sds[CanonicalDN(dn)]; ok {
		c.Owner, c.Group = old.Owner, old.Group
	}
	f.sds[CanonicalDN(dn)] = c
	f.changed[g]++
	f.AdminCalls = append(f.AdminCalls, "write-dacl:"+dn)
	return nil
}

func (f *FakeAdmin) ProtectedUnder(_ context.Context, baseDN string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	base := CanonicalDN(baseDN)
	for dn := range f.protected {
		if dn == base || strings.HasSuffix(dn, ","+base) {
			out = append(out, dn)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (f *FakeAdmin) WhenChanged(_ context.Context, g GUID) (string, error) {
	if _, err := f.ResolveGUID(context.Background(), g); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return fmt.Sprintf("20261204%06d.0Z", f.changed[g]), nil
}

// ResolveGUID also knows gMSAs, PSOs and OUs.
func (f *FakeAdmin) ResolveGUID(ctx context.Context, g GUID) (string, error) {
	f.mu.Lock()
	for _, x := range f.gmsas {
		if x.GUID == g {
			f.mu.Unlock()
			return x.DN, nil
		}
	}
	for _, p := range f.psos {
		if p.GUID == g {
			f.mu.Unlock()
			return p.DN, nil
		}
	}
	for _, o := range f.ous {
		if o.guid == g {
			f.mu.Unlock()
			return o.dn, nil
		}
	}
	f.mu.Unlock()
	return f.Fake.ResolveGUID(ctx, g)
}

// GUIDOf also knows gMSAs, PSOs and OUs.
func (f *FakeAdmin) GUIDOf(ctx context.Context, dn string) (GUID, error) {
	if g, err := f.guidOf(dn); err == nil {
		return g, nil
	}
	return f.Fake.GUIDOf(ctx, dn)
}

func (f *FakeAdmin) guidOf(dn string) (GUID, error) {
	f.mu.Lock()
	l := CanonicalDN(dn)
	if o, ok := f.ous[l]; ok {
		f.mu.Unlock()
		return o.guid, nil
	}
	if p, ok := f.psos[l]; ok {
		f.mu.Unlock()
		return p.GUID, nil
	}
	for _, x := range f.gmsas {
		if CanonicalDN(x.DN) == CanonicalDN(dn) {
			f.mu.Unlock()
			return x.GUID, nil
		}
	}
	f.mu.Unlock()
	return f.Fake.GUIDOf(context.Background(), dn)
}

// gmsaExtra is the gMSA state Admin writes change beyond GMSAInfo.
type gmsaExtra struct {
	disabled bool
	spns     []string
}

var (
	_ ObjectReader      = (*FakeAdmin)(nil)
	_ PSOSettingsWriter = (*FakeAdmin)(nil)
)

// SetPSO stores p as the PSO with GUID g (replacing a PSO with that GUID).
func (f *FakeAdmin) SetPSO(g GUID, p PSOInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, x := range f.psos {
		if x.GUID == g {
			delete(f.psos, k)
		}
	}
	p.GUID = g
	c := p
	f.psos[CanonicalDN(p.DN)] = &c
}

// SetSDByGUID stores the descriptor ReadSDByGUID returns for g, when the
// object has no SD stored by DN (SetSD).
func (f *FakeAdmin) SetSDByGUID(g GUID, sd *SecurityDescriptor) { f.Fake.SetSD(g, sd) }

// SetGMSAState sets a gMSA's retrievers, enabled flag and SPNs. For a GUID
// that is not a gMSA of this fake it stores the state for ReadGMSAState only.
func (f *FakeAdmin) SetGMSAState(g GUID, s GMSAState) {
	f.mu.Lock()
	for _, x := range f.gmsas {
		if x.GUID == g {
			x.Retrievers = slices.Clone(s.Retrievers)
			f.gmsaX[g] = &gmsaExtra{disabled: !s.Enabled, spns: slices.Clone(s.SPNs)}
			f.mu.Unlock()
			return
		}
	}
	f.mu.Unlock()
	f.Fake.SetGMSAState(g, s)
}

func (f *FakeAdmin) hiddenAttr(g GUID, attrs ...string) string {
	f.Fake.mu.Lock()
	defer f.Fake.mu.Unlock()
	return f.Fake.rd.hiddenOf(g, attrs...)
}

func (f *FakeAdmin) ReadPSOByGUID(ctx context.Context, g GUID) (PSOInfo, error) {
	f.mu.Lock()
	if err := f.fail("ReadPSOByGUID"); err != nil {
		f.mu.Unlock()
		return PSOInfo{}, err
	}
	var found *PSOInfo
	for _, p := range f.psos {
		if p.GUID == g {
			c := *p
			c.AppliesTo = slices.Clone(p.AppliesTo)
			found = &c
		}
	}
	f.mu.Unlock()
	if found == nil {
		return f.Fake.ReadPSOByGUID(ctx, g)
	}
	if a := f.hiddenAttr(g, psoAttrNames...); a != "" {
		return PSOInfo{}, notReadable(a, found.DN)
	}
	found.AppliesToGUIDs = nil
	for _, dn := range found.AppliesTo {
		ag, _ := f.GUIDOf(ctx, dn)
		found.AppliesToGUIDs = append(found.AppliesToGUIDs, ag)
	}
	return *found, nil
}

// RemovePSO deletes the PSO with objectGUID g, as if deleted by hand.
func (f *FakeAdmin) RemovePSO(g GUID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, p := range f.psos {
		if p.GUID == g {
			delete(f.psos, k)
		}
	}
}

// RemoveGroup deletes a group, as if deleted by hand: its DN, SID name and
// links go with it.
func (f *FakeAdmin) RemoveGroup(dn string) {
	f.Fake.mu.Lock()
	gr := f.Fake.groups[CanonicalDN(dn)]
	delete(f.Fake.groups, CanonicalDN(dn))
	if gr != nil {
		delete(f.Fake.rd.groups, gr.guid)
	}
	f.Fake.mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sids, strings.ToLower(cnOfDN(dn)))
	delete(f.sds, CanonicalDN(dn))
	for _, p := range f.psos {
		kept := p.AppliesTo[:0]
		for _, a := range p.AppliesTo {
			if CanonicalDN(a) != CanonicalDN(dn) {
				kept = append(kept, a)
			}
		}
		p.AppliesTo = kept
	}
}

// RemoveGMSA deletes a gMSA (sAMAccountName with $), as if deleted by
// hand. ACEs naming its SID stay where they are, as in AD.
func (f *FakeAdmin) RemoveGMSA(sam string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if g, ok := f.gmsas[strings.ToLower(sam)]; ok {
		delete(f.sds, CanonicalDN(g.DN))
		delete(f.gmsaX, g.GUID)
	}
	delete(f.gmsas, strings.ToLower(sam))
	delete(f.sids, strings.ToLower(sam))
}

// RenameGroup renames a group (CN and sAMAccountName) in place: same
// objectGUID and SID, new DN; linked PSOs follow. It returns the new DN.
func (f *FakeAdmin) RenameGroup(dn, newName string) string {
	f.Fake.mu.Lock()
	gr := f.Fake.groups[CanonicalDN(dn)]
	_, rest, _ := strings.Cut(gr.dn, ",")
	oldName := cnOfDN(gr.dn)
	newDN := "CN=" + newName + "," + rest
	delete(f.Fake.groups, CanonicalDN(dn))
	gr.dn = newDN
	f.Fake.groups[CanonicalDN(newDN)] = gr
	if a, ok := f.Fake.rd.groups[gr.guid]; ok {
		a.DN, a.Name = newDN, newName
		f.Fake.rd.groups[gr.guid] = a
	}
	f.Fake.mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	if sid, ok := f.sids[strings.ToLower(oldName)]; ok {
		delete(f.sids, strings.ToLower(oldName))
		f.sids[strings.ToLower(newName)] = sid
	}
	if sd, ok := f.sds[CanonicalDN(dn)]; ok {
		delete(f.sds, CanonicalDN(dn))
		f.sds[CanonicalDN(newDN)] = sd
	}
	for _, p := range f.psos {
		for i, a := range p.AppliesTo {
			if CanonicalDN(a) == CanonicalDN(dn) {
				p.AppliesTo[i] = newDN
			}
		}
	}
	return newDN
}

// MoveGroup moves a group to newParent, as AD does: same objectGUID, new
// DN, and every PSO linked to it (msDS-PSOAppliesTo) follows the move.
// It returns the new DN.
func (f *FakeAdmin) MoveGroup(dn, newParent string) string {
	f.Fake.mu.Lock()
	gr := f.Fake.groups[CanonicalDN(dn)]
	first, _, _ := strings.Cut(gr.dn, ",")
	newDN := first + "," + newParent
	delete(f.Fake.groups, CanonicalDN(dn))
	gr.dn = newDN
	f.Fake.groups[CanonicalDN(newDN)] = gr
	if a, ok := f.Fake.rd.groups[gr.guid]; ok {
		a.DN = newDN
		f.Fake.rd.groups[gr.guid] = a
	}
	f.Fake.mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	if sd, ok := f.sds[CanonicalDN(dn)]; ok {
		delete(f.sds, CanonicalDN(dn))
		f.sds[CanonicalDN(newDN)] = sd
	}
	for _, p := range f.psos {
		for i, a := range p.AppliesTo {
			if CanonicalDN(a) == CanonicalDN(dn) {
				p.AppliesTo[i] = newDN
			}
		}
	}
	return newDN
}

func (f *FakeAdmin) ReadSDByGUID(ctx context.Context, g GUID) (*SecurityDescriptor, error) {
	dn, err := f.ResolveGUID(ctx, g)
	if err != nil {
		if sd, err2 := f.Fake.ReadSDByGUID(ctx, g); err2 == nil || !errors.Is(err2, ErrNotFound) {
			return sd, err2
		}
		return nil, err
	}
	if a := f.hiddenAttr(g, "nTSecurityDescriptor"); a != "" {
		return nil, notReadable(a, dn)
	}
	sd, err := f.ReadSD(ctx, dn)
	if err != nil {
		return nil, err
	}
	sd.SACL = nil
	sd.Group = ""
	return sd, nil
}

func (f *FakeAdmin) ReadGMSAState(ctx context.Context, g GUID) (GMSAState, error) {
	return f.readGMSAState(ctx, g, false)
}

// ReadGMSAStateAdmin is ReadGMSAState with an absent msDS-GroupMSAMembership
// read as no retrievers.
func (f *FakeAdmin) ReadGMSAStateAdmin(ctx context.Context, g GUID) (GMSAState, error) {
	return f.readGMSAState(ctx, g, true)
}

func (f *FakeAdmin) readGMSAState(ctx context.Context, g GUID, absentIsEmpty bool) (GMSAState, error) {
	f.mu.Lock()
	var st *GMSAState
	absent := false
	for _, x := range f.gmsas {
		if x.GUID == g {
			st = &GMSAState{DN: x.DN, SAM: x.SAM, Retrievers: slices.Clone(x.Retrievers), Enabled: true,
				RetrieversExact: !f.inexact[strings.ToLower(x.SAM)]}
			if e := f.gmsaX[g]; e != nil {
				st.Enabled, st.SPNs = !e.disabled, slices.Clone(e.spns)
			}
			absent = f.noMembership[strings.ToLower(x.SAM)]
		}
	}
	f.mu.Unlock()
	if st == nil {
		return f.Fake.ReadGMSAState(ctx, g)
	}
	if a := f.hiddenAttr(g, "msDS-GroupMSAMembership", "userAccountControl"); a != "" {
		return GMSAState{}, notReadable(a, st.DN)
	}
	if absent {
		if !absentIsEmpty {
			return GMSAState{}, notReadable("msDS-GroupMSAMembership", st.DN)
		}
		st.Retrievers, st.RetrieversExact = nil, false
	}
	f.Fake.mu.Lock()
	if f.Fake.rd.inexact[g] {
		st.RetrieversExact = false
	}
	f.Fake.mu.Unlock()
	return *st, nil
}

// gmsaByDN returns the gMSA with this DN; the caller holds f.mu.
func (f *FakeAdmin) gmsaByDN(dn string) *GMSAInfo {
	for _, g := range f.gmsas {
		if CanonicalDN(g.DN) == CanonicalDN(dn) {
			return g
		}
	}
	return nil
}

func (f *FakeAdmin) SetOwner(ctx context.Context, dn, sid string) error {
	g, err := f.guidOf(dn)
	if err != nil {
		return err
	}
	sd, err := f.ReadSD(ctx, dn)
	if err != nil {
		return err
	}
	sd.Owner = sid
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("SetOwner"); err != nil {
		return err
	}
	f.sds[CanonicalDN(dn)] = sd
	f.changed[g]++
	f.AdminCalls = append(f.AdminCalls, "set-owner:"+dn)
	return nil
}

func (f *FakeAdmin) SetEnabled(_ context.Context, dn string, enabled bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("SetEnabled"); err != nil {
		return err
	}
	g := f.gmsaByDN(dn)
	if g == nil {
		return ErrNotFound
	}
	x := f.gmsaX[g.GUID]
	if x == nil {
		x = &gmsaExtra{}
		f.gmsaX[g.GUID] = x
	}
	x.disabled = !enabled
	f.changed[g.GUID]++
	f.AdminCalls = append(f.AdminCalls, fmt.Sprintf("set-enabled:%s:%t", dn, enabled))
	return nil
}

func (f *FakeAdmin) ClearSPNs(_ context.Context, dn string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("ClearSPNs"); err != nil {
		return err
	}
	g := f.gmsaByDN(dn)
	if g == nil {
		return ErrNotFound
	}
	x := f.gmsaX[g.GUID]
	if x == nil {
		x = &gmsaExtra{}
		f.gmsaX[g.GUID] = x
	}
	x.spns = nil
	f.changed[g.GUID]++
	f.AdminCalls = append(f.AdminCalls, "clear-spns:"+dn)
	return nil
}
