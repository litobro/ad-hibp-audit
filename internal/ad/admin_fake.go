package ad

import (
	"context"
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
		adminCnt: map[string]bool{}, inexact: map[string]bool{}, ServerName: "dc1.corp.contoso.com"}
	f.AddOU(domainDN) // the domain head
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
	s := fmt.Sprintf("S-1-5-21-1000-2000-3000-%d", f.nextRID)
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
	f.ous[strings.ToLower(dn)] = fakeOU{dn, g}
	return g
}

// RemoveOU deletes an OU added with AddOU, as if it were deleted from the
// directory.
func (f *FakeAdmin) RemoveOU(dn string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.ous, strings.ToLower(dn))
}

// AddGroupNamed creates a group (CN = sAMAccountName = name) under parent
// and gives it a SID.
func (f *FakeAdmin) AddGroupNamed(name, parent string) GUID {
	g := f.Fake.AddGroup("CN=" + name + "," + parent)
	f.mu.Lock()
	f.newSID(name)
	f.mu.Unlock()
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
	f.psos[strings.ToLower(dn)] = p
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
	f.protected[strings.ToLower(dn)] = true
}

// SetSD stores a security descriptor for dn.
func (f *FakeAdmin) SetSD(dn string, sd *SecurityDescriptor) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sds[strings.ToLower(dn)] = sd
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
	f.adminCnt[strings.ToLower(dn)] = true
	f.mu.Unlock()
}

// SetGMSAInexact makes the gMSA's membership descriptor report drift
// (e.g. an extra deny ACE or the wrong mask) without changing its SIDs.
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
	return GroupInfo{SID: sid, AdminCount: f.adminCnt[strings.ToLower(dn)]}, nil
}

func cnOfDN(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	_, v, _ := strings.Cut(first, "=")
	return v
}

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
	c.RetrieversExact = !f.inexact[strings.ToLower(sam)]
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
		if strings.EqualFold(g.DN, dn) {
			g.Retrievers = slices.Clone(sids)
			delete(f.inexact, strings.ToLower(g.SAM))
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
	p, ok := f.psos[strings.ToLower(dn)]
	if !ok {
		return ErrNotFound
	}
	p.Settings = s
	f.changed[p.GUID]++
	f.AdminCalls = append(f.AdminCalls, "update-pso:"+p.Name)
	return nil
}

func (f *FakeAdmin) LinkPSO(_ context.Context, psoDN, groupDN string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.psos[strings.ToLower(psoDN)]
	if !ok {
		return ErrNotFound
	}
	for _, a := range p.AppliesTo {
		if strings.EqualFold(a, groupDN) {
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
	sd, ok := f.sds[strings.ToLower(dn)]
	if !ok {
		sd = &SecurityDescriptor{Control: SEDACLAutoInherited, Owner: "S-1-5-32-544", DACL: &ACL{Revision: aclRevisionDS}}
	}
	if f.protected[strings.ToLower(dn)] {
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
	if old, ok := f.sds[strings.ToLower(dn)]; ok {
		c.Owner, c.Group = old.Owner, old.Group
	}
	f.sds[strings.ToLower(dn)] = c
	f.changed[g]++
	f.AdminCalls = append(f.AdminCalls, "write-dacl:"+dn)
	return nil
}

func (f *FakeAdmin) ProtectedUnder(_ context.Context, baseDN string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	base := strings.ToLower(baseDN)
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
	l := strings.ToLower(dn)
	if o, ok := f.ous[l]; ok {
		f.mu.Unlock()
		return o.guid, nil
	}
	if p, ok := f.psos[l]; ok {
		f.mu.Unlock()
		return p.GUID, nil
	}
	for _, x := range f.gmsas {
		if strings.EqualFold(x.DN, dn) {
			f.mu.Unlock()
			return x.GUID, nil
		}
	}
	f.mu.Unlock()
	return f.Fake.GUIDOf(context.Background(), dn)
}
