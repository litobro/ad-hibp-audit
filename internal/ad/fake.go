package ad

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Fake is an in-memory Directory for tests. SearchUsers matches users by the
// DN suffix baseDN and ignores the LDAP filter text other than enabledOnly.
type Fake struct {
	mu          sync.Mutex
	users       map[GUID]*User
	groups      map[string]*fakeGroup // key: lowercased DN
	ous         map[string]GUID       // key: lowercased DN
	failAfter   int                   // entries a search may stream before failing; -1 = never fail
	denyPwd     map[GUID]bool
	denyUnexp   map[GUID]bool
	managedPw   map[string][]byte
	pdc         string
	rd          fakeReads
	nextGroupID byte
	// Calls records state-changing operations, e.g. "add:<dn>:<n>".
	Calls []string
}

type fakeGroup struct {
	guid    GUID
	dn      string
	members []GUID
	rid     uint32 // 0 = none
	builtin bool
}

var _ Directory = (*Fake)(nil)

func NewFake() *Fake {
	return &Fake{
		users: map[GUID]*User{}, groups: map[string]*fakeGroup{}, ous: map[string]GUID{},
		failAfter: -1, denyPwd: map[GUID]bool{}, denyUnexp: map[GUID]bool{}, managedPw: map[string][]byte{},
		pdc: "dc1.corp.contoso.com", rd: newFakeReads(),
	}
}

func (f *Fake) AddUser(u User) { f.mu.Lock(); defer f.mu.Unlock(); c := u; f.users[u.GUID] = &c }

// AddGroup creates a group and returns its generated GUID (first byte 0xF0+n).
func (f *Fake) AddGroup(dn string) GUID {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextGroupID++
	var g GUID
	g[0], g[1] = 0xF0, f.nextGroupID
	gr := &fakeGroup{guid: g, dn: dn}
	gr.rid, gr.builtin = wellKnownRID(dn)
	f.groups[CanonicalDN(dn)] = gr
	return g
}

// AddGroupRID adds a group with the given well-known RID wherever its DN is
// (for a group moved out of its default container).
func (f *Fake) AddGroupRID(dn string, builtin bool, rid uint32) GUID {
	g := f.AddGroup(dn)
	f.mu.Lock()
	defer f.mu.Unlock()
	gr := f.groups[CanonicalDN(dn)]
	gr.rid, gr.builtin = rid, builtin
	return g
}

var _ SIDGroupFinder = (*Fake)(nil)

func (f *Fake) GroupByRID(_ context.Context, builtin bool, rid uint32) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, gr := range f.groups {
		if gr.rid == rid && gr.builtin == builtin {
			return gr.dn, nil
		}
	}
	return "", ErrNotFound
}

// wellKnownRID gives the default-DN groups their RID, so tests that only
// know DNs keep working.
func wellKnownRID(dn string) (uint32, bool) {
	cn, rest, _ := strings.Cut(dn, ",")
	rest = strings.ToLower(rest)
	switch {
	case strings.HasPrefix(rest, "cn=users,"):
		return map[string]uint32{"cn=domain admins": 512, "cn=schema admins": 518, "cn=enterprise admins": 519}[strings.ToLower(cn)], false
	case strings.HasPrefix(rest, "cn=builtin,"):
		return map[string]uint32{"cn=administrators": 544, "cn=account operators": 548, "cn=server operators": 549, "cn=backup operators": 551}[strings.ToLower(cn)], true
	}
	return 0, false
}

// AddOU creates an organizational unit and returns its generated GUID
// (first byte 0xE0+n). It resolves by DN and GUID; SearchUsers already
// matches users by DN suffix.
func (f *Fake) AddOU(dn string) GUID {
	f.mu.Lock()
	defer f.mu.Unlock()
	var g GUID
	g[0], g[1] = 0xE0, byte(len(f.ous)+1)
	f.ous[CanonicalDN(dn)] = g
	return g
}

// AddMember adds a user or group GUID to a group, without batching or checks.
func (f *Fake) AddMember(groupDN string, member GUID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	gr := f.groups[CanonicalDN(groupDN)]
	gr.members = append(gr.members, member)
}

func (f *Fake) SetManagedPassword(sam string, blob []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.managedPw[strings.ToLower(sam)] = append([]byte(nil), blob...)
}

func (f *Fake) SetPDC(host string) { f.mu.Lock(); f.pdc = host; f.mu.Unlock() }

// FailSearchAfter simulates a paging error after n entries: any search that
// matches more than n entries fails with an error and returns no results.
func (f *Fake) FailSearchAfter(n int) { f.mu.Lock(); f.failAfter = n; f.mu.Unlock() }

// DenyPwdLastSet makes SetPwdLastSetNow and ExpirePasswordNow for g return
// ErrAccessDenied.
func (f *Fake) DenyPwdLastSet(g GUID) { f.mu.Lock(); f.denyPwd[g] = true; f.mu.Unlock() }

// AllowPwdLastSet undoes DenyPwdLastSet.
func (f *Fake) AllowPwdLastSet(g GUID) { f.mu.Lock(); delete(f.denyPwd, g); f.mu.Unlock() }

// DenyUnexpire makes SetPwdLastSetNow write 0 and then fail the -1, as AD
// does when the second write is refused.
func (f *Fake) DenyUnexpire(g GUID) { f.mu.Lock(); f.denyUnexp[g] = true; f.mu.Unlock() }

// checkSearch applies the injected paging failure to a result of n entries. Caller holds mu.
func (f *Fake) checkSearch(n int) error {
	if f.failAfter >= 0 && n > f.failAfter {
		return errors.New("fake: injected paging error")
	}
	return nil
}

func (f *Fake) ResolveGUID(_ context.Context, g GUID) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, ok := f.users[g]; ok {
		return u.DN, nil
	}
	for _, gr := range f.groups {
		if gr.guid == g {
			return gr.dn, nil
		}
	}
	for dn, og := range f.ous {
		if og == g {
			return dn, nil
		}
	}
	return "", ErrNotFound
}

// FindGroup matches sam against each group's leading CN (the fake has no
// separate sAMAccountName), case-insensitively.
func (f *Fake) FindGroup(_ context.Context, sam string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var found []string
	for _, gr := range f.groups {
		cn, _, _ := strings.Cut(gr.dn, ",")
		if strings.EqualFold(cn, "CN="+sam) {
			found = append(found, gr.dn)
		}
	}
	switch len(found) {
	case 0:
		return "", ErrNotFound
	case 1:
		return found[0], nil
	default:
		return "", fmt.Errorf("%w: %d groups named %q", ErrAmbiguous, len(found), sam)
	}
}

func (f *Fake) GUIDOf(_ context.Context, dn string) (GUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if CanonicalDN(u.DN) == CanonicalDN(dn) {
			return u.GUID, nil
		}
	}
	if gr, ok := f.groups[CanonicalDN(dn)]; ok {
		return gr.guid, nil
	}
	if g, ok := f.ous[CanonicalDN(dn)]; ok {
		return g, nil
	}
	return GUID{}, ErrNotFound
}

func (f *Fake) SearchUsers(_ context.Context, baseDN, _ string, enabledOnly bool) ([]User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []User
	for _, u := range f.users {
		if !strings.HasSuffix(CanonicalDN(u.DN), CanonicalDN(baseDN)) || (enabledOnly && !u.Enabled) {
			continue
		}
		out = append(out, *u)
	}
	if err := f.checkSearch(len(out)); err != nil {
		return nil, err
	}
	sortUsers(out)
	return out, nil
}

func (f *Fake) InChainUsers(_ context.Context, groupDN string) ([]User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	root, ok := f.groups[CanonicalDN(groupDN)]
	if !ok {
		return nil, ErrNotFound
	}
	seenGroups := map[GUID]bool{root.guid: true}
	var out []User
	seenUsers := map[GUID]bool{}
	queue := []*fakeGroup{root}
	for len(queue) > 0 {
		gr := queue[0]
		queue = queue[1:]
		for _, m := range gr.members {
			if u, ok := f.users[m]; ok {
				if !seenUsers[m] {
					seenUsers[m] = true
					out = append(out, *u)
				}
				continue
			}
			for _, sub := range f.groups {
				if sub.guid == m && !seenGroups[m] {
					seenGroups[m] = true
					queue = append(queue, sub)
				}
			}
		}
	}
	if err := f.checkSearch(len(out)); err != nil {
		return nil, err
	}
	sortUsers(out)
	return out, nil
}

func sortUsers(u []User) { sort.Slice(u, func(i, j int) bool { return u[i].SAM < u[j].SAM }) }

func (f *Fake) DirectMembers(_ context.Context, groupDN string) ([]GUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	gr, ok := f.groups[CanonicalDN(groupDN)]
	if !ok {
		return nil, ErrNotFound
	}
	if err := f.checkSearch(len(gr.members)); err != nil {
		return nil, err
	}
	return append([]GUID(nil), gr.members...), nil
}

func (f *Fake) AddMembers(_ context.Context, groupDN string, users []GUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	gr, ok := f.groups[CanonicalDN(groupDN)]
	if !ok {
		return ErrNotFound
	}
	have := map[GUID]bool{}
	for _, m := range gr.members {
		have[m] = true
	}
	for _, u := range users {
		if _, ok := f.users[u]; !ok {
			return fmt.Errorf("add member %x: %w", u[:], ErrNotFound)
		}
		if !have[u] {
			have[u] = true
			gr.members = append(gr.members, u)
		}
	}
	f.Calls = append(f.Calls, fmt.Sprintf("add:%s:%d", groupDN, len(users)))
	return nil
}

func (f *Fake) RemoveMembers(_ context.Context, groupDN string, users []GUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	gr, ok := f.groups[CanonicalDN(groupDN)]
	if !ok {
		return ErrNotFound
	}
	drop := map[GUID]bool{}
	for _, u := range users {
		drop[u] = true
	}
	kept := gr.members[:0]
	for _, m := range gr.members {
		if !drop[m] {
			kept = append(kept, m)
		}
	}
	gr.members = kept
	f.Calls = append(f.Calls, fmt.Sprintf("remove:%s:%d", groupDN, len(users)))
	return nil
}

func (f *Fake) SetPwdLastSetNow(_ context.Context, g GUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.denyPwd[g] {
		return ErrAccessDenied
	}
	u, ok := f.users[g]
	if !ok {
		return ErrNotFound
	}
	if f.denyUnexp[g] {
		u.PwdLastSet = 0
		f.Calls = append(f.Calls, "pwdlastset0")
		return ErrUnexpireFailed
	}
	u.PwdLastSet = time.Now().UnixNano()/100 + 116444736000000000
	f.Calls = append(f.Calls, "pwdlastset")
	return nil
}

func (f *Fake) ExpirePasswordNow(_ context.Context, g GUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.denyPwd[g] {
		return ErrAccessDenied
	}
	u, ok := f.users[g]
	if !ok {
		return ErrNotFound
	}
	u.PwdLastSet = 0
	f.Calls = append(f.Calls, "expirepwd")
	return nil
}

func (f *Fake) ReadUser(_ context.Context, g GUID) (User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[g]
	if !ok {
		return User{}, ErrNotFound
	}
	return *u, nil
}

func (f *Fake) ReadManagedPassword(_ context.Context, sam string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.managedPw[strings.ToLower(sam)]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), b...), nil
}

func (f *Fake) PDC(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pdc, nil
}

func (f *Fake) Close() error { return nil }

// fakeReads is the state behind the ObjectReader methods of Fake: objects
// keyed by GUID, plus attributes a test has hidden to simulate an
// unreadable attribute. The caller holds the owning mutex.
type fakeReads struct {
	psos   map[GUID]PSOInfo
	sds    map[GUID]*SecurityDescriptor
	groups map[GUID]GroupAttrs
	gmsas  map[GUID]GMSAState
	hidden map[GUID]map[string]bool
	// inexact marks gMSAs whose membership descriptor reads as not in the
	// standard form (GMSAState.RetrieversExact false). Default: exact.
	inexact map[GUID]bool
}

func newFakeReads() fakeReads {
	return fakeReads{psos: map[GUID]PSOInfo{}, sds: map[GUID]*SecurityDescriptor{}, groups: map[GUID]GroupAttrs{},
		gmsas: map[GUID]GMSAState{}, hidden: map[GUID]map[string]bool{}, inexact: map[GUID]bool{}}
}

// hiddenOf returns the first of attrs hidden on g, or "".
func (r *fakeReads) hiddenOf(g GUID, attrs ...string) string {
	for _, a := range attrs {
		if r.hidden[g][a] {
			return a
		}
	}
	return ""
}

func (r *fakeReads) hide(g GUID, attr string) {
	if r.hidden[g] == nil {
		r.hidden[g] = map[string]bool{}
	}
	r.hidden[g][attr] = true
}

func cloneSD(sd *SecurityDescriptor) (*SecurityDescriptor, error) {
	b, err := sd.Marshal()
	if err != nil {
		return nil, err
	}
	return ParseSD(b)
}

var _ ObjectReader = (*Fake)(nil)

// SetPSO stores the PSO that ReadPSOByGUID returns for g.
func (f *Fake) SetPSO(g GUID, p PSOInfo) { f.mu.Lock(); f.rd.psos[g] = p; f.mu.Unlock() }

// SetSD stores the descriptor that ReadSDByGUID returns for g.
func (f *Fake) SetSD(g GUID, sd *SecurityDescriptor) { f.mu.Lock(); f.rd.sds[g] = sd; f.mu.Unlock() }

// SetGroupAttrs stores the attributes that ReadGroupAttrs returns for g.
func (f *Fake) SetGroupAttrs(g GUID, a GroupAttrs) { f.mu.Lock(); f.rd.groups[g] = a; f.mu.Unlock() }

// SetGMSAState stores the state that ReadGMSAState returns for g.
func (f *Fake) SetGMSAState(g GUID, s GMSAState) { f.mu.Lock(); f.rd.gmsas[g] = s; f.mu.Unlock() }

// SetGMSAExact sets what ReadGMSAState reports as RetrieversExact for g
// (true unless set false here).
func (f *Fake) SetGMSAExact(g GUID, exact bool) {
	f.mu.Lock()
	if exact {
		delete(f.rd.inexact, g)
	} else {
		f.rd.inexact[g] = true
	}
	f.mu.Unlock()
}

// Hide makes reads of g report attr (an LDAP attribute name) as not readable.
func (f *Fake) Hide(g GUID, attr string) { f.mu.Lock(); f.rd.hide(g, attr); f.mu.Unlock() }

func (f *Fake) ReadPSOByGUID(_ context.Context, g GUID) (PSOInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.rd.psos[g]
	if !ok {
		return PSOInfo{}, ErrNotFound
	}
	if a := f.rd.hiddenOf(g, psoAttrNames...); a != "" {
		return PSOInfo{}, notReadable(a, p.DN)
	}
	p.AppliesTo = append([]string(nil), p.AppliesTo...)
	p.AppliesToGUIDs = nil
	for _, dn := range p.AppliesTo {
		p.AppliesToGUIDs = append(p.AppliesToGUIDs, f.guidOfLocked(dn))
	}
	return p, nil
}

// guidOfLocked resolves dn among every object of the fake, the zero GUID
// when none has it. The caller holds f.mu.
func (f *Fake) guidOfLocked(dn string) GUID {
	k := CanonicalDN(dn)
	for _, u := range f.users {
		if CanonicalDN(u.DN) == k {
			return u.GUID
		}
	}
	if gr, ok := f.groups[k]; ok {
		return gr.guid
	}
	if g, ok := f.ous[k]; ok {
		return g
	}
	for g, a := range f.rd.groups {
		if CanonicalDN(a.DN) == k {
			return g
		}
	}
	return GUID{}
}

// hiddenObject is the Hide attribute that makes an object invisible to
// Visible (as to an identity without List Contents on its parent).
const hiddenObject = "(object)"

// HideObject makes Visible report g as not found.
func (f *Fake) HideObject(g GUID) { f.Hide(g, hiddenObject) }

// Visible reports whether g is an object of this fake that is not hidden.
func (f *Fake) Visible(_ context.Context, g GUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rd.hiddenOf(g, hiddenObject) != "" {
		return ErrNotFound
	}
	_, u := f.users[g]
	_, p := f.rd.psos[g]
	_, sd := f.rd.sds[g]
	_, ga := f.rd.groups[g]
	_, gm := f.rd.gmsas[g]
	found := u || p || sd || ga || gm
	for _, gr := range f.groups {
		found = found || gr.guid == g
	}
	for _, og := range f.ous {
		found = found || og == g
	}
	if !found {
		return ErrNotFound
	}
	return nil
}

func (f *Fake) ReadSDByGUID(_ context.Context, g GUID) (*SecurityDescriptor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sd, ok := f.rd.sds[g]
	if !ok {
		return nil, ErrNotFound
	}
	if a := f.rd.hiddenOf(g, "nTSecurityDescriptor"); a != "" {
		return nil, notReadable(a, g.String())
	}
	return cloneSD(sd)
}

func (f *Fake) ReadGroupAttrs(_ context.Context, g GUID) (GroupAttrs, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.rd.groups[g]
	if !ok {
		return GroupAttrs{}, ErrNotFound
	}
	if h := f.rd.hiddenOf(g, "sAMAccountName", "groupType"); h != "" {
		return GroupAttrs{}, notReadable(h, a.DN)
	}
	return a, nil
}

func (f *Fake) ReadGMSAState(_ context.Context, g GUID) (GMSAState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.rd.gmsas[g]
	if !ok {
		return GMSAState{}, ErrNotFound
	}
	if h := f.rd.hiddenOf(g, "msDS-GroupMSAMembership", "userAccountControl"); h != "" {
		return GMSAState{}, notReadable(h, s.DN)
	}
	s.Retrievers = append([]string(nil), s.Retrievers...)
	s.SPNs = append([]string(nil), s.SPNs...)
	s.RetrieversExact = !f.rd.inexact[g]
	return s, nil
}
