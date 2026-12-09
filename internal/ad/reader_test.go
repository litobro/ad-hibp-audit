package ad

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func mustSD(t *testing.T, sd *SecurityDescriptor) string {
	t.Helper()
	b, err := sd.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReadGMSAStateMissingAttributeNotReadable(t *testing.T) {
	e := ldap.NewEntry("CN=svc,CN=Managed Service Accounts,DC=corp,DC=contoso,DC=com", map[string][]string{
		"sAMAccountName": {"svc$"}, "userAccountControl": {"4096"},
	})
	_, err := parseGMSAState(e, false)
	if !errors.Is(err, ErrNotReadable) {
		t.Fatalf("err = %v, want ErrNotReadable", err)
	}
}

// The administrator's read takes an absent msDS-GroupMSAMembership as no
// retrievers (cleared), not as unreadable; userAccountControl stays required.
func TestReadGMSAStateAdminAbsentMembershipIsEmpty(t *testing.T) {
	e := ldap.NewEntry("CN=svc,CN=Managed Service Accounts,DC=corp,DC=contoso,DC=com", map[string][]string{
		"sAMAccountName": {"svc$"}, "userAccountControl": {"4096"},
	})
	st, err := parseGMSAState(e, true)
	if err != nil || len(st.Retrievers) != 0 || st.RetrieversExact || !st.Enabled {
		t.Fatalf("got %+v, %v", st, err)
	}
	e = ldap.NewEntry("CN=svc,DC=corp,DC=contoso,DC=com", map[string][]string{"sAMAccountName": {"svc$"}})
	if _, err := parseGMSAState(e, true); !errors.Is(err, ErrNotReadable) {
		t.Fatalf("err = %v, want ErrNotReadable", err)
	}
}

func TestReadSDMissingNotReadable(t *testing.T) {
	e := ldap.NewEntry("CN=x,DC=corp,DC=contoso,DC=com", map[string][]string{"cn": {"x"}})
	_, err := parseSDEntry(e)
	if !errors.Is(err, ErrNotReadable) {
		t.Fatalf("err = %v, want ErrNotReadable", err)
	}
}

func TestParseSDEntryOK(t *testing.T) {
	sd := &SecurityDescriptor{Owner: sidBuiltinAdmins, DACL: &ACL{Revision: aclRevisionDS}}
	e := ldap.NewEntry("CN=x", map[string][]string{"nTSecurityDescriptor": {mustSD(t, sd)}})
	got, err := parseSDEntry(e)
	if err != nil || got.Owner != sidBuiltinAdmins {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestParseGMSAEntryEnabledAndSPNs(t *testing.T) {
	m := mustSD(t, &SecurityDescriptor{Owner: sidBuiltinAdmins, DACL: &ACL{Revision: aclRevision,
		ACEs: []ACE{{Type: AceAccessAllowed, Mask: gmsaRetrieveMask, SID: "S-1-5-21-1-2-3-1100"}}}})
	mk := func(uac string) *ldap.Entry {
		return ldap.NewEntry("CN=svc,DC=corp,DC=contoso,DC=com", map[string][]string{
			"sAMAccountName": {"svc$"}, "userAccountControl": {uac},
			"msDS-GroupMSAMembership": {m},
			"servicePrincipalName":    {"HTTP/a.corp.contoso.com", "HTTP/a"},
		})
	}
	st, err := parseGMSAState(mk("4096"), false)
	if err != nil || !st.Enabled || st.SAM != "svc$" || st.DN == "" ||
		!slices.Equal(st.SPNs, []string{"HTTP/a.corp.contoso.com", "HTTP/a"}) ||
		!slices.Equal(st.Retrievers, []string{"S-1-5-21-1-2-3-1100"}) {
		t.Fatalf("got %+v, %v", st, err)
	}
	st, err = parseGMSAState(mk("4098"), false)
	if err != nil || st.Enabled {
		t.Fatalf("4098: got %+v, %v", st, err)
	}
}

func TestParsePSOEntryRoundTrip(t *testing.T) {
	s := PSOSettings{Precedence: 5, MinLength: 12, History: 24, Complexity: true}
	at := map[string][]string{"cn": {"p"}, "objectGUID": {string(make([]byte, 16))}, "msDS-PSOAppliesTo": {"CN=g"}}
	for k, v := range PSOAttributes(s) {
		at[k] = []string{v}
	}
	p, err := parsePSOEntry(ldap.NewEntry("CN=p", at))
	if err != nil || p.Settings != s || p.Name != "p" || !slices.Equal(p.AppliesTo, []string{"CN=g"}) {
		t.Fatalf("got %+v, %v", p, err)
	}
}

func TestParseGroupAttrsEntry(t *testing.T) {
	e := ldap.NewEntry("CN=g,DC=x", map[string][]string{"sAMAccountName": {"g"}, "groupType": {"-2147483646"}})
	g, err := parseGroupAttrs(e)
	if err != nil || g.GroupType != -2147483646 || g.Name != "g" || g.DN != "CN=g,DC=x" {
		t.Fatalf("got %+v, %v", g, err)
	}
	_, err = parseGroupAttrs(ldap.NewEntry("CN=g", map[string][]string{"sAMAccountName": {"g"}}))
	if !errors.Is(err, ErrNotReadable) {
		t.Fatalf("err = %v", err)
	}
}

func TestFakeAdminSetOwnerEnabledSPNs(t *testing.T) {
	ctx := context.Background()
	f := NewFakeAdmin("DC=corp,DC=contoso,DC=com")
	info := f.AddGMSA("svc", []string{"S-1-5-21-1-2-3-1100"})
	f.SetGMSAState(info.GUID, GMSAState{DN: info.DN, SAM: info.SAM, Retrievers: info.Retrievers, Enabled: true, SPNs: []string{"HTTP/a"}})
	f.SetSD(info.DN, &SecurityDescriptor{Owner: "S-1-5-21-1-2-3-500", DACL: &ACL{Revision: aclRevisionDS}})

	if err := f.SetOwner(ctx, info.DN, sidBuiltinAdmins); err != nil {
		t.Fatal(err)
	}
	sd, err := f.ReadSDByGUID(ctx, info.GUID)
	if err != nil || sd.Owner != sidBuiltinAdmins {
		t.Fatalf("owner: %+v, %v", sd, err)
	}
	if err := f.SetEnabled(ctx, info.DN, false); err != nil {
		t.Fatal(err)
	}
	if err := f.ClearSPNs(ctx, info.DN); err != nil {
		t.Fatal(err)
	}
	st, err := f.ReadGMSAState(ctx, info.GUID)
	if err != nil || st.Enabled || len(st.SPNs) != 0 {
		t.Fatalf("state: %+v, %v", st, err)
	}
	if err := f.SetEnabled(ctx, info.DN, true); err != nil {
		t.Fatal(err)
	}
	if st, _ = f.ReadGMSAState(ctx, info.GUID); !st.Enabled {
		t.Fatal("not re-enabled")
	}
	if err := f.SetOwner(ctx, "CN=gone,DC=x", sidBuiltinAdmins); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestFakeAdminReadersLiveAndHide(t *testing.T) {
	ctx := context.Background()
	f := NewFakeAdmin("DC=corp,DC=contoso,DC=com")
	s := PSOSettings{Precedence: 3, MinLength: 14}
	g := f.AddPSO("pso", s)
	p, err := f.ReadPSOByGUID(ctx, g)
	if err != nil || p.Settings != s || p.GUID != g {
		t.Fatalf("pso: %+v, %v", p, err)
	}
	s.MinLength = 20
	if err := f.UpdatePSO(ctx, p.DN, s); err != nil {
		t.Fatal(err)
	}
	if p, _ = f.ReadPSOByGUID(ctx, g); p.Settings.MinLength != 20 {
		t.Fatal("read is not live")
	}
	f.Hide(g, "msDS-MinimumPasswordLength")
	if _, err := f.ReadPSOByGUID(ctx, g); !errors.Is(err, ErrNotReadable) {
		t.Fatalf("hidden pso: %v", err)
	}
	if _, err := f.ReadPSOByGUID(ctx, GUID{9}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("gone: %v", err)
	}
	ga := f.AddGMSA("svc", nil)
	f.Hide(ga.GUID, "msDS-GroupMSAMembership")
	if _, err := f.ReadGMSAState(ctx, ga.GUID); !errors.Is(err, ErrNotReadable) {
		t.Fatalf("hidden gmsa: %v", err)
	}
}

func TestFakeReaders(t *testing.T) {
	ctx := context.Background()
	f := NewFake()
	g := GUID{1}
	f.SetPSO(g, PSOInfo{GUID: g, Name: "p"})
	f.SetSD(g, &SecurityDescriptor{Owner: sidBuiltinAdmins})
	f.SetGroupAttrs(g, GroupAttrs{DN: "CN=g", Name: "g", GroupType: -2147483646})
	f.SetGMSAState(g, GMSAState{DN: "CN=s", Enabled: true})
	if p, err := f.ReadPSOByGUID(ctx, g); err != nil || p.Name != "p" {
		t.Fatalf("%+v %v", p, err)
	}
	if sd, err := f.ReadSDByGUID(ctx, g); err != nil || sd.Owner != sidBuiltinAdmins {
		t.Fatalf("%+v %v", sd, err)
	}
	if a, err := f.ReadGroupAttrs(ctx, g); err != nil || a.Name != "g" {
		t.Fatalf("%+v %v", a, err)
	}
	if s, err := f.ReadGMSAState(ctx, g); err != nil || !s.Enabled {
		t.Fatalf("%+v %v", s, err)
	}
	f.Hide(g, "nTSecurityDescriptor")
	f.Hide(g, "groupType")
	if _, err := f.ReadSDByGUID(ctx, g); !errors.Is(err, ErrNotReadable) {
		t.Fatal(err)
	}
	if _, err := f.ReadGroupAttrs(ctx, g); !errors.Is(err, ErrNotReadable) {
		t.Fatal(err)
	}
	if _, err := f.ReadSDByGUID(ctx, GUID{7}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

var (
	_ ObjectReader = (*ldapDir)(nil)
	_ ObjectReader = (*Fake)(nil)
	_ ObjectReader = (*FakeAdmin)(nil)
)

func TestParseGMSAStateRetrieversExact(t *testing.T) {
	mk := func(sd *SecurityDescriptor) *ldap.Entry {
		return ldap.NewEntry("CN=svc,DC=corp,DC=contoso,DC=com", map[string][]string{
			"sAMAccountName": {"svc$"}, "userAccountControl": {"4096"},
			"msDS-GroupMSAMembership": {mustSD(t, sd)},
		})
	}
	ace := ACE{Type: AceAccessAllowed, Mask: gmsaRetrieveMask, SID: "S-1-5-21-1-2-3-1100"}
	st, err := parseGMSAState(mk(&SecurityDescriptor{Owner: sidBuiltinAdmins, DACL: &ACL{Revision: aclRevision, ACEs: []ACE{ace}}}), false)
	if err != nil || !st.RetrieversExact {
		t.Fatalf("exact: %+v, %v", st, err)
	}
	odd := ace
	odd.Mask = 0x10000000
	st, err = parseGMSAState(mk(&SecurityDescriptor{Owner: sidBuiltinAdmins, DACL: &ACL{Revision: aclRevision, ACEs: []ACE{odd}}}), false)
	if err != nil || st.RetrieversExact || !slices.Equal(st.Retrievers, []string{ace.SID}) {
		t.Fatalf("inexact: %+v, %v", st, err)
	}
}

func TestFakeGMSAExactDefaultAndSetter(t *testing.T) {
	ctx := context.Background()
	f := NewFake()
	g := GUID{7}
	f.SetGMSAState(g, GMSAState{DN: "CN=s", Enabled: true})
	if s, _ := f.ReadGMSAState(ctx, g); !s.RetrieversExact {
		t.Fatal("Fake default not exact")
	}
	f.SetGMSAExact(g, false)
	if s, _ := f.ReadGMSAState(ctx, g); s.RetrieversExact {
		t.Fatal("Fake SetGMSAExact(false) ignored")
	}
	f.SetGMSAExact(g, true)
	if s, _ := f.ReadGMSAState(ctx, g); !s.RetrieversExact {
		t.Fatal("Fake SetGMSAExact(true) ignored")
	}

	a := NewFakeAdmin("DC=corp,DC=contoso,DC=com")
	info := a.AddGMSA("svc", []string{"S-1-5-21-1-2-3-1100"})
	if s, _ := a.ReadGMSAState(ctx, info.GUID); !s.RetrieversExact {
		t.Fatal("FakeAdmin default not exact")
	}
	a.SetGMSAExact(info.GUID, false)
	if s, _ := a.ReadGMSAState(ctx, info.GUID); s.RetrieversExact {
		t.Fatal("FakeAdmin SetGMSAExact(false) ignored")
	}
	a.SetGMSAExact(info.GUID, true)
	a.SetGMSAInexact(info.SAM)
	if s, _ := a.ReadGMSAState(ctx, info.GUID); s.RetrieversExact {
		t.Fatal("FakeAdmin SetGMSAInexact ignored")
	}
}
