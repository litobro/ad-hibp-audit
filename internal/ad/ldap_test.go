package ad

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func entry(dn string, attrs map[string][]string, guid []byte) *ldap.Entry {
	e := &ldap.Entry{DN: dn}
	for k, v := range attrs {
		e.Attributes = append(e.Attributes, &ldap.EntryAttribute{Name: k, Values: v, ByteValues: toBytes(v)})
	}
	if guid != nil {
		e.Attributes = append(e.Attributes, &ldap.EntryAttribute{Name: "objectGUID", ByteValues: [][]byte{guid}})
	}
	return e
}

func toBytes(v []string) [][]byte {
	var b [][]byte
	for _, s := range v {
		b = append(b, []byte(s))
	}
	return b
}

func guid16(b byte) []byte { x := make([]byte, 16); x[0] = b; return x }

func TestEntryToUserBits(t *testing.T) {
	cases := []struct {
		uac                      string
		enabled, neverExp, admin bool
		spn                      bool
	}{
		{"512", true, false, false, false},
		{"514", false, false, false, false},
		{"66048", true, true, true, true},    // 0x10200
		{"66050", false, true, false, false}, // 0x10202
	}
	for _, c := range cases {
		attrs := map[string][]string{"userAccountControl": {c.uac}, "pwdLastSet": {"133000000000000000"}, "sAMAccountName": {"u"}}
		if c.admin {
			attrs["adminCount"] = []string{"1"}
		}
		if c.spn {
			attrs["servicePrincipalName"] = []string{"http/x"}
		}
		u, err := entryToUser(entry("CN=u,DC=x", attrs, guid16(7)))
		if err != nil {
			t.Fatal(err)
		}
		if u.Enabled != c.enabled || u.PwdNeverExpires != c.neverExp || u.AdminCount != c.admin || u.HasSPN != c.spn {
			t.Errorf("uac %s: got %+v", c.uac, u)
		}
		if u.PwdLastSet != 133000000000000000 || u.SAM != "u" || u.GUID[0] != 7 || u.DN != "CN=u,DC=x" {
			t.Errorf("uac %s: fields %+v", c.uac, u)
		}
	}
}

func TestEntryToUserMissingOrBadAttrs(t *testing.T) {
	bad := []map[string][]string{
		{"pwdLastSet": {"0"}},                               // no UAC
		{"userAccountControl": {"zz"}, "pwdLastSet": {"0"}}, // garbled UAC
		{"userAccountControl": {"512"}},                     // no pwdLastSet
		{"userAccountControl": {"512"}, "pwdLastSet": {"x"}},
	}
	for i, a := range bad {
		if _, err := entryToUser(entry("CN=u,DC=x", a, guid16(1))); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
	if _, err := entryToUser(entry("CN=u", map[string][]string{"userAccountControl": {"512"}, "pwdLastSet": {"0"}}, []byte{1, 2})); err == nil {
		t.Error("short GUID: want error")
	}
}

func TestEntriesToUsersErrorReturnsNil(t *testing.T) {
	good := entry("CN=a", map[string][]string{"userAccountControl": {"512"}, "pwdLastSet": {"0"}}, guid16(1))
	badE := entry("CN=b", map[string][]string{"pwdLastSet": {"0"}}, guid16(2))
	if u, err := entriesToUsers([]*ldap.Entry{good, badE}); err == nil || u != nil {
		t.Fatalf("want (nil, err), got %v, %v", u, err)
	}
}

func TestGUIDFilter(t *testing.T) {
	var g GUID
	g[0], g[1], g[15] = 0x01, 0xab, 0xff
	want := `\01\ab` + strings.Repeat(`\00`, 13) + `\ff`
	if got := guidFilter(g); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestHostPort(t *testing.T) {
	for in, want := range map[string][2]string{
		"dc1.corp.contoso.com":      {"dc1.corp.contoso.com", "dc1.corp.contoso.com:636"},
		"dc1.corp.contoso.com:3269": {"dc1.corp.contoso.com", "dc1.corp.contoso.com:3269"},
	} {
		h, a := hostPort(in)
		if h != want[0] || a != want[1] {
			t.Errorf("%s: got %s %s", in, h, a)
		}
	}
}

func TestMapErr(t *testing.T) {
	if mapErr(nil) != nil {
		t.Fatal("nil")
	}
	if err := mapErr(ldap.NewError(50, errors.New("x"))); !errors.Is(err, ErrAccessDenied) {
		t.Errorf("50: %v", err)
	}
	if err := mapErr(ldap.NewError(32, errors.New("x"))); !errors.Is(err, ErrNotFound) {
		t.Errorf("32: %v", err)
	}
	other := mapErr(ldap.NewError(53, errors.New("x")))
	if errors.Is(other, ErrNotFound) || errors.Is(other, ErrAccessDenied) {
		t.Errorf("53 mapped: %v", other)
	}
}

func TestSelectMembers(t *testing.T) {
	a, b, c := g(1), g(2), g(3)
	have := map[GUID]bool{a: true}
	if got := selectMembers([]GUID{a, b, c}, have, false); len(got) != 2 || got[0] != b || got[1] != c {
		t.Errorf("add: %v", got)
	}
	if got := selectMembers([]GUID{a, b, c}, have, true); len(got) != 1 || got[0] != a {
		t.Errorf("remove: %v", got)
	}
}

func TestCheckPage(t *testing.T) {
	more := &ldap.SearchResult{Controls: []ldap.Control{&ldap.ControlPaging{PagingSize: 500, Cookie: []byte{1}}}}
	if c, err := checkPage(more); err != nil || len(c) != 1 {
		t.Errorf("more: %v %v", c, err)
	}
	last := &ldap.SearchResult{Controls: []ldap.Control{&ldap.ControlPaging{PagingSize: 500}}}
	if c, err := checkPage(last); err != nil || len(c) != 0 {
		t.Errorf("last: %v %v", c, err)
	}
	if _, err := checkPage(&ldap.SearchResult{}); err == nil {
		t.Error("missing paging control must error")
	}
	if _, err := checkPage(&ldap.SearchResult{Referrals: []string{"ldap://x"}, Controls: last.Controls}); err == nil {
		t.Error("referral must error")
	}
}

func TestSearchRequestCarriesDomainScope(t *testing.T) {
	req := searchRequest("DC=x", ldap.ScopeWholeSubtree, "(a=b)", []string{"a"}, ldap.NewControlPaging(pageSize))
	var paging, scope bool
	for _, c := range req.Controls {
		switch v := c.(type) {
		case *ldap.ControlPaging:
			paging = true
		case *ldap.ControlString:
			if v.ControlType == "1.2.840.113556.1.4.1339" && !v.Criticality && v.ControlValue == "" {
				scope = true
			}
		}
	}
	if !paging || !scope {
		t.Fatalf("paging=%v domainScope=%v", paging, scope)
	}
}

// TestReadUserFilterIsUsersOnly: ReadUser must not return a group, computer
// or gMSA. The audit reads rotate-group members by GUID, and a nested group
// read as a "user" with no enabled bit would be closed and removed.
func TestReadUserFilterIsUsersOnly(t *testing.T) {
	g := GUID{0x01, 0x02}
	f := readUserFilter(g)
	if !strings.Contains(f, "(objectCategory=person)(objectClass=user)") || !strings.Contains(f, "(objectGUID="+guidFilter(g)+")") {
		t.Fatalf("filter %q", f)
	}
}

func TestEntryToUserPasswordExpiry(t *testing.T) {
	base := map[string][]string{"userAccountControl": {"512"}, "pwdLastSet": {"133000000000000000"}}
	cases := []struct {
		val     []string // nil: attribute absent
		want    int64
		unknown bool
	}{
		{[]string{"134000000000000000"}, 134000000000000000, false},
		{[]string{"0"}, 0, false},
		{[]string{"9223372036854775807"}, 9223372036854775807, false},
		{nil, 0, true},
		{[]string{"zz"}, 0, true},
	}
	for i, c := range cases {
		attrs := map[string][]string{}
		for k, v := range base {
			attrs[k] = v
		}
		if c.val != nil {
			attrs["msDS-UserPasswordExpiryTimeComputed"] = c.val
		}
		u, err := entryToUser(entry("CN=u,DC=x", attrs, guid16(1)))
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if u.PwdExpiry != c.want || u.PwdExpiryUnknown != c.unknown {
			t.Errorf("case %d: expiry %d unknown %v, want %d %v", i, u.PwdExpiry, u.PwdExpiryUnknown, c.want, c.unknown)
		}
	}
	if !strings.Contains(userAttrList, "msDS-UserPasswordExpiryTimeComputed") {
		t.Error("user reads do not request msDS-UserPasswordExpiryTimeComputed")
	}
}

// fakeModify records the pwdLastSet values written and fails them from a
// script: errs[i] is the error for the i-th write (nil = success).
type fakeModify struct {
	vals []string
	errs []error
}

func (m *fakeModify) modify(req *ldap.ModifyRequest) error {
	i := len(m.vals)
	m.vals = append(m.vals, req.Changes[0].Modification.Vals[0])
	if i < len(m.errs) {
		return m.errs[i]
	}
	return nil
}

func TestRestartPwdClock(t *testing.T) {
	denied := ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied"))
	busy := ldap.NewError(ldap.LDAPResultBusy, errors.New("busy"))
	for _, c := range []struct {
		name      string
		errs      []error
		want      []string
		unexpire  bool // ErrUnexpireFailed
		otherFail bool // any other error
	}{
		{"ok", nil, []string{"0", "-1"}, false, false},
		{"zero refused: nothing else written", []error{denied}, []string{"0"}, false, true},
		{"-1 refused: no retry", []error{nil, denied}, []string{"0", "-1"}, true, false},
		{"-1 transient then ok: retried once", []error{nil, busy}, []string{"0", "-1", "-1"}, false, false},
		{"-1 fails twice", []error{nil, busy, busy}, []string{"0", "-1", "-1"}, true, false},
		{"-1 transient then refused", []error{nil, busy, denied}, []string{"0", "-1", "-1"}, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := &fakeModify{errs: c.errs}
			err := restartPwdClock(m.modify, "CN=u,DC=corp,DC=contoso,DC=com")
			if strings.Join(m.vals, ",") != strings.Join(c.want, ",") {
				t.Fatalf("writes %v, want %v", m.vals, c.want)
			}
			if got := errors.Is(err, ErrUnexpireFailed); got != c.unexpire {
				t.Fatalf("err %v: unexpire_failed=%v, want %v", err, got, c.unexpire)
			}
			if got := err != nil && !errors.Is(err, ErrUnexpireFailed); got != c.otherFail {
				t.Fatalf("err %v", err)
			}
		})
	}
}
