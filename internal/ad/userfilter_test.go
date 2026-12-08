package ad

import (
	"testing"

	ldap "github.com/go-ldap/ldap/v3"
)

// SearchUsers must only ever return user objects: an empty or narrow caller
// filter used to match the base OU itself (and any non-user object), which
// then failed to parse as a user.
func TestUserSearchFilter(t *testing.T) {
	cases := []struct {
		filter  string
		enabled bool
		want    string
	}{
		{"", false, "(&(objectCategory=person)(objectClass=user))"},
		{"", true, "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"},
		{"(sAMAccountName=bob)", false, "(&(objectCategory=person)(objectClass=user)(sAMAccountName=bob))"},
		{"(&(objectCategory=person)(objectClass=user))", true, "(&(objectCategory=person)(objectClass=user)(&(objectCategory=person)(objectClass=user))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"},
	}
	for _, c := range cases {
		if got := userSearchFilter(c.filter, c.enabled); got != c.want {
			t.Errorf("userSearchFilter(%q, %v) = %s, want %s", c.filter, c.enabled, got, c.want)
		}
	}
}

func TestEntriesToUsersSkipping(t *testing.T) {
	g := make([]byte, 16)
	g[0] = 1
	good := ldap.NewEntry("CN=a,DC=x", map[string][]string{"sAMAccountName": {"a"}, "userAccountControl": {"512"}, "pwdLastSet": {"1"}})
	good.Attributes = append(good.Attributes, &ldap.EntryAttribute{Name: "objectGUID", Values: []string{string(g)}, ByteValues: [][]byte{g}})
	hidden := ldap.NewEntry("CN=hidden,DC=x", map[string][]string{"sAMAccountName": {"hidden"}})
	hidden.Attributes = append(hidden.Attributes, &ldap.EntryAttribute{Name: "objectGUID", Values: []string{string(g)}, ByteValues: [][]byte{g}})
	us, skipped := entriesToUsersSkipping([]*ldap.Entry{good, hidden})
	if len(us) != 1 || us[0].SAM != "a" || len(skipped) != 1 || skipped[0].DN != "CN=hidden,DC=x" || !skipped[0].HasGUID {
		t.Fatalf("users %v skipped %v", us, skipped)
	}
}
