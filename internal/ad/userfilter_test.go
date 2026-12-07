package ad

import "testing"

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
