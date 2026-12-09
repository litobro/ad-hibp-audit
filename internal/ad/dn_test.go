package ad

import "testing"

func TestCanonicalDN(t *testing.T) {
	a := CanonicalDN(`OU=Staff\, East,DC=corp,DC=contoso,DC=com`)
	for _, v := range []string{`ou=staff\2C East, DC=corp,DC=Contoso,DC=com`, `OU=Staff\, East , DC=corp,DC=contoso,DC=com`} {
		if got := CanonicalDN(v); got != a {
			t.Fatalf("%q → %q, want %q", v, got, a)
		}
	}
	if CanonicalDN("OU=A,DC=x") == CanonicalDN("OU=B,DC=x") {
		t.Fatal("distinct DNs equal")
	}
}
