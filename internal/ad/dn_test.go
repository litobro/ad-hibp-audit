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

func TestParseExtendedDN(t *testing.T) {
	g, dn, err := parseExtendedDN("<GUID=00112233445566778899aabbccddeeff>;<SID=010500000000000515000000>;CN=G,DC=corp,DC=contoso,DC=com")
	if err != nil || dn != "CN=G,DC=corp,DC=contoso,DC=com" || g != (GUID{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}) {
		t.Fatalf("%v %q %v", g, dn, err)
	}
	if g, dn, err := parseExtendedDN("CN=G,DC=x"); err != nil || dn != "CN=G,DC=x" || g != (GUID{}) {
		t.Fatalf("plain: %v %q %v", g, dn, err)
	}
	if _, _, err := parseExtendedDN("<GUID=zz>;CN=G"); err == nil {
		t.Fatal("bad hex accepted")
	}
}
