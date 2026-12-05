package plan

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

func TestNormalizeSDDropsInheritedGroupAndAutoInherit(t *testing.T) {
	explicit := ad.ACE{Type: ad.AceAccessAllowed, Mask: 0x1f01ff, SID: "S-1-5-18"}
	full := &ad.SecurityDescriptor{Control: ad.SEDACLProtected | ad.SEDACLAutoInherited, Owner: "S-1-5-32-544", Group: "S-1-5-18",
		DACL: &ad.ACL{ACEs: []ad.ACE{explicit, {Type: ad.AceAccessAllowed, Flags: ad.AceInherited, Mask: 1, SID: "S-1-5-11"}}}}
	plain := &ad.SecurityDescriptor{Control: ad.SEDACLProtected, Owner: "S-1-5-32-544", DACL: &ad.ACL{ACEs: []ad.ACE{explicit}}}
	a, _ := full.Marshal()
	b, _ := plain.Marshal()
	na, err := normalizeSD(a, true)
	if err != nil {
		t.Fatal(err)
	}
	nb, _ := normalizeSD(b, true)
	if !bytes.Equal(na, nb) {
		t.Fatal("equivalent descriptors normalize differently")
	}
	noOwner, _ := normalizeSD(a, false)
	sd, _ := ad.ParseSD(noOwner)
	if sd.Owner != "" || !sd.DACLProtected() || len(sd.DACL.ACEs) != 1 {
		t.Fatalf("%+v", sd)
	}
}

func TestUntrustedWriters(t *testing.T) {
	sd := &ad.SecurityDescriptor{Control: 0, DACL: &ad.ACL{ACEs: []ad.ACE{
		{Type: ad.AceAccessAllowed, Mask: 0x1f01ff, SID: "S-1-5-32-544"},
		{Type: ad.AceAccessAllowed, Mask: 0x1200a9, SID: "S-1-5-32-545"},                                              // Users: read
		{Type: ad.AceAccessAllowed, Flags: ad.AceInheritOnly | ad.AceObjectInherit, Mask: 0x10000000, SID: "S-1-3-0"}, // CREATOR OWNER, inherit-only
		{Type: ad.AceAccessAllowed, Mask: 0x6, SID: "S-1-5-11"},                                                       // Authenticated Users: write
	}}}
	b, _ := sd.Marshal()
	got, err := untrustedWriters(b, false)
	if err != nil || !reflect.DeepEqual(got, []string{"S-1-5-11"}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestUntrustedWritersOwnerCallbackAndDeleteChild(t *testing.T) {
	sd := &ad.SecurityDescriptor{Owner: "S-1-5-21-1-2-3-1105", DACL: &ad.ACL{ACEs: []ad.ACE{
		{Type: ad.AceAccessAllowed, Mask: 0x1f01ff, SID: "S-1-5-32-544"},
		{Type: 0x09, Raw: []byte{0x09, 0, 8, 0, 0, 0, 0, 0}},                    // callback allow: undecodable
		{Type: ad.AceAccessAllowed, Mask: 0x40 | 0x1200a9, SID: "S-1-5-32-545"}, // Users: read + delete-child
	}}}
	b, _ := sd.Marshal()
	file, err := untrustedWriters(b, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"owner S-1-5-21-1-2-3-1105", "(undecoded allow entry, type 0x9)"}
	if !reflect.DeepEqual(file, want) {
		t.Fatalf("file: %v", file)
	}
	dir, _ := untrustedWriters(b, true)
	if !reflect.DeepEqual(dir, append(want, "S-1-5-32-545")) {
		t.Fatalf("dir: %v", dir)
	}
}
