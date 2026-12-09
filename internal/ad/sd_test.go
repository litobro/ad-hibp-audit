package ad

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// gmsaMembershipHex is O:BAD:(A;;0xf01ff;;;S-1-5-21-1-2-3-1104), the shape
// of msDS-GroupMSAMembership, laid out as Windows does: header, owner, DACL.
const gmsaMembershipHex = "01000480" + "14000000" + "00000000" + "00000000" + "24000000" +
	"01020000000000052000000020020000" +
	"02002c0001000000" +
	"00002400" + "ff010f00" + "01050000000000051500000001000000020000000300000050040000"

func TestParseSDKnownVector(t *testing.T) {
	b, _ := hex.DecodeString(gmsaMembershipHex)
	sd, err := ParseSD(b)
	if err != nil {
		t.Fatal(err)
	}
	if sd.Owner != "S-1-5-32-544" || sd.Group != "" || sd.DACL == nil || len(sd.DACL.ACEs) != 1 {
		t.Fatalf("parsed %+v", sd)
	}
	a := sd.DACL.ACEs[0]
	if a.Type != AceAccessAllowed || a.Mask != 0xf01ff || a.SID != "S-1-5-21-1-2-3-1104" {
		t.Fatalf("ace %+v", a)
	}
	out, err := sd.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, b) {
		t.Fatalf("round trip\n got %x\nwant %x", out, b)
	}
}

func TestSDRoundTripObjectACEsAndRaw(t *testing.T) {
	repl := MustGUID("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")
	user := MustGUID("bf967aba-0de6-11d0-a285-00aa003049e2")
	sd := &SecurityDescriptor{
		Control: SEDACLProtected | SEDACLAutoInherited,
		Owner:   "S-1-5-32-544", Group: "S-1-5-18",
		SACL: mustACL(t, &ACL{Revision: 2, ACEs: []ACE{{Type: AceSystemAudit, Flags: 0xC0, Mask: 0x10000, SID: "S-1-1-0"}}}),
		DACL: &ACL{Revision: 4, ACEs: []ACE{
			{Type: AceAccessDenied, Mask: 0x10000, SID: "S-1-1-0"},
			{Type: AceAccessAllowedObject, Mask: RightDSControlAccess, ObjectFlags: AceObjectTypePresent, ObjectType: repl, SID: "S-1-5-21-9-8-7-500"},
			{Type: AceAccessAllowedObject, Flags: AceContainerInherit | AceInheritOnly, Mask: RightDSWriteProperty,
				ObjectFlags: AceObjectTypePresent | AceInheritedObjectTypePresent, ObjectType: repl, InheritedObjectType: user, SID: "S-1-5-21-9-8-7-1105"},
			{Type: 0x11, Flags: 0, Raw: []byte{0x11, 0, 12, 0, 1, 2, 3, 4, 5, 6, 7, 8}}, // mandatory label: opaque
			{Type: AceAccessAllowed, Flags: AceInherited | AceContainerInherit, Mask: 0x20094, SID: "S-1-5-11"},
		}},
	}
	b, err := sd.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseSD(b)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := back.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, b2) {
		t.Fatalf("not stable:\n%x\n%x", b, b2)
	}
	if back.Owner != sd.Owner || back.Group != sd.Group || !back.DACLProtected() || len(back.DACL.ACEs) != 5 {
		t.Fatalf("back %+v", back)
	}
	if got := back.DACL.ACEs[2]; got.ObjectType != repl || got.InheritedObjectType != user || got.SID != "S-1-5-21-9-8-7-1105" {
		t.Fatalf("object ace %+v", got)
	}
	if back.DACL.ACEs[3].Raw == nil {
		t.Fatal("unknown ACE type was decoded instead of kept raw")
	}
}

func mustACL(t *testing.T, a *ACL) []byte {
	t.Helper()
	b, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWithAddedACECanonical(t *testing.T) {
	want := ACE{Type: AceAccessAllowedObject, Mask: RightDSWriteProperty, ObjectFlags: AceObjectTypePresent,
		ObjectType: MustGUID("bf9679c0-0de6-11d0-a285-00aa003049e2"), SID: "S-1-5-21-1-2-3-4000"}
	sd := &SecurityDescriptor{Control: SEDACLAutoInherited, DACL: &ACL{ACEs: []ACE{
		{Type: AceAccessDenied, Mask: 1, SID: "S-1-1-0"},
		{Type: AceAccessAllowed, Mask: 2, SID: "S-1-5-18"},
		{Type: AceAccessAllowed, Flags: AceInherited, Mask: 4, SID: "S-1-5-11"},
	}}}
	if sd.HasACE(want) {
		t.Fatal("HasACE true before add")
	}
	out, err := sd.WithAddedACE(want)
	if err != nil {
		t.Fatal(err)
	}
	if out.Owner != "" || out.Group != "" || out.SACL != nil {
		t.Fatal("write-back descriptor must carry the DACL only")
	}
	got := out.DACL.ACEs
	if len(got) != 3 || got[0].Type != AceAccessDenied || !got[1].Matches(want) || got[2].SID != "S-1-5-18" {
		t.Fatalf("order %+v", got)
	}
	if !out.HasACE(want) {
		t.Fatal("HasACE false after add")
	}
	// An inherited copy of the same ACE counts as present.
	inh := want
	inh.Flags |= AceInherited
	if !(&SecurityDescriptor{DACL: &ACL{ACEs: []ACE{inh}}}).HasACE(want) {
		t.Fatal("inherited copy not matched")
	}
	// A narrower mask does not.
	narrow := want
	narrow.Mask = RightDSReadProperty
	if (&SecurityDescriptor{DACL: &ACL{ACEs: []ACE{narrow}}}).HasACE(want) {
		t.Fatal("narrower ACE matched")
	}
}

func TestParseSDRejectsMalformed(t *testing.T) {
	good, _ := hex.DecodeString(gmsaMembershipHex)
	cases := map[string][]byte{
		"empty":         nil,
		"short":         good[:10],
		"owner offset":  patch(good, 4, 0xff),
		"dacl offset":   patch(good, 16, 0xf0),
		"acl size":      patch(good, 0x24+2, 0xff),
		"ace size":      patch(good, 0x2c+2, 0xff),
		"ace count":     patch(good, 0x24+4, 0x09),
		"sid subauth":   patch(good, 0x34+1, 0x0f),
		"not self-rel":  patch(good, 3, 0x00),
		"truncated sid": good[:len(good)-2],
	}
	for name, b := range cases {
		if _, err := ParseSD(b); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func patch(b []byte, i int, v byte) []byte {
	c := append([]byte(nil), b...)
	c[i] = v
	return c
}

func FuzzParseSD(f *testing.F) {
	good, _ := hex.DecodeString(gmsaMembershipHex)
	f.Add(good)
	f.Fuzz(func(t *testing.T, b []byte) {
		sd, err := ParseSD(b)
		if err != nil {
			return
		}
		out, err := sd.Marshal()
		if err != nil {
			return
		}
		back, err := ParseSD(out)
		if err != nil {
			t.Fatalf("re-parse of own output failed: %v", err)
		}
		again, err := back.Marshal()
		if err != nil || !bytes.Equal(out, again) {
			t.Fatalf("unstable round trip")
		}
	})
}

func TestSIDAndGUIDStrings(t *testing.T) {
	for _, s := range []string{"S-1-5-32-544", "S-1-5-21-3623811015-3361044348-30300820-1013", "S-1-1-0", "S-1-5-18"} {
		b, err := SIDBytes(s)
		if err != nil {
			t.Fatal(err)
		}
		back, n, err := ParseSID(b)
		if err != nil || back != s || n != len(b) {
			t.Fatalf("%s → %s (%d, %v)", s, back, n, err)
		}
	}
	for _, bad := range []string{"", "S-1", "X-1-5", "S-1-5-abc", "S-2-5-18"} {
		if _, err := SIDBytes(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	g := MustGUID("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")
	if g[0] != 0xaa || g[3] != 0x11 || g[4] != 0x07 || g[8] != 0xf7 {
		t.Fatalf("byte order %x", g[:])
	}
	if g.String() != "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" {
		t.Fatal(g.String())
	}
	if !strings.Contains((ACE{Type: AceAccessAllowedObject, Mask: RightDSControlAccess, ObjectFlags: AceObjectTypePresent, ObjectType: g, SID: "S-1-5-18"}).SDDL(),
		"(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-18)") {
		t.Fatal("SDDL render")
	}
}

func TestWithAddedACERefusesNullDACL(t *testing.T) {
	if _, err := (&SecurityDescriptor{}).WithAddedACE(ACE{Type: AceAccessAllowed, Mask: 1, SID: "S-1-5-18"}); !errors.Is(err, ErrNilDACL) {
		t.Fatalf("err = %v", err)
	}
}

func TestWithAddedACECallbackDenyCountsAsDeny(t *testing.T) {
	for _, typ := range []byte{0x0A, 0x0C} {
		cb := ACE{Type: typ, Raw: []byte{typ, 0, 8, 0, 1, 0, 0, 0}}
		sd := &SecurityDescriptor{DACL: &ACL{ACEs: []ACE{cb, {Type: AceAccessAllowed, Mask: 2, SID: "S-1-5-18"}}}}
		out, err := sd.WithAddedACE(ACE{Type: AceAccessAllowed, Mask: 1, SID: "S-1-5-11"})
		if err != nil {
			t.Fatal(err)
		}
		if out.DACL.ACEs[0].Type != typ || out.DACL.ACEs[1].SID != "S-1-5-11" {
			t.Errorf("type %#x: new ACE not placed after the callback deny: %+v", typ, out.DACL.ACEs)
		}
	}
}

// 0x10 is SYSTEM_ALARM_CALLBACK_OBJECT, not a deny: an allow goes before it.
func TestWithAddedACEType0x10IsNotDeny(t *testing.T) {
	sd := &SecurityDescriptor{DACL: &ACL{ACEs: []ACE{{Type: 0x10, Raw: []byte{0x10, 0, 8, 0, 1, 0, 0, 0}}}}}
	out, err := sd.WithAddedACE(ACE{Type: AceAccessAllowed, Mask: 1, SID: "S-1-5-11"})
	if err != nil || out.DACL.ACEs[0].SID != "S-1-5-11" {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestWithoutACE(t *testing.T) {
	sid := "S-1-5-21-1-2-3-1105"
	want := ACE{Type: AceAccessAllowedObject, Mask: RightDSControlAccess, ObjectFlags: AceObjectTypePresent, ObjectType: RightReplGetChanges, SID: sid}
	broader := want
	broader.Mask |= RightDSWriteProperty
	inherited := want
	inherited.Flags = AceInherited
	other := ACE{Type: AceAccessAllowed, Mask: RightGenericRead, SID: sid}
	sd := &SecurityDescriptor{Control: SEDACLProtected, Owner: "S-1-5-32-544", DACL: &ACL{Revision: aclRevisionDS,
		ACEs: []ACE{other, want, broader, inherited, want}}}
	out, n, err := sd.WithoutACE(want)
	if err != nil || n != 2 {
		t.Fatalf("removed %d, err %v", n, err)
	}
	if len(out.DACL.ACEs) != 2 || !out.DACL.ACEs[0].Equal(other) || !out.DACL.ACEs[1].Equal(broader) || out.Control&SEDACLProtected == 0 || out.Owner != "" {
		t.Fatalf("out %+v", out)
	}
	if _, n, _ := sd.WithoutACE(ACE{Type: AceAccessAllowed, Mask: RightGenericRead, SID: "S-1-5-21-1-2-3-9"}); n != 0 {
		t.Fatal("removed an ACE of another trustee")
	}
	if _, _, err := (&SecurityDescriptor{}).WithoutACE(want); err != ErrNilDACL {
		t.Fatalf("NULL DACL: %v", err)
	}
	raw := ACE{Type: 0x0B, Raw: []byte{0x0B, 0, 8, 0, 1, 2, 3, 4}}
	if !raw.Equal(ACE{Raw: []byte{0x0B, 0, 8, 0, 1, 2, 3, 4}}) || raw.Equal(want) {
		t.Fatal("raw ACE equality")
	}
}
