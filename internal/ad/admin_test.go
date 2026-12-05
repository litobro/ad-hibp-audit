package ad

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

func TestEncodeInterval(t *testing.T) {
	cases := []struct {
		d     time.Duration
		never bool
		want  string
	}{
		{14 * 24 * time.Hour, true, "-12096000000000"},
		{15 * time.Minute, false, "-9000000000"},
		{0, true, "-9223372036854775808"},
		{0, false, "0"},
	}
	for _, c := range cases {
		if got := EncodeInterval(c.d, c.never); got != c.want {
			t.Errorf("EncodeInterval(%v,%v) = %s, want %s", c.d, c.never, got, c.want)
		}
		back, err := DecodeInterval(c.want)
		if err != nil || back != c.d {
			t.Errorf("DecodeInterval(%s) = %v, %v", c.want, back, err)
		}
	}
	if _, err := DecodeInterval("5"); err == nil {
		t.Error("positive interval accepted")
	}
}

func TestPSOAttributesRoundTrip(t *testing.T) {
	s := PSOSettings{Precedence: 10, MinLength: 15, History: 24, MaxAge: 14 * 24 * time.Hour,
		LockoutThreshold: 10, LockoutDuration: 15 * time.Minute, LockoutWindow: 15 * time.Minute}
	attrs := PSOAttributes(s)
	if attrs["msDS-MaximumPasswordAge"] != "-12096000000000" || attrs["msDS-MinimumPasswordAge"] != "0" ||
		attrs["msDS-PasswordReversibleEncryptionEnabled"] != "FALSE" {
		t.Fatalf("attrs %v", attrs)
	}
	back, err := ParsePSOAttributes(func(n string) string { return attrs[n] })
	if err != nil || !reflect.DeepEqual(back, s) {
		t.Fatalf("back %+v, %v", back, err)
	}
	if _, err := ParsePSOAttributes(func(string) string { return "" }); err == nil {
		t.Fatal("empty attributes accepted")
	}
}

func TestGMSAMembershipSD(t *testing.T) {
	sids := []string{"S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1104"}
	b, err := GMSAMembershipSD(sids)
	if err != nil {
		t.Fatal(err)
	}
	got, err := GMSARetrievers(b)
	if err != nil || !reflect.DeepEqual(got, sids) {
		t.Fatalf("got %v, %v", got, err)
	}
	sd, _ := ParseSD(b)
	if sd.Owner != "S-1-5-32-544" || sd.DACL.ACEs[0].Mask != 0xF01FF {
		t.Fatalf("sd %+v", sd)
	}
}

func TestSDFlagsControlEncoding(t *testing.T) {
	c := sdFlagsControl(secInfoDACL).(*ldap.ControlString)
	if c.ControlType != "1.2.840.113556.1.4.801" || c.ControlValue != "\x30\x03\x02\x01\x04" || !c.Criticality {
		t.Fatalf("%+v", c)
	}
}

func TestFakeAdminWhenChangedBumpsOnWrite(t *testing.T) {
	ctx := context.Background()
	f := NewFakeAdmin("DC=corp,DC=contoso,DC=com")
	g := f.AddGroupNamed("PSO-Rotate", "CN=Users,DC=corp,DC=contoso,DC=com")
	before, err := f.WhenChanged(ctx, g)
	if err != nil {
		t.Fatal(err)
	}
	dn := "CN=PSO-Rotate,CN=Users,DC=corp,DC=contoso,DC=com"
	sd, err := f.ReadSD(ctx, dn)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.WriteDACL(ctx, dn, sd.WithAddedACE(ACE{Type: AceAccessAllowed, Mask: 1, SID: "S-1-5-18"})); err != nil {
		t.Fatal(err)
	}
	after, _ := f.WhenChanged(ctx, g)
	if before == after {
		t.Fatal("whenChanged not bumped")
	}
	sd2, _ := f.ReadSD(ctx, dn)
	if !sd2.HasACE(ACE{Type: AceAccessAllowed, Mask: 1, SID: "S-1-5-18"}) || sd2.Owner == "" {
		t.Fatalf("sd2 %+v", sd2)
	}
}
