package ad

import (
	"context"
	"errors"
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
	got, exact, err := GMSARetrievers(b)
	if err != nil || !reflect.DeepEqual(got, sids) || !exact {
		t.Fatalf("got %v, %v, %v", got, exact, err)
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
	nsd, err := sd.WithAddedACE(ACE{Type: AceAccessAllowed, Mask: 1, SID: "S-1-5-18"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.WriteDACL(ctx, dn, nsd); err != nil {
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

// TestGMSARetrieversDrift: anything GMSAMembershipSD would not write is drift.
func TestGMSARetrieversDrift(t *testing.T) {
	ok := func() *SecurityDescriptor {
		return &SecurityDescriptor{Owner: "S-1-5-32-544", DACL: &ACL{ACEs: []ACE{{Type: AceAccessAllowed, Mask: 0xF01FF, SID: "S-1-5-21-1-2-3-1001"}}}}
	}
	cases := map[string]func(*SecurityDescriptor){
		"exact": func(*SecurityDescriptor) {},
		"owner": func(s *SecurityDescriptor) { s.Owner = "S-1-5-21-1-2-3-500" },
		"mask":  func(s *SecurityDescriptor) { s.DACL.ACEs[0].Mask = 0x10 },
		"flags": func(s *SecurityDescriptor) { s.DACL.ACEs[0].Flags = AceContainerInherit },
		"deny": func(s *SecurityDescriptor) {
			s.DACL.ACEs = append(s.DACL.ACEs, ACE{Type: AceAccessDenied, Mask: 0xF01FF, SID: "S-1-1-0"})
		},
		"raw": func(s *SecurityDescriptor) {
			s.DACL.ACEs = append(s.DACL.ACEs, ACE{Type: 0x09, Raw: []byte{0x09, 0, 8, 0, 0, 0, 0, 0}})
		},
		"null DACL":   func(s *SecurityDescriptor) { s.DACL = nil },
		"object type": func(s *SecurityDescriptor) { s.DACL.ACEs[0].Type = AceAccessAllowedObject },
	}
	for name, mut := range cases {
		sd := ok()
		mut(sd)
		b, err := sd.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		_, exact, err := GMSARetrievers(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if exact != (name == "exact") {
			t.Errorf("%s: exact = %v", name, exact)
		}
	}
}

func TestIsPrivilegedSID(t *testing.T) {
	for sid, want := range map[string]bool{"S-1-5-21-1-2-3-512": true, "S-1-5-32-544": true, "S-1-5-32-551": true,
		"S-1-5-21-1-2-3-519": true, "S-1-5-21-1-2-3-520": true, "S-1-5-32-548": true, "S-1-5-32-549": true, "S-1-5-32-550": true,
		"S-1-5-21-1-2-3-1105": false, "S-1-5-32-545": false} {
		if IsPrivilegedSID(sid) != want {
			t.Errorf("%s: want %v", sid, want)
		}
	}
}

func TestStageableAttributes(t *testing.T) {
	want := []string{"msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength", "msDS-PasswordComplexityEnabled",
		"msDS-MaximumPasswordAge", "msDS-MinimumPasswordAge", "msDS-LockoutThreshold", "msDS-LockoutDuration",
		"msDS-LockoutObservationWindow"}
	if !reflect.DeepEqual(StageableAttributes, want) {
		t.Fatalf("StageableAttributes = %v", StageableAttributes)
	}
	for i, g := range []GUID{AttrMinPwdLength, AttrPwdHistoryLength, AttrPwdComplexity, AttrMaxPwdAge, AttrMinPwdAge,
		AttrLockoutThreshold, AttrLockoutDuration, AttrLockoutWindow} {
		if g == (GUID{}) {
			t.Fatalf("%s has no GUID", want[i])
		}
	}
	if AttrMinPwdLength != MustGUID("b21b3439-4c3a-441c-bb5f-08f20e9b315e") ||
		AttrLockoutWindow != MustGUID("b05bda89-76af-468a-b892-1be55558ecc8") {
		t.Fatal("GUID mismatch")
	}
}

func TestUpdatePSOSettingsWritesOnlyNamed(t *testing.T) {
	ctx := context.Background()
	f := NewFakeAdmin("DC=corp,DC=contoso,DC=com")
	cur := PSOSettings{Precedence: 3, MinLength: 14, History: 24, Complexity: true}
	g := f.AddPSO("pso", cur)
	p, _ := f.ReadPSOByGUID(ctx, g)
	var w PSOSettingsWriter = f
	req := PSOSettings{Precedence: 99, MinLength: 20, History: 1, Complexity: false}
	if err := w.UpdatePSOSettings(ctx, p.DN, req, []string{"msDS-MinimumPasswordLength"}); err != nil {
		t.Fatal(err)
	}
	got, _ := f.ReadPSOByGUID(ctx, g)
	want := cur
	want.MinLength = 20
	if got.Settings != want {
		t.Fatalf("settings %+v, want %+v", got.Settings, want)
	}
	for _, bad := range []string{"msDS-PasswordSettingsPrecedence", "msDS-PSOAppliesTo", "msDS-PasswordReversibleEncryptionEnabled"} {
		err := w.UpdatePSOSettings(ctx, p.DN, req, []string{"msDS-MinimumPasswordLength", bad})
		if err == nil {
			t.Fatalf("%s accepted", bad)
		}
		if after, _ := f.ReadPSOByGUID(ctx, g); after.Settings != want {
			t.Fatalf("%s: wrote anyway: %+v", bad, after.Settings)
		}
	}
	if err := w.UpdatePSOSettings(ctx, "CN=gone,DC=x", req, []string{"msDS-MinimumPasswordLength"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

func TestFakeUpdatePSOSettings(t *testing.T) {
	ctx := context.Background()
	f := NewFake()
	g := GUID{7}
	f.SetPSO(g, PSOInfo{DN: "CN=pso,CN=Password Settings Container,DC=x", Settings: PSOSettings{Precedence: 1, MinLength: 8, LockoutThreshold: 5}})
	var w PSOSettingsWriter = f
	req := PSOSettings{Precedence: 2, MinLength: 12, LockoutThreshold: 0}
	if err := w.UpdatePSOSettings(ctx, "CN=pso,CN=Password Settings Container,DC=x", req, []string{"msDS-MinimumPasswordLength"}); err != nil {
		t.Fatal(err)
	}
	p, _ := f.ReadPSOByGUID(ctx, g)
	if p.Settings.MinLength != 12 || p.Settings.Precedence != 1 || p.Settings.LockoutThreshold != 5 {
		t.Fatalf("%+v", p.Settings)
	}
	if err := w.UpdatePSOSettings(ctx, "CN=pso,CN=Password Settings Container,DC=x", req, []string{"msDS-PSOAppliesTo"}); err == nil {
		t.Fatal("PSOAppliesTo accepted")
	}
}

func TestPSOSettingsModify(t *testing.T) {
	s := PSOSettings{Precedence: 5, MinLength: 15, Complexity: true, History: 24}
	req, err := psoSettingsModify("CN=pso,DC=x", s, []string{"msDS-MinimumPasswordLength", "msDS-PasswordComplexityEnabled"})
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Changes) != 2 {
		t.Fatalf("%d changes", len(req.Changes))
	}
	enc := PSOAttributes(s)
	for i, n := range []string{"msDS-MinimumPasswordLength", "msDS-PasswordComplexityEnabled"} {
		c := req.Changes[i]
		if c.Operation != ldap.ReplaceAttribute || c.Modification.Type != n ||
			!reflect.DeepEqual(c.Modification.Vals, []string{enc[n]}) {
			t.Fatalf("change %d: %+v", i, c)
		}
	}
	if _, err := psoSettingsModify("CN=pso,DC=x", s, []string{"msDS-PasswordSettingsPrecedence"}); err == nil {
		t.Fatal("precedence accepted")
	}
}
