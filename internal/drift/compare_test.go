package drift

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

const (
	dom       = "S-1-5-21-1-2-3"
	syncSID   = dom + "-1105"
	auditSID  = dom + "-1106"
	daSID     = dom + "-512"
	userSID   = dom + "-2001" // an ordinary, non-privileged trustee
	mailSID   = dom + "-3000" // a domain-wide delegation, inherited everywhere
	hostSID   = dom + "-1500"
	flaggedDN = "CN=adhibp-flagged,OU=Groups,DC=corp,DC=contoso,DC=com"
)

var (
	psoGUID   = ad.GUID{1}
	groupGUID = ad.GUID{2}
	headGUID  = ad.GUID{10}
	gmsaGUID  = ad.GUID{20}

	baseline = ad.PSOSettings{Precedence: 10, MinLength: 15, History: 24, Complexity: true,
		MaxAge: 365 * 24 * time.Hour, MinAge: 24 * time.Hour, LockoutThreshold: 10,
		LockoutDuration: 15 * time.Minute, LockoutWindow: 15 * time.Minute}

	aceReplGet    = ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent, ObjectType: ad.RightReplGetChanges, SID: auditSID}
	aceReplGetAll = ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent, ObjectType: ad.RightReplGetChangesAll, SID: auditSID}
	acePSORead    = ad.ACE{Type: ad.AceAccessAllowed, Mask: ad.RightGenericRead, SID: syncSID}
	aceMember     = ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent, ObjectType: ad.AttrMember, SID: syncSID}
	fullControl   = uint32(0xF01FF)
)

func sdWith(owner string, aces ...ad.ACE) *ad.SecurityDescriptor {
	return &ad.SecurityDescriptor{Owner: owner, DACL: &ad.ACL{Revision: 4, ACEs: aces}}
}

// fixture returns a fake whose live state matches the desired state exactly.
func fixture() (*ad.Fake, Desired) {
	f := ad.NewFake()
	f.SetPSO(psoGUID, ad.PSOInfo{GUID: psoGUID, DN: "CN=PSO-Baseline,CN=Password Settings Container,CN=System,DC=corp,DC=contoso,DC=com",
		Name: "PSO-Baseline", Settings: baseline, AppliesTo: []string{flaggedDN}})
	f.SetSD(psoGUID, sdWith(daSID, ad.ACE{Type: ad.AceAccessAllowed, Mask: fullControl, SID: daSID}, acePSORead))
	f.SetGroupAttrs(groupGUID, ad.GroupAttrs{DN: flaggedDN, Name: "adhibp-flagged", GroupType: -2147483646})
	f.SetSD(groupGUID, sdWith(daSID,
		ad.ACE{Type: ad.AceAccessAllowed, Mask: fullControl, SID: daSID},
		ad.ACE{Type: ad.AceAccessAllowed, Mask: fullControl, SID: "S-1-5-18"},
		ad.ACE{Type: ad.AceAccessAllowed, Mask: fullControl, SID: "S-1-5-32-548"},
		ad.ACE{Type: ad.AceAccessAllowed, Mask: 0x20094, SID: "S-1-5-11"},
		aceMember,
	))
	f.SetSD(headGUID, sdWith("S-1-5-32-544",
		ad.ACE{Type: ad.AceAccessAllowed, Mask: fullControl, SID: "S-1-5-32-544"},
		aceReplGet, aceReplGetAll,
		// Another trustee's replication right: never adhibp's concern.
		ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent, ObjectType: ad.RightReplGetChanges, SID: dom + "-4000"},
	))
	f.SetGMSAState(gmsaGUID, ad.GMSAState{DN: "CN=adhibp-sync,CN=Managed Service Accounts,DC=corp,DC=contoso,DC=com",
		SAM: "adhibp-sync$", Retrievers: []string{hostSID}, Enabled: true})
	d := Desired{
		Format: FormatVersion, Version: 7, ConfigSHA256: strings.Repeat("ab", 32),
		Written: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
		SyncSID: syncSID, AuditSID: auditSID, DomainAdminsSID: daSID,
		PSOs: []PSOWant{{GUID: psoGUID, Name: "PSO-Baseline", Settings: baseline,
			Fields:    []string{"min_length", "history", "complexity", "max_age", "min_age", "lockout.threshold", "lockout.duration", "lockout.window"},
			AppliesTo: []GroupRef{{GUID: groupGUID, Name: "adhibp-flagged"}}}},
		Groups: []GroupWant{{GUID: groupGUID, Name: "adhibp-flagged", GroupType: -2147483646}},
		Targets: []TargetWant{
			{GUID: headGUID, Name: "domain head", ACEs: []string{aceReplGet.SDDL(), aceReplGetAll.SDDL()}},
			{GUID: psoGUID, Name: "PSO-Baseline", ACEs: []string{acePSORead.SDDL()}},
			{GUID: groupGUID, Name: "adhibp-flagged", ACEs: []string{aceMember.SDDL()}},
		},
		GMSAs: []GMSAWant{{GUID: gmsaGUID, SAM: "adhibp-sync$", Retrievers: []string{hostSID}}},
	}
	return f, d
}

func run(t *testing.T, f *ad.Fake, d Desired) ([]Finding, []CheckError) {
	t.Helper()
	return Compare(context.Background(), d, f, nil, false)
}

// one runs Compare, asserts exactly one finding and no check errors, and
// returns the finding.
func one(t *testing.T, f *ad.Fake, d Desired) Finding {
	t.Helper()
	fs, errs := run(t, f, d)
	if len(errs) != 0 {
		t.Fatalf("check errors: %+v", errs)
	}
	if len(fs) != 1 {
		t.Fatalf("findings = %+v, want exactly one", fs)
	}
	return fs[0]
}

func TestCompareNoDrift(t *testing.T) {
	f, d := fixture()
	fs, errs := run(t, f, d)
	if len(fs) != 0 || len(errs) != 0 {
		t.Fatalf("findings %+v, errors %+v", fs, errs)
	}
}

func TestComparePSOSettingDrift(t *testing.T) {
	f, d := fixture()
	s := baseline
	s.MinLength = 12
	f.SetPSO(psoGUID, ad.PSOInfo{GUID: psoGUID, Name: "PSO-Baseline", Settings: s, AppliesTo: []string{flaggedDN}})
	got := one(t, f, d)
	want := Finding{Object: "PSO-Baseline", Attribute: "min_length", Expected: "15", Found: "12",
		Key: "pso|PSO-Baseline|min_length", Kind: "pso", Adoptable: true, Hourly: true}
	if got != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestComparePSODurationsFormatted(t *testing.T) {
	f, d := fixture()
	s := baseline
	s.MaxAge = 14 * 24 * time.Hour
	s.LockoutDuration = 0
	f.SetPSO(psoGUID, ad.PSOInfo{GUID: psoGUID, Name: "PSO-Baseline", Settings: s, AppliesTo: []string{flaggedDN}})
	fs, errs := run(t, f, d)
	if len(errs) != 0 || len(fs) != 2 {
		t.Fatalf("%+v %+v", fs, errs)
	}
	if fs[0].Attribute != "lockout.duration" || fs[0].Expected != "15m" || fs[0].Found != "until unlocked" {
		t.Fatalf("lockout.duration: %+v", fs[0])
	}
	if fs[1].Attribute != "max_age" || fs[1].Expected != "365d" || fs[1].Found != "14d" {
		t.Fatalf("max_age: %+v", fs[1])
	}
}

func TestComparePSOFieldNotSetIsIgnored(t *testing.T) {
	f, d := fixture()
	d.PSOs[0].Fields = []string{"min_length"}
	s := baseline
	s.History = 1
	f.SetPSO(psoGUID, ad.PSOInfo{GUID: psoGUID, Name: "PSO-Baseline", Settings: s, AppliesTo: []string{flaggedDN}})
	if fs, errs := run(t, f, d); len(fs) != 0 || len(errs) != 0 {
		t.Fatalf("%+v %+v", fs, errs)
	}
}

func TestComparePSOAppliesTo(t *testing.T) {
	f, d := fixture()
	other := "CN=Other,OU=Groups,DC=corp,DC=contoso,DC=com"
	f.SetPSO(psoGUID, ad.PSOInfo{GUID: psoGUID, Name: "PSO-Baseline", Settings: baseline,
		AppliesTo: []string{strings.ToUpper(flaggedDN), other}})
	got := one(t, f, d)
	if got.Attribute != "applies_to" || got.Adoptable || got.Kind != "pso" ||
		got.Expected != "adhibp-flagged" || got.Found != "adhibp-flagged; "+other {
		t.Fatalf("got %+v", got)
	}
}

func TestComparePSOPrecedence(t *testing.T) {
	f, d := fixture()
	s := baseline
	s.Precedence = 1
	f.SetPSO(psoGUID, ad.PSOInfo{GUID: psoGUID, Name: "PSO-Baseline", Settings: s, AppliesTo: []string{flaggedDN}})
	got := one(t, f, d)
	if got.Attribute != "precedence" || got.Expected != "10" || got.Found != "1" || !got.Adoptable || !got.Hourly {
		t.Fatalf("got %+v", got)
	}
}

func TestComparePSOName(t *testing.T) {
	f, d := fixture()
	f.SetPSO(psoGUID, ad.PSOInfo{GUID: psoGUID, Name: "PSO-Renamed", Settings: baseline, AppliesTo: []string{flaggedDN}})
	got := one(t, f, d)
	if got.Attribute != "name" || got.Expected != "PSO-Baseline" || got.Found != "PSO-Renamed" || got.Adoptable {
		t.Fatalf("got %+v", got)
	}
}

func TestCompareGroupNameAndType(t *testing.T) {
	f, d := fixture()
	f.SetGroupAttrs(groupGUID, ad.GroupAttrs{DN: flaggedDN, Name: "renamed", GroupType: -2147483644})
	fs, errs := run(t, f, d)
	if len(errs) != 0 || len(fs) != 2 {
		t.Fatalf("%+v %+v", fs, errs)
	}
	if fs[0].Attribute != "group_type" || fs[0].Expected != "-2147483646" || fs[0].Found != "-2147483644" || fs[0].Kind != "group" {
		t.Fatalf("type: %+v", fs[0])
	}
	if fs[1].Attribute != "name" || fs[1].Found != "renamed" {
		t.Fatalf("name: %+v", fs[1])
	}
}

func TestCompareGroupOwner(t *testing.T) {
	for _, owner := range []string{daSID, "S-1-5-18", "S-1-5-32-544", dom + "-519"} {
		f, d := fixture()
		f.SetSD(groupGUID, sdWith(owner, aceMember))
		if fs, errs := run(t, f, d); len(fs) != 0 || len(errs) != 0 {
			t.Fatalf("owner %s: %+v %+v", owner, fs, errs)
		}
	}
	// A Domain Admins SID that is not RID 512 (e.g. resolved by name) still counts.
	f, d := fixture()
	d.DomainAdminsSID = dom + "-7777"
	f.SetSD(groupGUID, sdWith(dom+"-7777", aceMember))
	if fs, errs := run(t, f, d); len(fs) != 0 || len(errs) != 0 {
		t.Fatalf("custom DA: %+v %+v", fs, errs)
	}

	f, d = fixture()
	f.SetSD(groupGUID, sdWith(userSID, aceMember))
	got := one(t, f, d)
	want := Finding{Object: "adhibp-flagged", Attribute: "owner", Expected: "a tier-0 owner (Domain Admins)", Found: userSID,
		Key: "group|adhibp-flagged|owner", Kind: "group", Hourly: true}
	if got != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestGuardFindsExplicitWriteMember(t *testing.T) {
	cases := map[string]ad.ACE{
		"wp member":     {Type: ad.AceAccessAllowedObject, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent, ObjectType: ad.AttrMember, SID: userSID},
		"wp all":        {Type: ad.AceAccessAllowed, Mask: ad.RightDSWriteProperty, SID: userSID},
		"self member":   {Type: ad.AceAccessAllowedObject, Mask: ad.RightDSSelf, ObjectFlags: ad.AceObjectTypePresent, ObjectType: ad.AttrMember, SID: userSID},
		"write dac":     {Type: ad.AceAccessAllowed, Mask: ad.RightWriteDAC, SID: userSID},
		"write owner":   {Type: ad.AceAccessAllowed, Mask: ad.RightWriteOwner, SID: userSID},
		"generic all":   {Type: ad.AceAccessAllowed, Mask: ad.RightGenericAll, SID: userSID},
		"generic write": {Type: ad.AceAccessAllowed, Mask: ad.RightGenericWrite, SID: userSID},
		"full control":  {Type: ad.AceAccessAllowed, Mask: fullControl, SID: userSID},
	}
	for name, ace := range cases {
		f, d := fixture()
		f.SetSD(groupGUID, sdWith(daSID, aceMember, ace))
		got := one(t, f, d)
		want := Finding{Object: "adhibp-flagged", Attribute: "guard", Expected: "none", Found: ace.SDDL(),
			Key: "group|adhibp-flagged|guard|" + ace.SDDL(), Kind: "group", Hourly: true}
		if got != want {
			t.Fatalf("%s: got %+v\nwant %+v", name, got, want)
		}
	}
}

func TestGuardIgnoresHarmlessACE(t *testing.T) {
	cases := map[string]ad.ACE{
		"control access": {Type: ad.AceAccessAllowedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent, ObjectType: ad.RightReplGetChanges, SID: userSID},
		"read":           {Type: ad.AceAccessAllowed, Mask: ad.RightGenericRead, SID: userSID},
		"deny":           {Type: ad.AceAccessDenied, Mask: fullControl, SID: userSID},
	}
	for name, ace := range cases {
		f, d := fixture()
		f.SetSD(groupGUID, sdWith(daSID, aceMember, ace))
		if fs, errs := run(t, f, d); len(fs) != 0 || len(errs) != 0 {
			t.Fatalf("%s: %+v %+v", name, fs, errs)
		}
	}
}

func TestGuardIgnoresInheritedACE(t *testing.T) {
	f, d := fixture()
	f.SetSD(groupGUID, sdWith(daSID, aceMember,
		ad.ACE{Type: ad.AceAccessAllowed, Flags: ad.AceInherited | ad.AceContainerInherit, Mask: ad.RightWriteDAC, SID: mailSID},
		ad.ACE{Type: ad.AceAccessAllowedObject, Flags: ad.AceInherited, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent, ObjectType: ad.AttrMember, SID: mailSID},
	))
	if fs, errs := run(t, f, d); len(fs) != 0 || len(errs) != 0 {
		t.Fatalf("%+v %+v", fs, errs)
	}
}

func TestGuardIgnoresPrivilegedTrustee(t *testing.T) {
	for _, sid := range []string{daSID, dom + "-519", "S-1-5-32-548", "S-1-5-18", "S-1-5-32-544", syncSID, auditSID} {
		f, d := fixture()
		f.SetSD(groupGUID, sdWith(daSID, aceMember, ad.ACE{Type: ad.AceAccessAllowed, Mask: ad.RightWriteDAC, SID: sid}))
		fs, errs := run(t, f, d)
		if len(errs) != 0 {
			t.Fatalf("%s: %+v", sid, errs)
		}
		for _, x := range fs {
			if x.Attribute == "guard" {
				t.Fatalf("%s: guard finding %+v", sid, x)
			}
		}
	}
}

func TestCompareMissingWantedACE(t *testing.T) {
	f, d := fixture()
	f.SetSD(headGUID, sdWith("S-1-5-32-544", aceReplGet))
	got := one(t, f, d)
	want := Finding{Object: "domain head", Attribute: "ace", Expected: aceReplGetAll.SDDL(), Found: "missing",
		Key: "ace|domain head|ace|" + aceReplGetAll.SDDL(), Kind: "ace", Hourly: true}
	if got != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestCompareExtraACEForGMSA(t *testing.T) {
	f, d := fixture()
	extra := ad.ACE{Type: ad.AceAccessAllowed, Mask: ad.RightGenericAll, SID: auditSID}
	f.SetSD(headGUID, sdWith("S-1-5-32-544", aceReplGet, aceReplGetAll, extra))
	got := one(t, f, d)
	want := Finding{Object: "domain head", Attribute: "extra ace", Expected: "none", Found: extra.SDDL(),
		Key: "ace|domain head|extra ace|" + extra.SDDL(), Kind: "ace", Hourly: true}
	if got != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestCompareChangedACEIsMissingPlusExtra(t *testing.T) {
	f, d := fixture()
	wider := acePSORead
	wider.Mask = fullControl
	f.SetSD(psoGUID, sdWith(daSID, wider))
	fs, errs := run(t, f, d)
	if len(errs) != 0 || len(fs) != 2 || fs[0].Attribute != "ace" || fs[1].Attribute != "extra ace" || fs[1].Found != wider.SDDL() {
		t.Fatalf("%+v %+v", fs, errs)
	}
}

func TestCompareOtherTrusteeACEIgnored(t *testing.T) {
	f, d := fixture()
	f.SetSD(headGUID, sdWith("S-1-5-32-544", aceReplGet, aceReplGetAll,
		ad.ACE{Type: ad.AceAccessAllowed, Mask: ad.RightGenericAll, SID: userSID},
		ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSControlAccess, ObjectFlags: ad.AceObjectTypePresent, ObjectType: ad.RightReplGetChangesAll, SID: dom + "-4000"}))
	if fs, errs := run(t, f, d); len(fs) != 0 || len(errs) != 0 {
		t.Fatalf("%+v %+v", fs, errs)
	}
}

func TestCompareGMSARetrievers(t *testing.T) {
	f, d := fixture()
	other := dom + "-1600"
	f.SetGMSAState(gmsaGUID, ad.GMSAState{SAM: "adhibp-sync$", Retrievers: []string{other, hostSID}, Enabled: true})
	got := one(t, f, d)
	want := Finding{Object: "adhibp-sync$", Attribute: "retrievers", Expected: hostSID, Found: hostSID + ", " + other,
		Key: "gmsa|adhibp-sync$|retrievers", Kind: "gmsa", Hourly: true}
	if got != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestCompareGMSANonExactDescriptor(t *testing.T) {
	f, d := fixture()
	f.SetGMSAExact(gmsaGUID, false) // same SIDs, e.g. an added deny ACE or another mask
	got := one(t, f, d)
	want := Finding{Object: "adhibp-sync$", Attribute: "retrievers", Expected: hostSID, Found: "non-standard descriptor: " + hostSID,
		Key: "gmsa|adhibp-sync$|retrievers", Kind: "gmsa", Hourly: true}
	if got != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestCompareGMSADisabled(t *testing.T) {
	f, d := fixture()
	f.SetGMSAState(gmsaGUID, ad.GMSAState{SAM: "adhibp-sync$", Retrievers: []string{hostSID}, Enabled: false})
	got := one(t, f, d)
	if got.Attribute != "enabled" || got.Expected != "true" || got.Found != "false" || got.Kind != "gmsa" {
		t.Fatalf("got %+v", got)
	}
}

func TestCompareGMSASPN(t *testing.T) {
	f, d := fixture()
	f.SetGMSAState(gmsaGUID, ad.GMSAState{SAM: "adhibp-sync$", Retrievers: []string{hostSID}, Enabled: true,
		SPNs: []string{"HTTP/web.corp.contoso.com", "HTTP/web"}})
	got := one(t, f, d)
	if got.Attribute != "spns" || got.Expected != "none" || got.Found != "HTTP/web, HTTP/web.corp.contoso.com" {
		t.Fatalf("got %+v", got)
	}
}

func TestCompareObjectMissing(t *testing.T) {
	f, d := fixture()
	d.Groups = append(d.Groups, GroupWant{GUID: ad.GUID{99}, Name: "adhibp-gone", GroupType: -2147483646})
	d.Targets = append(d.Targets, TargetWant{GUID: ad.GUID{99}, Name: "adhibp-gone", ACEs: []string{aceMember.SDDL()}})
	got := one(t, f, d)
	want := Finding{Object: "adhibp-gone", Attribute: "exists", Expected: "present", Found: "missing",
		Key: "group|adhibp-gone|exists", Kind: "group", Hourly: true}
	if got != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	// The rest of the check still runs.
	s := baseline
	s.MinLength = 8
	f.SetPSO(psoGUID, ad.PSOInfo{GUID: psoGUID, Name: "PSO-Baseline", Settings: s, AppliesTo: []string{flaggedDN}})
	fs, errs := run(t, f, d)
	if len(errs) != 0 || len(fs) != 2 || fs[0].Key != "group|adhibp-gone|exists" || fs[1].Key != "pso|PSO-Baseline|min_length" {
		t.Fatalf("%+v %+v", fs, errs)
	}
}

func TestCompareNotReadableIsNotDrift(t *testing.T) {
	f, d := fixture()
	f.Hide(gmsaGUID, "msDS-GroupMSAMembership")
	f.Hide(groupGUID, "nTSecurityDescriptor")
	f.Hide(psoGUID, "msDS-MinimumPasswordLength")
	fs, errs := run(t, f, d)
	if len(fs) != 0 {
		t.Fatalf("findings for unreadable rows: %+v", fs)
	}
	want := []CheckError{
		{Row: "ace adhibp-flagged security_descriptor", Detail: "not_readable"},
		{Row: "gmsa adhibp-sync$ state", Detail: "not_readable"},
		{Row: "group adhibp-flagged security_descriptor", Detail: "not_readable"},
		{Row: "pso PSO-Baseline settings", Detail: "not_readable"},
	}
	if !reflect.DeepEqual(errs, want) {
		t.Fatalf("errors = %+v\nwant %+v", errs, want)
	}
}

func TestCompareFindingsSortedByKey(t *testing.T) {
	f, d := fixture()
	f.SetGMSAState(gmsaGUID, ad.GMSAState{SAM: "adhibp-sync$", Retrievers: []string{hostSID}, Enabled: false})
	f.SetSD(groupGUID, sdWith(userSID, aceMember))
	s := baseline
	s.History = 5
	f.SetPSO(psoGUID, ad.PSOInfo{GUID: psoGUID, Name: "PSO-Baseline", Settings: s, AppliesTo: []string{flaggedDN}})
	fs, _ := run(t, f, d)
	if len(fs) != 3 {
		t.Fatalf("%+v", fs)
	}
	for i := 1; i < len(fs); i++ {
		if fs[i-1].Key >= fs[i].Key {
			t.Fatalf("not sorted: %+v", fs)
		}
	}
}

func TestDesiredRoundTrip(t *testing.T) {
	_, d := fixture()
	d.Services = []ServiceWant{{Name: "adhibp-sync", Account: "CORP\\adhibp-sync$", StartType: "auto", Command: `"C:\Program Files\adhibp\adhibp.exe" service sync`, SDDL: "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)"}}
	d.Paths = []PathWant{{Path: `C:\ProgramData\adhibp\state`, SDDL: "O:BAD:PAI(A;;FA;;;SY)", Hourly: true}}
	d.LogonRights = []string{syncSID, auditSID}
	d.EventSource = "adhibp"
	// Unsorted input must come out sorted and stable.
	d.Targets[0], d.Targets[2] = d.Targets[2], d.Targets[0]
	b, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := d.Marshal()
	if string(b) != string(b2) {
		t.Fatal("Marshal not deterministic")
	}
	if !strings.Contains(string(b), "\n  \"format\": 2,") {
		t.Fatalf("not indented JSON:\n%s", b)
	}
	if i, j := strings.Index(string(b), `"adhibp-flagged"`), strings.Index(string(b), `"domain head"`); i < 0 || j < 0 {
		t.Fatalf("targets missing:\n%s", b)
	}
	p := filepath.Join(t.TempDir(), "desired.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Read(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.Targets[0].Name != "PSO-Baseline" || got.Targets[2].Name != "domain head" {
		t.Fatalf("targets not sorted: %+v", got.Targets)
	}
	b3, _ := got.Marshal()
	if string(b3) != string(b) {
		t.Fatalf("round trip differs:\n%s\n---\n%s", b, b3)
	}
	if !got.Written.Equal(d.Written) || got.Version != 7 || got.DomainAdminsSID != daSID || got.Paths[0] != d.Paths[0] ||
		got.Services[0] != d.Services[0] || got.PSOs[0].Settings != baseline || got.GMSAs[0].Retrievers[0] != hostSID {
		t.Fatalf("fields lost: %+v", got)
	}

	// Format 1 (applies-to as DNs) and any other format are refused.
	for _, f := range []string{`"format": 1`, `"format": 3`} {
		bad := strings.Replace(string(b), `"format": 2`, f, 1)
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(p); err == nil || !strings.Contains(err.Error(), "format") {
			t.Fatalf("%s accepted: %v", f, err)
		}
	}
	if _, err := Read(filepath.Join(t.TempDir(), "none.json")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestFormatPSOValue(t *testing.T) {
	s := ad.PSOSettings{Precedence: 3, MinLength: 14, History: 24, Complexity: true, MaxAge: 0, MinAge: 0,
		LockoutThreshold: 5, LockoutDuration: 0, LockoutWindow: 30 * time.Minute}
	want := map[string]string{"min_length": "14", "history": "24", "complexity": "true", "max_age": "never", "min_age": "0",
		"lockout.threshold": "5", "lockout.duration": "until unlocked", "lockout.window": "30m", "precedence": "3"}
	for k, v := range want {
		if got := FormatPSOValue(k, s); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if FormatDuration(36*time.Hour, "0") != "36h" || FormatDuration(90*time.Second, "0") != "1m30s" {
		t.Error("FormatDuration")
	}
}

// An adhibp ACE inherited onto a target is adhibp's own nested grant when
// it matches a wanted ACE of any target (here the PSO target's read ACE,
// inherited onto the domain head for the sake of the test): not extra.
func TestCompareInheritedAdhibpACENotExtra(t *testing.T) {
	f, d := fixture()
	// An inheritable wanted ACE (pwdLastSet write inherited to users, CI+IO)
	// on an include OU, inherited onto a child that is also a target.
	ouGUID, childGUID := ad.GUID{30}, ad.GUID{31}
	pwd := acePwdLastSet()
	f.SetSD(ouGUID, sdWith(daSID, pwd))
	inh := pwd
	inh.Flags |= ad.AceInherited
	f.SetSD(childGUID, sdWith(daSID, inh))
	d.Targets = append(d.Targets, TargetWant{GUID: ouGUID, Name: "OU=Staff", ACEs: []string{pwd.SDDL()}},
		TargetWant{GUID: childGUID, Name: "OU=Sub,OU=Staff"})
	if fs, errs := run(t, f, d); len(fs) != 0 || len(errs) != 0 {
		t.Fatalf("%+v %+v", fs, errs)
	}
}

// acePwdLastSet is the audit gMSA's pwdLastSet write, inherit-only to users.
func acePwdLastSet() ad.ACE {
	return ad.ACE{Type: ad.AceAccessAllowedObject, Flags: ad.AceContainerInherit | ad.AceInheritOnly, Mask: ad.RightDSWriteProperty,
		ObjectFlags: ad.AceObjectTypePresent | ad.AceInheritedObjectTypePresent, ObjectType: ad.AttrPwdLastSet,
		InheritedObjectType: ad.ClassUser, SID: auditSID}
}

// Minor: an inherited ACE whose ID-cleared form matches a wanted ACE that
// is not inheritable (an explicit grant on another target: here the sync
// member write of a shadow group) is extra: a parent grant with CI+NP for
// the gMSA must not hide behind it.
func TestCompareInheritedNonInheritableWantedIsExtra(t *testing.T) {
	f, d := fixture()
	inh := aceMember
	inh.Flags |= ad.AceInherited
	f.SetSD(headGUID, sdWith("S-1-5-32-544", aceReplGet, aceReplGetAll, inh))
	got := one(t, f, d)
	if got.Attribute != "extra ace" || got.Object != "domain head" || got.Found != inh.SDDL() {
		t.Fatalf("got %+v", got)
	}
}

// A hand-added inheritable grant to an adhibp identity on a parent that is
// not a target shows on the target it is inherited onto.
func TestCompareInheritedForeignGrantIsExtra(t *testing.T) {
	f, d := fixture()
	inh := ad.ACE{Type: ad.AceAccessAllowed, Flags: ad.AceInherited | ad.AceContainerInherit, Mask: ad.RightGenericAll, SID: syncSID}
	f.SetSD(headGUID, sdWith("S-1-5-32-544", aceReplGet, aceReplGetAll, inh))
	got := one(t, f, d)
	if got.Attribute != "extra ace" || got.Found != inh.SDDL() || got.Key != "ace|domain head|extra ace|"+inh.SDDL() {
		t.Fatalf("got %+v", got)
	}
}

// An explicit adhibp ACE that is wanted on another target only is extra here.
func TestCompareExplicitACEWantedElsewhereIsExtra(t *testing.T) {
	f, d := fixture()
	f.SetSD(headGUID, sdWith("S-1-5-32-544", aceReplGet, aceReplGetAll, acePSORead))
	got := one(t, f, d)
	if got.Attribute != "extra ace" || got.Found != acePSORead.SDDL() {
		t.Fatalf("got %+v", got)
	}
}

func TestComparePSOReversible(t *testing.T) {
	f, d := fixture()
	s := baseline
	s.Reversible = true
	f.SetPSO(psoGUID, ad.PSOInfo{GUID: psoGUID, Name: "PSO-Baseline", Settings: s, AppliesTo: []string{flaggedDN}})
	got := one(t, f, d)
	want := Finding{Object: "PSO-Baseline", Attribute: "reversible", Expected: "false", Found: "true",
		Key: "pso|PSO-Baseline|reversible", Kind: "pso", Hourly: true}
	if got != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestCompareForeignDomainAdminsOwner(t *testing.T) {
	for _, owner := range []string{"S-1-5-21-9-9-9-512", "S-1-5-21-9-9-9-519", "S-1-5-32-546", dom + "-500"} {
		f, d := fixture()
		f.SetSD(groupGUID, sdWith(owner, aceMember))
		got := one(t, f, d)
		if got.Attribute != "owner" || got.Found != owner {
			t.Fatalf("%s: got %+v", owner, got)
		}
	}
	// Without a Domain Admins SID no domain RID is privileged.
	f, d := fixture()
	d.DomainAdminsSID = ""
	f.SetSD(groupGUID, sdWith(daSID, aceMember))
	if got := one(t, f, d); got.Attribute != "owner" {
		t.Fatalf("got %+v", got)
	}
}

func TestGuardForeignDomainTrustee(t *testing.T) {
	f, d := fixture()
	ace := ad.ACE{Type: ad.AceAccessAllowed, Mask: ad.RightWriteDAC, SID: "S-1-5-21-9-9-9-512"}
	f.SetSD(groupGUID, sdWith(daSID, aceMember, ace))
	if got := one(t, f, d); got.Attribute != "guard" || got.Found != ace.SDDL() {
		t.Fatalf("got %+v", got)
	}
}

func TestGuardObjectTypedWrites(t *testing.T) {
	for name, g := range map[string]ad.GUID{
		"membership property set": ad.MustGUID("bc0ac240-79a9-11d0-9020-00c04fc2d4cf"),
		"unknown property":        ad.MustGUID("01234567-89ab-cdef-0123-456789abcdef"),
	} {
		for _, mask := range []uint32{ad.RightDSWriteProperty, ad.RightDSSelf} {
			f, d := fixture()
			ace := ad.ACE{Type: ad.AceAccessAllowedObject, Mask: mask, ObjectFlags: ad.AceObjectTypePresent, ObjectType: g, SID: userSID}
			f.SetSD(groupGUID, sdWith(daSID, aceMember, ace))
			if got := one(t, f, d); got.Attribute != "guard" || got.Found != ace.SDDL() {
				t.Fatalf("%s %#x: got %+v", name, mask, got)
			}
		}
	}
}

func rawACE(flags byte) ad.ACE {
	// ACCESS_ALLOWED_CALLBACK_ACE (0x09): kept verbatim by the parser.
	b := []byte{0x09, flags, 0x14, 0x00, 0x00, 0x00, 0x04, 0x00, 1, 1, 0, 0, 0, 0, 0, 5, 0x0b, 0, 0, 0}
	return ad.ACE{Type: 0x09, Flags: flags, Raw: b}
}

func TestGuardUnparsedACEFailsClosed(t *testing.T) {
	f, d := fixture()
	f.SetSD(groupGUID, sdWith(daSID, aceMember, rawACE(0)))
	fs, errs := run(t, f, d)
	if len(errs) != 0 || len(fs) != 2 {
		t.Fatalf("%+v %+v", fs, errs)
	}
	want := "unparsed ACE type 0x09 09001400000004000101000000000005" + "0b000000"
	if fs[0].Key != "ace|adhibp-flagged|extra ace|"+want || fs[1].Key != "group|adhibp-flagged|guard|"+want {
		t.Fatalf("%+v", fs)
	}
	// Inherited or inherit-only unparsed ACEs are not the group's own.
	for _, fl := range []byte{ad.AceInherited, ad.AceInheritOnly} {
		f, d := fixture()
		f.SetSD(groupGUID, sdWith(daSID, aceMember, rawACE(fl)))
		fs, _ := run(t, f, d)
		for _, x := range fs {
			if x.Attribute == "guard" {
				t.Fatalf("flags %#x: %+v", fl, x)
			}
		}
	}
}

func TestTargetUnparsedACEIsExtra(t *testing.T) {
	f, d := fixture()
	f.SetSD(headGUID, sdWith("S-1-5-32-544", aceReplGet, aceReplGetAll, rawACE(0)))
	got := one(t, f, d)
	if got.Attribute != "extra ace" || !strings.HasPrefix(got.Found, "unparsed ACE type 0x09 ") {
		t.Fatalf("got %+v", got)
	}
}

func TestCompareTargetMissing(t *testing.T) {
	f, d := fixture()
	d.Targets = append(d.Targets, TargetWant{GUID: ad.GUID{50}, Name: "OU=Staff", ACEs: []string{acePSORead.SDDL()}})
	got := one(t, f, d)
	if got.Key != "ace|OU=Staff|exists" || got.Kind != "ace" || got.Found != "missing" {
		t.Fatalf("got %+v", got)
	}
}

// N2: a PSO the sync identity cannot find is missing only when the
// Password Settings Container still holds its List Contents grant; without
// the grant the PSO rows are not_readable and the grant is reported missing.
func pscFixture(withGrant bool) (*ad.Fake, Desired) {
	f, d := fixture()
	psc := ad.GUID{0x50}
	list := ad.ACE{Type: ad.AceAccessAllowed, Mask: 0x20004, SID: syncSID}
	sd := sdWith(daSID, ad.ACE{Type: ad.AceAccessAllowed, Mask: fullControl, SID: daSID})
	if withGrant {
		sd.DACL.ACEs = append(sd.DACL.ACEs, list)
	}
	f.SetSD(psc, sd)
	d.PSOContainer = psc
	d.Targets = append(d.Targets, TargetWant{GUID: psc, Name: "Password Settings Container", ACEs: []string{list.SDDL()}})
	gone := ad.GUID{0x77}
	d.PSOs = append(d.PSOs, PSOWant{Role: "rotate", GUID: gone, Name: "PSO-Rotate", Settings: baseline})
	d.Targets = append(d.Targets, TargetWant{GUID: gone, Name: "PSO PSO-Rotate", ACEs: []string{acePSORead.SDDL()}})
	return f, d
}

func TestComparePSONotFoundWithContainerGrantIsMissing(t *testing.T) {
	f, d := pscFixture(true)
	got := one(t, f, d)
	if got.Key != "pso|PSO-Rotate|exists" || got.Found != "missing" {
		t.Fatalf("got %+v", got)
	}
}

func TestComparePSONotFoundWithoutContainerGrantIsNotReadable(t *testing.T) {
	f, d := pscFixture(false)
	fs, errs := run(t, f, d)
	if len(fs) != 1 || fs[0].Attribute != "ace" || fs[0].Object != "Password Settings Container" || fs[0].Found != "missing" {
		t.Fatalf("findings %+v", fs)
	}
	want := []CheckError{
		{Row: "ace PSO PSO-Rotate security_descriptor", Detail: "not_readable"},
		{Row: "pso PSO-Rotate exists", Detail: "not_readable"},
	}
	if !reflect.DeepEqual(errs, want) {
		t.Fatalf("errors %+v", errs)
	}
}

// Review item: on the same target a wanted ACE is satisfied only by an
// explicit ACE: an identical inherited copy (from a parent grant) does not
// stand in for a removed explicit grant.
func TestCompareInheritedCopyDoesNotSatisfyWanted(t *testing.T) {
	f, d := fixture()
	inh := aceReplGet
	inh.Flags |= ad.AceInherited
	f.SetSD(headGUID, sdWith("S-1-5-32-544", inh, aceReplGetAll))
	fs, errs := run(t, f, d)
	if len(errs) != 0 || len(fs) != 2 {
		t.Fatalf("%+v %+v", fs, errs)
	}
	var missing, extra bool
	for _, g := range fs {
		missing = missing || (g.Attribute == "ace" && g.Found == "missing" && g.Expected == aceReplGet.SDDL())
		extra = extra || (g.Attribute == "extra ace" && g.Found == inh.SDDL())
	}
	if !missing || !extra {
		t.Fatalf("want ace missing and extra ace: %+v", fs)
	}
}

// Review item: an inheritable wanted ACE inherited onto the target that
// itself wants it (and no other target does) is extra, and the explicit one
// missing.
func TestCompareInheritableWantedOnlyHereInheritedIsExtra(t *testing.T) {
	f, d := fixture()
	ouGUID := ad.GUID{30}
	pwd := acePwdLastSet()
	inh := pwd
	inh.Flags |= ad.AceInherited
	f.SetSD(ouGUID, sdWith(daSID, inh))
	d.Targets = append(d.Targets, TargetWant{GUID: ouGUID, Name: "OU=Staff", ACEs: []string{pwd.SDDL()}})
	fs, _ := run(t, f, d)
	if len(fs) != 2 {
		t.Fatalf("%+v", fs)
	}
}

// An ACE naming the PSO gMSA on a managed group is treated as the sync
// gMSA's would be: an extra adhibp ACE (plan revokes it), not a guard hole.
func TestDriftPSOGMSAIsAdhibp(t *testing.T) {
	const psoSID = dom + "-1107"
	extra := ad.ACE{Type: ad.AceAccessAllowedObject, Mask: ad.RightDSWriteProperty, ObjectFlags: ad.AceObjectTypePresent, ObjectType: ad.AttrMember, SID: psoSID}
	for _, sid := range []string{syncSID, psoSID} {
		f, d := fixture()
		d.PSOSID = psoSID
		e := extra
		e.SID = sid
		if sid == syncSID {
			e.Mask |= ad.RightWriteDAC // differs from the wanted member ACE
		}
		f.SetSD(groupGUID, sdWith(daSID, aceMember, e))
		got := one(t, f, d)
		want := Finding{Object: "adhibp-flagged", Attribute: "extra ace", Expected: "none", Found: e.SDDL(),
			Key: "ace|adhibp-flagged|extra ace|" + e.SDDL(), Kind: "ace", Hourly: true}
		if got != want {
			t.Fatalf("%s: got %+v\nwant %+v", sid, got, want)
		}
		if hole, _ := GuardHole(e, d.SyncSID, d.AuditSID, d.PSOSID, daSID); hole {
			t.Fatalf("%s: GuardHole", sid)
		}
	}
	// Without a PSO identity the same SID is just another trustee.
	f, d := fixture()
	f.SetSD(groupGUID, sdWith(daSID, aceMember, extra))
	if got := one(t, f, d); got.Attribute != "guard" {
		t.Fatalf("no PSO identity: got %+v, want a guard finding", got)
	}
}

// TestDriftAcceptsStagedValueAfterDue: a staged PSO change (12 → 15) is not
// desired before its due time, and once due either value is accepted: the
// PSO service may or may not have written it yet.
func TestDriftAcceptsStagedValueAfterDue(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name  string
		due   time.Time
		found int
		want  bool // a finding
	}{
		{"before due, expected value", now.Add(time.Hour), 12, false},
		{"before due, staged value", now.Add(time.Hour), 15, true},
		{"after due, staged value", now.Add(-time.Hour), 15, false},
		{"after due, expected value", now.Add(-time.Hour), 12, false},
		{"after due, other value", now.Add(-time.Hour), 13, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, d := fixture()
			d.PSOs[0].Settings.MinLength = 12
			d.PSOs[0].Staged = []StagedWant{{Attr: "min_length", Value: "15", Due: c.due, ID: "s20270112T060000-ab12"}}
			s := baseline
			s.MinLength = c.found
			f.SetPSO(psoGUID, ad.PSOInfo{GUID: psoGUID, Name: "PSO-Baseline", Settings: s, AppliesTo: []string{flaggedDN}})
			fs, errs := run(t, f, d)
			if len(errs) != 0 {
				t.Fatalf("check errors: %+v", errs)
			}
			if got := len(fs) == 1 && fs[0].Attribute == "min_length"; got != c.want || len(fs) > 1 {
				t.Fatalf("findings %+v, want a min_length finding: %t", fs, c.want)
			}
		})
	}
}

// TestDesiredStagedOmitted: a PSOWant without staged rows marshals without
// a staged key (desired.json gains only omitempty fields).
func TestDesiredStagedOmitted(t *testing.T) {
	_, d := fixture()
	b, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"staged"`) {
		t.Fatalf("staged key in %s", b)
	}
}
