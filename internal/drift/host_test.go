package drift

import (
	"context"
	"errors"
	"io/fs"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

func hostWant() Desired {
	return Desired{
		Services: []ServiceWant{{Name: "svc", Account: `CORP\sync$`, StartType: "auto-delayed", Command: `"C:\p\a.exe" sync`, SDDL: "D:(A;;LCRP;;;SY)"}},
		Paths: []PathWant{
			{Path: `C:\d\root`, SDDL: "O:BAD:PAI(A;;FA;;;SY)", Hourly: true},
			{Path: `C:\d\admin`, SDDL: "O:BAD:PAI(A;;FA;;;BA)"},
		},
		LogonRights: []string{"S-1-5-21-1-2-3-1105"},
		EventSource: "adhibp",
	}
}

func hostFake() *FakeHostReader {
	d := hostWant()
	return &FakeHostReader{
		Services: map[string]ServiceWant{"svc": d.Services[0]},
		Paths:    map[string]string{`C:\d\root`: d.Paths[0].SDDL, `C:\d\admin`: d.Paths[1].SDDL},
		Rights:   map[string]bool{d.LogonRights[0]: true},
		Sources:  map[string]bool{"adhibp": true},
	}
}

func runHost(t *testing.T, h HostReader, admin bool) ([]Finding, []CheckError) {
	t.Helper()
	return Compare(context.Background(), hostWant(), ad.NewFake(), h, admin)
}

func TestHostClean(t *testing.T) {
	for _, admin := range []bool{true, false} {
		f, e := runHost(t, hostFake(), admin)
		if len(f) != 0 || len(e) != 0 {
			t.Fatalf("admin=%v findings %v errors %v", admin, f, e)
		}
	}
}

func TestCompareServiceStartType(t *testing.T) {
	h := hostFake()
	s := h.Services["svc"]
	s.StartType = "demand"
	h.Services["svc"] = s
	f, e := runHost(t, h, false)
	if len(e) != 0 || len(f) != 1 {
		t.Fatalf("%v %v", f, e)
	}
	g := f[0]
	if g.Kind != "service" || g.Object != "svc" || g.Attribute != "start_type" || g.Expected != "auto-delayed" ||
		g.Found != "demand" || !g.Hourly || g.Key != "service|svc|start_type" {
		t.Fatalf("%+v", g)
	}
}

func TestCompareServiceSDDLAdminOnly(t *testing.T) {
	h := hostFake()
	s := h.Services["svc"]
	s.SDDL = "D:(A;;GA;;;WD)"
	h.Services["svc"] = s
	if f, e := runHost(t, h, false); len(f) != 0 || len(e) != 0 {
		t.Fatalf("hourly: %v %v", f, e)
	}
	f, _ := runHost(t, h, true)
	if len(f) != 1 || f[0].Attribute != "sddl" || f[0].Hourly {
		t.Fatalf("%v", f)
	}
	// the sync reader leaves SDDL empty: not readable for the admin rows only
	s.SDDL = ""
	h.Services["svc"] = s
	f, e := runHost(t, h, true)
	if len(f) != 0 || len(e) != 1 || e[0].Detail != DetailNotReadable || e[0].Row != "service svc sddl" {
		t.Fatalf("%v %v", f, e)
	}
}

func TestCompareServiceMissing(t *testing.T) {
	h := hostFake()
	delete(h.Services, "svc")
	f, e := runHost(t, h, false)
	if len(e) != 0 || len(f) != 1 || f[0].Attribute != "exists" || f[0].Kind != "service" {
		t.Fatalf("%v %v", f, e)
	}
}

func TestComparePathSDDL(t *testing.T) {
	h := hostFake()
	h.Paths[`C:\d\root`] = "O:BAD:PAI(A;;GA;;;WD)"
	h.Paths[`C:\d\admin`] = "O:BAD:PAI(A;;GA;;;WD)"
	f, _ := runHost(t, h, false)
	if len(f) != 1 || f[0].Object != `C:\d\root` || f[0].Attribute != "acl" || f[0].Kind != "path" || !f[0].Hourly {
		t.Fatalf("%v", f)
	}
	f, _ = runHost(t, h, true)
	if len(f) != 2 || f[0].Hourly == f[1].Hourly && f[0].Hourly {
		t.Fatalf("%v", f)
	}
	h.Paths = map[string]string{`C:\d\admin`: hostWant().Paths[1].SDDL}
	f, _ = runHost(t, h, false)
	if len(f) != 1 || f[0].Attribute != "exists" || f[0].Kind != "path" {
		t.Fatalf("%v", f)
	}
}

func TestCompareSkipsAdminRowsHourly(t *testing.T) {
	h := &FakeHostReader{
		Services: map[string]ServiceWant{"svc": hostWant().Services[0]},
		Paths:    map[string]string{`C:\d\root`: hostWant().Paths[0].SDDL},
		// admin path, logon right, event source all absent / unreadable
		Err: map[string]error{`C:\d\admin`: ad.ErrNotReadable, "S-1-5-21-1-2-3-1105": ad.ErrNotReadable, "adhibp": ad.ErrNotReadable},
	}
	f, e := runHost(t, h, false)
	if len(f) != 0 || len(e) != 0 {
		t.Fatalf("%v %v", f, e)
	}
}

func TestCompareLogonRightAdmin(t *testing.T) {
	h := hostFake()
	h.Rights = map[string]bool{}
	h.Sources = map[string]bool{}
	f, e := runHost(t, h, true)
	if len(e) != 0 || len(f) != 2 {
		t.Fatalf("%v %v", f, e)
	}
	if f[0].Kind != "eventsource" || f[0].Attribute != "exists" || f[0].Hourly {
		t.Fatalf("%+v", f[0])
	}
	if f[1].Kind != "logon-right" || f[1].Object != "S-1-5-21-1-2-3-1105" || f[1].Attribute != "log on as a service" || f[1].Hourly {
		t.Fatalf("%+v", f[1])
	}
}

func TestCompareHostNotReadable(t *testing.T) {
	h := hostFake()
	h.Err = map[string]error{`C:\d\root`: fs.ErrPermission, "S-1-5-21-1-2-3-1105": ad.ErrNotReadable, "svc": ad.ErrNotReadable}
	f, e := runHost(t, h, true)
	if len(f) != 0 || len(e) != 3 {
		t.Fatalf("%v %v", f, e)
	}
	for _, c := range e {
		if c.Detail != DetailNotReadable {
			t.Fatalf("%+v", c)
		}
	}
	if !errors.Is(fs.ErrPermission, fs.ErrPermission) {
		t.Fatal()
	}
}

func TestComparePathReparsePoint(t *testing.T) {
	h := hostFake()
	h.Err = map[string]error{`C:\d\root`: ErrReparsePoint}
	f, e := runHost(t, h, false)
	if len(e) != 0 || len(f) != 1 || f[0].Kind != "path" || f[0].Attribute != "reparse point" ||
		f[0].Expected != "a plain file or folder" || f[0].Found != "reparse point" || !f[0].Hourly {
		t.Fatalf("%v %v", f, e)
	}
}

// A service whose desired SDDL is empty keeps its default DACL: there is
// nothing to compare, so the row is skipped (no finding, no not-readable).
func TestCompareServiceNoWantedSDDLSkipped(t *testing.T) {
	want := hostWant()
	want.Services[0].SDDL = ""
	h := hostFake()
	for _, got := range []string{"", "D:(A;;GA;;;WD)"} {
		s := h.Services["svc"]
		s.SDDL = got
		h.Services["svc"] = s
		f, e := Compare(context.Background(), want, ad.NewFake(), h, true)
		if len(f) != 0 || len(e) != 0 {
			t.Fatalf("live %q: %v %v", got, f, e)
		}
	}
}

func TestDriftChannelMissing(t *testing.T) {
	want := hostWant()
	want.EventChannels = []string{"adhibp-Operational", "adhibp-Admin"}
	h := hostFake()
	h.Channels = map[string]bool{"adhibp-Operational": true, "adhibp-Admin": true}
	if f, e := Compare(context.Background(), want, ad.NewFake(), h, true); len(f) != 0 || len(e) != 0 {
		t.Fatalf("clean host: %v %v", f, e)
	}
	delete(h.Channels, "adhibp-Operational")
	f, e := Compare(context.Background(), want, ad.NewFake(), h, true)
	if len(e) != 0 || len(f) != 1 {
		t.Fatalf("%v %v", f, e)
	}
	if f[0].Kind != "eventchannel" || f[0].Object != "adhibp-Operational" || f[0].Attribute != "exists" || f[0].Hourly {
		t.Fatalf("%+v", f[0])
	}
	// The sync identity cannot read the registry key: not drift.
	h.Err = map[string]error{"adhibp-Operational": ad.ErrNotReadable}
	if f, _ := Compare(context.Background(), want, ad.NewFake(), h, false); len(f) != 0 {
		t.Fatalf("an unreadable channel is not drift: %v", f)
	}
}
