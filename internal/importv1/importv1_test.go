package importv1

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
)

const (
	ouSales   = "OU=users,OU=Sales,OU=Users and Groups,DC=corp,DC=contoso,DC=com"
	ouFin     = "OU=users,OU=Finance,OU=Users and Groups,DC=corp,DC=contoso,DC=com"
	ouField   = "OU=users,OU=Field Ops,OU=Users and Groups,DC=corp,DC=contoso,DC=com"
	grpShadow = "CN=hibp-users,OU=Groups,OU=Users and Groups,DC=corp,DC=contoso,DC=com"
	grpRotate = "CN=hibp-users-rotate,OU=Groups,OU=Users and Groups,DC=corp,DC=contoso,DC=com"
	psoBase   = "CN=PSO-Baseline,CN=Password Settings Container,CN=System,DC=corp,DC=contoso,DC=com"
	psoRot    = "CN=PSO-Rotate,CN=Password Settings Container,CN=System,DC=corp,DC=contoso,DC=com"
)

func load(t *testing.T) *V1 {
	t.Helper()
	b, err := os.ReadFile("testdata/tasks.xml")
	if err != nil {
		t.Fatal(err)
	}
	v, err := FromTaskXML(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type fakeRes struct {
	groups map[string]string
	psos   map[string][]string
	prec   map[string]int
}

func (f fakeRes) GroupDN(_ context.Context, n string) (string, error) {
	if dn, ok := f.groups[n]; ok {
		return dn, nil
	}
	return "", ad.ErrNotFound
}
func (f fakeRes) PSOAppliedTo(_ context.Context, dn string) ([]string, error) { return f.psos[dn], nil }
func (f fakeRes) PSOPrecedence(_ context.Context, dn string) (int, error)     { return f.prec[dn], nil }

func setup() (*ad.Fake, fakeRes, map[string]ad.GUID) {
	d := ad.NewFake()
	g := map[string]ad.GUID{}
	for _, dn := range []string{ouSales, ouFin, ouField, grpShadow, grpRotate, psoBase, psoRot} {
		g[dn] = d.AddGroup(dn)
	}
	return d, fakeRes{
		groups: map[string]string{"hibp-users": grpShadow, "hibp-users-rotate": grpRotate},
		psos:   map[string][]string{grpShadow: {psoBase}, grpRotate: {psoRot}},
		prec:   map[string]int{psoBase: 20, psoRot: 10},
	}, g
}

func TestParseShadowActions(t *testing.T) {
	v := load(t)
	if len(v.Shadow) != 3 {
		t.Fatalf("shadow actions = %d", len(v.Shadow))
	}
	want := []string{ouSales, ouFin, ouField}
	for i, a := range v.Shadow {
		if a.OU != want[i] || a.Group != "hibp-users" || a.Filter != "enabled -eq $true" {
			t.Errorf("action %d = %+v", i, a)
		}
	}
	r, err := Convert(context.Background(), v, nil, "PWAUDIT01$", Options{})
	if err != nil {
		t.Fatal(err)
	}
	s := r.Config.Domain().Shadow
	if len(s) != 1 || len(s[0].Include) != 3 || !s[0].OnlyEnabled() {
		t.Fatalf("shadow = %+v", s)
	}
	if len(r.Warnings) != 0 {
		t.Errorf("warnings = %v", r.Warnings)
	}
}

func TestOtherFilterWarnsAndKeepsEnabledOnly(t *testing.T) {
	v := &V1{
		Shadow: []ShadowAction{{Task: "t", OU: ouSales, Group: "g1", Filter: "department -eq 'Sales'"}},
		Audit:  []AuditAction{{Task: "a", Group: "g1-rotate", TargetUserGroup: "CN=g1,DC=x"}},
	}
	r, err := Convert(context.Background(), v, nil, "H$", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Config.Domain().Shadow[0].OnlyEnabled() || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "department") {
		t.Errorf("warnings = %v", r.Warnings)
	}
}

func TestParseAuditArgs(t *testing.T) {
	v := load(t)
	if len(v.Audit) != 1 {
		t.Fatalf("audit actions = %d", len(v.Audit))
	}
	a := v.Audit[0]
	if a.Group != "hibp-users-rotate" || a.TargetUserGroup != grpShadow || a.Server != "dc01.corp.contoso.com" || a.Download != "y" {
		t.Fatalf("audit = %+v", a)
	}
	r, err := Convert(context.Background(), v, nil, "PWAUDIT01$", Options{})
	if err != nil {
		t.Fatal(err)
	}
	dom := r.Config.Domain()
	if dom.Policies.Rotate.Group != "hibp-users-rotate" ||
		!reflect.DeepEqual(dom.Audit.Scope, []string{"hibp-users"}) ||
		!reflect.DeepEqual(dom.DC.Fallbacks, []string{"dc01.corp.contoso.com"}) || dom.Name != "corp.contoso.com" {
		t.Errorf("domain = %+v", dom)
	}
	if len(v.Unshadow) != 1 || v.Unshadow[0].Group != "hibp-users" {
		t.Errorf("unshadow = %+v", v.Unshadow)
	}
}

func TestToConfigAdoptsByGUID(t *testing.T) {
	d, res, g := setup()
	r, err := Convert(context.Background(), load(t), d, "PWAUDIT01$", Options{PSOs: res, Groups: res})
	if err != nil {
		t.Fatal(err)
	}
	want := []Adopt{
		{KindOU, ouSales, g[ouSales]}, {KindOU, ouFin, g[ouFin]}, {KindOU, ouField, g[ouField]},
		{KindGroup, "hibp-users", g[grpShadow]}, {KindPSO, "PSO-Baseline", g[psoBase]},
		{KindGroup, "hibp-users-rotate", g[grpRotate]}, {KindPSO, "PSO-Rotate", g[psoRot]},
	}
	if !reflect.DeepEqual(r.Adopt, want) {
		t.Errorf("adopt = %+v\nwant %+v", r.Adopt, want)
	}
	p := r.Config.Domain().Policies
	if p.Baseline.Precedence != 20 || p.Rotate.Precedence != 10 {
		t.Errorf("precedence = %+v", p)
	}
	// Two-arg wrapper returns the same adoption list.
	_, ad2, _, err := ToConfig(context.Background(), load(t), d, "PWAUDIT01$")
	if err != nil || len(ad2) != 3 {
		t.Errorf("ToConfig adopt = %d err %v", len(ad2), err)
	}
}

func TestMultiplePSOsPicksLowestPrecedence(t *testing.T) {
	d, res, _ := setup()
	other := "CN=PSO-Other,CN=Password Settings Container,CN=System,DC=corp,DC=contoso,DC=com"
	d.AddGroup(other)
	res.psos[grpShadow] = []string{other, psoBase}
	res.prec[other] = 5
	r, err := Convert(context.Background(), load(t), d, "H$", Options{PSOs: res, Groups: res})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range r.Adopt {
		if a.Kind == KindPSO && a.Name == "PSO-Other" {
			found = true
		}
	}
	if !found || r.Config.Domain().Policies.Baseline.Precedence != 5 || len(r.Warnings) == 0 {
		t.Errorf("adopt = %+v warnings = %v", r.Adopt, r.Warnings)
	}
}

func TestToConfigReportOnly(t *testing.T) {
	r, err := Convert(context.Background(), load(t), nil, "PWAUDIT01$", Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := r.Config
	if c.Domain().Enforcement.Mode != "report-only" || c.Hashes.Mode != "full" || c.Domain().Audit.GraceDays != 14 {
		t.Errorf("config = %+v", c)
	}
	b, err := Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "adhibp.yaml")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(p)
	if err != nil {
		t.Fatalf("config.Load: %v\n%s", err, b)
	}
	if !strings.Contains(string(b), "replicate: nearest") || !strings.Contains(string(b), "replication_concurrency: 4") {
		t.Errorf("import-v1 did not write dc.replicate / audit.replication_concurrency:\n%s", b)
	}
	if c.Hashes.MaxAge != config.DefaultHashesMaxAge || got.Hashes.MaxAge != config.DefaultHashesMaxAge {
		t.Errorf("hashes.max_age = %v (loaded %v), want %v", c.Hashes.MaxAge, got.Hashes.MaxAge, config.DefaultHashesMaxAge)
	}
	if got.Domain().Enforcement.Mode != "report-only" {
		t.Errorf("loaded mode = %s", got.Domain().Enforcement.Mode)
	}
}

func TestTasksToDisableListed(t *testing.T) {
	v := load(t)
	want := []string{`\Shadow Users`, `\Unshadow Disabled Users`, `\Audit Passwords`}
	if !reflect.DeepEqual(v.Tasks, want) {
		t.Errorf("tasks = %v", v.Tasks)
	}
	_, _, dis, err := ToConfig(context.Background(), v, nil, "H$")
	if err != nil || !reflect.DeepEqual(dis, want) {
		t.Errorf("disable = %v err %v", dis, err)
	}
	r, _ := Convert(context.Background(), v, nil, "H$", Options{})
	if !reflect.DeepEqual(r.SuggestedIdentities, []string{"svc-hibp$"}) || len(r.Notes) == 0 {
		t.Errorf("identities = %v", r.SuggestedIdentities)
	}
}

func TestUTF16AndConcatenated(t *testing.T) {
	b, err := os.ReadFile("testdata/tasks-utf16.xml")
	if err != nil {
		t.Fatal(err)
	}
	if b[0] != 0xFF || b[1] != 0xFE {
		t.Fatal("fixture is not UTF-16LE")
	}
	a, _ := os.ReadFile("testdata/tasks.xml")
	v, err := FromTaskXMLs([]io.Reader{bytes.NewReader(b), bytes.NewReader(a)})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Audit) != 2 || len(v.Shadow) != 3 {
		t.Errorf("audit %d shadow %d", len(v.Audit), len(v.Shadow))
	}
	if _, err := FromTaskXML(strings.NewReader("<nope/>")); err == nil {
		t.Error("expected error without a Task")
	}
}

func TestTokenize(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{`-filter 'enabled -eq $true'`, []string{"-filter", "enabled -eq $true"}},
		{`-ou 'OU=users,OU=Field Ops,DC=corp,DC=contoso,DC=com' -group x`, []string{"-ou", "OU=users,OU=Field Ops,DC=corp,DC=contoso,DC=com", "-group", "x"}},
		{`-n 'O''Brien' -s "dc 01" bare`, []string{"-n", "O'Brien", "-s", "dc 01", "bare"}},
		{`"C:\Program Files\x\powershell.exe"  C:\s\A.ps1`, []string{`C:\Program Files\x\powershell.exe`, `C:\s\A.ps1`}},
		{`-q "say ""hi"""`, []string{"-q", `say "hi"`}},
		{``, nil},
	}
	for _, c := range cases {
		if got := Tokenize(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("Tokenize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCommandWrappedInDashCommand(t *testing.T) {
	v := &V1{}
	ok := v.addCommand("t", Tokenize(`powershell.exe -NoProfile -Command "& 'C:\s\ShadowUsers.ps1' -ou 'OU=a,DC=x' -group 'g'"`))
	if !ok || len(v.Shadow) != 1 || v.Shadow[0].Group != "g" || v.Shadow[0].OU != "OU=a,DC=x" {
		t.Errorf("shadow = %+v", v.Shadow)
	}
}
