package plan

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/stage"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

const psoSAM = "gmsa-hibp-pso$"

// stagingYAML turns the test config into one with policies.staging on and
// an identities.pso entry.
func stagingYAML(t *testing.T) []byte {
	t.Helper()
	src, err := os.ReadFile("testdata/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	for _, r := range [][2]string{
		{"      audit: { gmsa: gmsa-hibp-aud,  host: PWAUDIT01$ }\n", "      audit: { gmsa: gmsa-hibp-aud,  host: PWAUDIT01$ }\n      pso:   { gmsa: gmsa-hibp-pso,  host: PWAUDIT01$ }\n"},
		{"    policies:\n", "    policies:\n      staging: true\n"},
	} {
		if !strings.Contains(s, r[0]) {
			t.Fatalf("test config lacks %q", r[0])
		}
		s = strings.Replace(s, r[0], r[1], 1)
	}
	return []byte(s)
}

// setConfig rewrites the env's config file and loads it.
func (e *env) setConfig(t *testing.T, src []byte) {
	t.Helper()
	if err := os.WriteFile(e.cfgPath, src, 0o600); err != nil {
		t.Fatal(err)
	}
	e.load(t)
}

func newStagingEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.setConfig(t, stagingYAML(t))
	return e
}

// withApplyDB gives e a real apply.db registry.
func withApplyDB(t *testing.T, e *env) *state.ApplyDB {
	t.Helper()
	st, err := state.OpenApply(filepath.Join(t.TempDir(), "apply.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e.reg = st
	return st
}

// stageableGUIDs are the schema GUIDs of ad.StageableAttributes, in order.
var stageableGUIDs = []ad.GUID{ad.AttrMinPwdLength, ad.AttrPwdHistoryLength, ad.AttrPwdComplexity, ad.AttrMaxPwdAge,
	ad.AttrMinPwdAge, ad.AttrLockoutThreshold, ad.AttrLockoutDuration, ad.AttrLockoutWindow}

func TestPlanStagingOffUnchanged(t *testing.T) {
	// The existing goldens are compared byte for byte by
	// TestPlanFromScratchGolden and TestUninstallReverseOrder; here the
	// staging-only parts must be absent.
	e := newEnv(t)
	p, m, err := build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if m.PSO != nil || p.PSOGMSA != "" {
		t.Fatalf("staging off: PSO identity %+v, plan PSOGMSA %q", m.PSO, p.PSOGMSA)
	}
	for _, c := range p.Changes {
		if strings.Contains(c.Target, "pso") && c.Kind != "pso" && c.Kind != "ace" || strings.Contains(c.Detail, psoSAM) {
			t.Errorf("staging off, yet %+v", c)
		}
	}
	for _, s := range m.Paths {
		if strings.Contains(s.SDDL, "{pso}") || strings.Contains(s.Path, `\pso`) {
			t.Errorf("staging off, yet path %+v", s)
		}
	}
}

func TestPlanStagingOn(t *testing.T) {
	e := newStagingEnv(t)
	p, m, err := build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := p.Render(&out); err != nil {
		t.Fatal(err)
	}
	golden(t, "scratch-staging.golden", out.Bytes())

	if p.PSOGMSA != psoSAM {
		t.Fatalf("plan PSOGMSA %q", p.PSOGMSA)
	}
	g := find(p, "gmsa", "create", psoSAM)
	if g == nil || !slices.Equal(g.Op.Retrievers, []string{"PWAUDIT01$"}) || !g.NeedsDA {
		t.Fatalf("PSO gMSA change: %+v", g)
	}
	if find(p, "logon-right", "grant", psoSAM) == nil {
		t.Fatal("no logon right for the PSO gMSA")
	}
	svc := find(p, "service", "create", PSOService)
	if svc == nil {
		t.Fatal("no adhibp-pso service")
	}
	if s := svc.Op.Service; s.StartType != StartDemand || s.Command != `"C:\Program Files\adhibp\adhibp.exe" service pso` ||
		s.Account != `CORP\`+psoSAM || s.SDDL != auditServiceSDDL {
		t.Fatalf("adhibp-pso service %+v", s)
	}

	root := e.host.Root()
	wantPaths := map[string]string{
		root + `\state\pso`:               "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;{pso})(A;;0x100020;;;{sync})",
		root + `\state\pso\staged.json`:   "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{pso})",
		root + `\state\pso\pause.json`:    "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{pso})",
		root + `\state\pso\due.json`:      "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sync})",
		root + `\state\pso\results.jsonl`: "O:BAD:PAI(A;;FR;;;SY)(A;;FR;;;BA)(A;;0x12019d;;;{pso})",
		root + `\events\pso`:              "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{pso})(A;OICI;0x1200a9;;;{sync})(A;OICI;0x1200a9;;;BA)",
		root + `\logs\pso`:                "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{pso})(A;OICI;0x1200a9;;;BA)",
	}
	for path, sddl := range wantPaths {
		c := find(p, "path", "create", path)
		if c == nil || c.Op.Path.SDDL != sddl {
			t.Errorf("%s: change %+v, want SDDL %s", path, c, sddl)
		}
	}
	// The PSO gMSA reads adhibp.yaml and traverses to its folders; it gets
	// nothing else under the root.
	sddlOf := map[string]string{}
	for _, s := range m.Paths {
		sddlOf[s.Path] = s.SDDL
	}
	if s := sddlOf[root+`\adhibp.yaml`]; !strings.Contains(s, "(A;;FR;;;{pso})") {
		t.Errorf("adhibp.yaml %s: the PSO gMSA cannot read it", s)
	}
	for _, f := range []string{root, root + `\state`, root + `\events`, root + `\logs`} {
		if s := sddlOf[f]; !strings.Contains(s, "(A;;0x1200a9;;;{pso})") {
			t.Errorf("%s %s: the PSO gMSA cannot traverse it", f, s)
		}
	}
	for path, s := range sddlOf {
		if _, ok := wantPaths[path]; ok || !strings.Contains(s, "{pso}") {
			continue
		}
		switch path {
		case root + `\adhibp.yaml`, root, root + `\state`, root + `\events`, root + `\logs`:
			if n := strings.Count(s, "{pso}"); n != 1 {
				t.Errorf("%s: %d {pso} entries: %s", path, n, s)
			}
		default:
			t.Errorf("%s grants the PSO gMSA %s", path, s)
		}
	}

	// Per managed PSO: read plus exactly the eight attribute writes.
	for _, pso := range []string{"PSO PSO-Baseline", "PSO PSO-Rotate"} {
		var types []ad.GUID
		read := 0
		for _, c := range p.Changes {
			if c.Kind != "ace" || c.Target != pso || c.Op.ACE.Trustee != psoSAM {
				continue
			}
			switch a := c.Op.ACE; {
			case a.Mask == ad.RightGenericRead && a.ObjectType == (ad.GUID{}) && !a.InheritUsers:
				read++
			case a.Mask == ad.RightDSWriteProperty && !a.InheritUsers:
				types = append(types, a.ObjectType)
			default:
				t.Errorf("%s: unexpected ACE %+v", pso, a)
			}
		}
		if read != 1 || !slices.Equal(types, stageableGUIDs) {
			t.Errorf("%s: read %d, write property %v", pso, read, types)
		}
	}
}

func TestPSOGMSAHasNoOtherRights(t *testing.T) {
	e := newStagingEnv(t)
	_, m, err := build(context.Background(), e.cfg, e.hash, e.ad, e.reg, e.host, Options{})
	if err != nil {
		t.Fatal(err)
	}
	psoDNs := map[string]bool{}
	for _, p := range m.psoTargets {
		psoDNs[dnKey(p.DN)] = true
	}
	if len(psoDNs) != 2 {
		t.Fatalf("managed PSOs %+v", m.psoTargets)
	}
	allowed := map[ad.GUID]bool{}
	for _, g := range stageableGUIDs {
		allowed[g] = true
	}
	// Exactly: on each managed PSO read and the eight attribute writes, and
	// List Contents plus Read Control on the Password Settings Container.
	psc := dnKey(ad.PSOContainer(domainDN))
	n, list := 0, 0
	for _, a := range WantedACEs(m) {
		if !strings.EqualFold(a.Trustee, psoSAM) {
			continue
		}
		if a.InheritUsers {
			t.Errorf("inherited PSO gMSA ACE %+v", a)
		}
		switch dnKey(a.TargetDN) {
		case psc:
			list++
			if a.Mask != ad.RightDSListChildren|ad.RightReadControl || a.ObjectType != (ad.GUID{}) {
				t.Errorf("PSO gMSA ACE on the container: mask %#x object type %s", a.Mask, a.ObjectType)
			}
			continue
		default:
			if !psoDNs[dnKey(a.TargetDN)] {
				t.Errorf("PSO gMSA ACE on %s: %+v", a.TargetDN, a)
				continue
			}
		}
		n++
		read := a.Mask == ad.RightGenericRead && a.ObjectType == (ad.GUID{})
		write := a.Mask == ad.RightDSWriteProperty && allowed[a.ObjectType]
		if !read && !write {
			t.Errorf("PSO gMSA ACE with mask %#x object type %s", a.Mask, a.ObjectType)
		}
	}
	if n != 18 || list != 1 {
		t.Fatalf("%d PSO gMSA ACEs on the PSOs (want 18, 9 per PSO), %d on the container (want 1)", n, list)
	}
	// No other identity is granted anything on the attribute GUIDs.
	for _, a := range WantedACEs(m) {
		if allowed[a.ObjectType] && !strings.EqualFold(a.Trustee, psoSAM) {
			t.Errorf("%s granted %+v", a.Trustee, a)
		}
	}
}

func TestApplyStagingThenPlanIsEmpty(t *testing.T) {
	e := newStagingEnv(t)
	withApplyDB(t, e)
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	again := e.build(t)
	if len(again.Changes) != 0 {
		var b bytes.Buffer
		again.Render(&b)
		t.Fatalf("second plan not empty:\n%s", b.String())
	}
	ctx := context.Background()
	pso, err := e.ad.FindGMSA(ctx, psoSAM)
	if err != nil {
		t.Fatal(err)
	}
	host, _ := e.ad.SIDOf(ctx, "PWAUDIT01$")
	if !slices.Equal(pso.Retrievers, []string{host}) {
		t.Fatalf("PSO gMSA retrievers %v, want the host only", pso.Retrievers)
	}
	if !e.host.Rights[pso.SID] {
		t.Fatal("PSO gMSA has no logon right")
	}
	syn, _ := e.ad.FindGMSA(ctx, "gmsa-hibp-sync$")
	svc := e.host.Services[PSOService]
	if svc.Account != `CORP\`+psoSAM || !strings.Contains(svc.SDDL, "(A;;LCRP;;;"+syn.SID+")") || strings.Contains(svc.SDDL, "{") {
		t.Fatalf("adhibp-pso service %+v", svc)
	}
	root := e.host.Root()
	res := e.host.Paths[root+`\state\pso\results.jsonl`]
	if res.Dir || len(res.Data) != 0 || res.SDDL != "O:BAD:PAI(A;;FR;;;SY)(A;;FR;;;BA)(A;;0x12019d;;;"+pso.SID+")" {
		t.Fatalf("results.jsonl %+v", res)
	}
	for f, want := range map[string]string{
		"staged.json": `{"version":1,"entries":[]}` + "\n",
		"due.json":    `{"version":1,"due":[]}` + "\n",
		"pause.json":  `{"until":"0001-01-01T00:00:00Z"}` + "\n",
	} {
		if got := e.host.Paths[root+`\state\pso\`+f]; string(got.Data) != want || strings.Contains(got.SDDL, "{") {
			t.Errorf("%s: %+v, want contents %q", f, got, want)
		}
	}
	// The new files read as empty: no entries, no due times, not paused.
	dir := t.TempDir()
	read := func(name string) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, e.host.Paths[root+`\state\pso\`+name].Data, 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	if s, err := stage.ReadStaged(read("staged.json")); err != nil || len(s.Entries) != 0 {
		t.Errorf("staged.json: %+v %v", s, err)
	}
	if d, err := stage.ReadDue(read("due.json")); err != nil || len(d.Due) != 0 {
		t.Errorf("due.json: %+v %v", d, err)
	}
	if _, paused, err := stage.ReadPause(read("pause.json")); err != nil || paused {
		t.Errorf("pause.json: paused %t, %v", paused, err)
	}
	if r, err := stage.ReadResults(read("results.jsonl")); err != nil || len(r) != 0 {
		t.Errorf("results.jsonl: %+v %v", r, err)
	}
	for _, dn := range []string{"CN=PSO-Baseline," + ad.PSOContainer(domainDN), "CN=PSO-Rotate," + ad.PSOContainer(domainDN)} {
		sd, err := e.ad.ReadSD(ctx, dn)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, a := range sd.DACL.ACEs {
			if a.SID == pso.SID {
				n++
			}
		}
		if n != 9 {
			t.Errorf("%s: %d ACEs for the PSO gMSA, want 9", dn, n)
		}
	}
}

func TestStagingTurnedOffRevokes(t *testing.T) {
	for name, src := range map[string]func(t *testing.T) []byte{
		// The rollback path: staging and identities.pso both removed.
		"pso identity removed": func(t *testing.T) []byte {
			b, err := os.ReadFile("testdata/config.yaml")
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
		"staging false": func(t *testing.T) []byte {
			return bytes.Replace(stagingYAML(t), []byte("staging: true"), []byte("staging: false"), 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newStagingEnv(t)
			withApplyDB(t, e)
			if err := e.apply(t, e.build(t)); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			e.setConfig(t, src(t))
			p := e.build(t)
			revokes := map[string]int{}
			for _, c := range p.Changes {
				if c.Kind == "ace" && c.Action == "revoke" {
					if c.Op.Account != psoSAM {
						t.Errorf("revoke for another trustee: %+v", c)
						continue
					}
					if c.Op.Name == "" {
						t.Errorf("revoke not matched to its registry row: %+v", c)
					}
					revokes[c.Target]++
				}
				if c.Action == "create" || c.Action == "grant" {
					t.Errorf("staging off, yet %s %s %s", c.Action, c.Kind, c.Target)
				}
			}
			// The {pso} entries leave the ACLs of adhibp.yaml's folders.
			root := e.host.Root()
			for _, f := range []string{root, root + `\state`, root + `\events`, root + `\logs`} {
				c := find(p, "path", "set-acl", f)
				if c == nil || strings.Contains(c.Op.Path.SDDL, "{pso}") {
					t.Errorf("%s: change %+v, want its ACL set without {pso}", f, c)
				}
			}
			if revokes["PSO PSO-Baseline"] != 9 || revokes["PSO PSO-Rotate"] != 9 || revokes[ad.PSOContainer(domainDN)] != 1 || len(revokes) != 3 {
				t.Fatalf("revokes %v, want 9 on each PSO and 1 on the container", revokes)
			}
			if err := e.apply(t, p); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			ctx := context.Background()
			pso, _ := e.ad.FindGMSA(ctx, psoSAM)
			for _, dn := range []string{"CN=PSO-Baseline," + ad.PSOContainer(domainDN), "CN=PSO-Rotate," + ad.PSOContainer(domainDN), ad.PSOContainer(domainDN)} {
				sd, _ := e.ad.ReadSD(ctx, dn)
				for _, a := range sd.DACL.ACEs {
					if a.SID == pso.SID {
						t.Errorf("%s still grants the PSO gMSA %s", dn, a.SDDL())
					}
				}
			}
		})
	}
}

func TestUninstallListsPSO(t *testing.T) {
	e := newStagingEnv(t)
	st := withApplyDB(t, e)
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatal(err)
	}
	cs, err := Uninstall(st, e.host)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{KindGMSA + " " + psoSAM: "delete", KindService + " " + PSOService: "delete", KindLogonRight + " " + psoSAM: "revoke",
		KindPath + " " + e.host.Root() + `\state\pso`: "delete", KindPath + " " + e.host.Root() + `\events\pso`: "delete"}
	for _, c := range cs {
		if a, ok := want[c.Kind+" "+c.Target]; ok {
			if c.Action != a {
				t.Errorf("%s %s: action %s, want %s", c.Kind, c.Target, c.Action, a)
			}
			delete(want, c.Kind+" "+c.Target)
		}
	}
	if len(want) != 0 {
		t.Fatalf("uninstall does not list %v", want)
	}
	aces := 0
	for _, c := range cs {
		if c.Kind == KindACE && strings.HasSuffix(c.Target, " for "+psoSAM) {
			aces++
		}
	}
	if aces != 19 {
		t.Fatalf("uninstall lists %d PSO gMSA ACEs, want 19", aces)
	}
}

func TestEmitPS1Staging(t *testing.T) {
	e := newStagingEnv(t)
	var ps bytes.Buffer
	if err := EmitPS1(e.build(t), &ps); err != nil {
		t.Fatal(err)
	}
	s := ps.String()
	for _, want := range []string{
		"$PsoGmsa = (D 'Z21zYS1oaWJwLXBzbyQ=')",
		"if ($s.Contains('{pso}')) { $s = $s.Replace('{pso}', (Get-AdhibpSid $PsoGmsa)) }",
		"function Write-AdhibpTextFile(",
		"Set-AdhibpTextPath -Path (D '",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
}

func TestDesiredStateStaging(t *testing.T) {
	e := newStagingEnv(t)
	withApplyDB(t, e)
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatal(err)
	}
	d := e.desired(t)
	pso, _ := e.ad.FindGMSA(context.Background(), psoSAM)
	if d.PSOSID != pso.SID || !slices.Contains(d.LogonRights, pso.SID) {
		t.Fatalf("desired PSO SID %q, logon rights %v", d.PSOSID, d.LogonRights)
	}
	if !slices.ContainsFunc(d.GMSAs, func(g drift.GMSAWant) bool { return g.SAM == psoSAM }) {
		t.Fatalf("desired gMSAs %+v", d.GMSAs)
	}
	if !slices.ContainsFunc(d.Services, func(s drift.ServiceWant) bool { return s.Name == PSOService && s.SDDL != "" }) {
		t.Fatalf("desired services %+v", d.Services)
	}
	for _, p := range d.Paths {
		if strings.Contains(p.SDDL, "{") {
			t.Errorf("unresolved %s: %s", p.Path, p.SDDL)
		}
	}
	if tw := targetNamed(d, "PSO PSO-Baseline"); tw == nil || len(tw.ACEs) != 10 { // the sync's read and the PSO gMSA's nine
		t.Fatalf("desired PSO target %+v", tw)
	}
	// The hourly check (as the sync gMSA) treats an extra PSO gMSA ACE as
	// adhibp's; without staging desired.json carries no PSO SID.
	e2 := installed(t)
	if d2 := e2.desired(t); d2.PSOSID != "" {
		t.Fatalf("staging off: PSO SID %q", d2.PSOSID)
	}
}

func TestStagingLayoutExtras(t *testing.T) {
	root := `C:\R`
	base, l := layout(root), withStaging(root, layout(root))
	contents := func(l []PathSpec) []string {
		i := slices.IndexFunc(l, func(p PathSpec) bool { return p.Path == root+`\state\sync` })
		return l[i].Contents
	}
	if !slices.Contains(contents(l), "relay-pso.cursor") {
		t.Errorf("staging: state\\sync contents %v", contents(l))
	}
	if slices.Contains(contents(base), "relay-pso.cursor") {
		t.Errorf("staging off: state\\sync contents %v", contents(base))
	}
	i := slices.IndexFunc(l, func(p PathSpec) bool { return p.Path == root+`\logs\pso` })
	if i < 0 || l[i].Init != InitDir || slices.IndexFunc(l, func(p PathSpec) bool { return p.Path == root+`\logs` }) > i {
		t.Errorf("logs\\pso missing or before its parent")
	}
}

// apply creates the staged change files only when they are missing: an
// existing file keeps its contents, even when its ACL is set again.
func TestStagingFilesCreateOnly(t *testing.T) {
	e := newStagingEnv(t)
	withApplyDB(t, e)
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatal(err)
	}
	root := e.host.Root()
	files := map[string][]byte{
		"staged.json":   []byte(`{"version":1,"entries":[{"id":"s20270101T000000-abcd"}]}` + "\n"),
		"due.json":      []byte(`{"version":1,"due":["2027-01-01T00:00:00Z"]}` + "\n"),
		"pause.json":    []byte(`{"until":"2027-01-01T00:00:00Z"}` + "\n"),
		"results.jsonl": []byte(`{"id":"s1","outcome":"applied"}` + "\n"),
	}
	for f, b := range files {
		p := e.host.Paths[root+`\state\pso\`+f]
		p.Data = b
		p.SDDL = "O:BAD:PAI(A;;FA;;;BA)" // drifted ACL: plan sets it again
		e.host.Paths[root+`\state\pso\`+f] = p
	}
	p := e.build(t)
	for f := range files {
		c := find(p, "path", "set-acl", root+`\state\pso\`+f)
		if c == nil || c.Op.Regenerate {
			t.Fatalf("%s: change %+v", f, c)
		}
	}
	if err := e.apply(t, p); err != nil {
		t.Fatal(err)
	}
	for f, b := range files {
		got := e.host.Paths[root+`\state\pso\`+f]
		if !bytes.Equal(got.Data, b) || got.SDDL == "O:BAD:PAI(A;;FA;;;BA)" {
			t.Errorf("%s after apply: %+v", f, got)
		}
	}
	if again := e.build(t); len(again.Changes) != 0 {
		t.Fatalf("plan after apply: %+v", again.Changes)
	}
}

// With staging off, an installed adhibp-pso service is named in a warning
// with the manual steps; with no such service there is none.
func TestStagingOffWarnsInstalledPSOService(t *testing.T) {
	e := newStagingEnv(t)
	withApplyDB(t, e)
	if err := e.apply(t, e.build(t)); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("testdata/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	e.setConfig(t, src)
	warned := func(p *Plan) string {
		for _, w := range p.Warnings {
			if strings.Contains(w, PSOService) {
				return w
			}
		}
		return ""
	}
	w := warned(e.build(t))
	for _, want := range []string{"service adhibp-pso is installed but policies.staging is off (or identities.pso is removed)", "sc.exe stop adhibp-pso",
		"sc.exe delete adhibp-pso", `"log on as a service" right of CORP\` + psoSAM, e.host.Root() + `\state\pso`, e.host.Root() + `\events\pso`, e.host.Root() + `\logs\pso`} {
		if !strings.Contains(w, want) {
			t.Errorf("warning %q lacks %q", w, want)
		}
	}
	delete(e.host.Services, PSOService)
	if w := warned(e.build(t)); w != "" {
		t.Errorf("no service, yet warning %q", w)
	}
	if w := warned(newEnv(t).build(t)); w != "" {
		t.Errorf("fresh install, staging off: warning %q", w)
	}
}

// Only a gMSA apply created, still the same object, has its ACEs revoked
// once the config stops naming it: never an account that took its name,
// and never an adopted gMSA (it may hold delegations of its own).
func TestRegisteredGMSARevokeNeedsSameCreatedObject(t *testing.T) {
	for name, tc := range map[string]struct {
		guid    func(g ad.GUID) ad.GUID
		adopted bool
		warn    string
	}{
		"name reused": {guid: func(ad.GUID) ad.GUID { return ad.GUID{0xEE, 0xEE} }, warn: "its name now belongs to objectGUID"},
		"adopted":     {guid: func(g ad.GUID) ad.GUID { return g }, adopted: true, warn: "adopted gMSA " + psoSAM + " is no longer named by the config"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newStagingEnv(t)
			st := withApplyDB(t, e)
			if err := e.apply(t, e.build(t)); err != nil {
				t.Fatal(err)
			}
			info, err := e.ad.FindGMSA(context.Background(), psoSAM)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.Register(KindGMSA, psoSAM, tc.guid(info.GUID), tc.adopted); err != nil {
				t.Fatal(err)
			}
			src, err := os.ReadFile("testdata/config.yaml")
			if err != nil {
				t.Fatal(err)
			}
			e.setConfig(t, src)
			p := e.build(t)
			for _, c := range p.Changes {
				if c.Action == "revoke" {
					t.Errorf("revoke %+v", c)
				}
			}
			if !slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.Contains(w, tc.warn) }) {
				t.Errorf("no warning %q in %q", tc.warn, p.Warnings)
			}
		})
	}
}
