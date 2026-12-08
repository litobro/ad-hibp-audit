package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiffKeyPaths(t *testing.T) {
	a := []byte("version: 1\ndomains:\n  - name: corp.contoso.com\n    dc:\n      prefer: dc1\n")
	b := []byte("version: 1\ndomains:\n  - name: corp.contoso.com\n    dc:\n      prefer: dc1\n      replicate: dc2\n")
	got, _ := Diff(a, b)
	if len(got) != 1 || got[0].String() != "+ domains[0].dc.replicate: dc2" {
		t.Fatalf("%v", got)
	}
	got, _ = Diff(b, a)
	if got[0].String() != "- domains[0].dc.replicate: dc2" {
		t.Fatal(got)
	}
	c := bytes.Replace(b, []byte("dc2"), []byte("dc3"), 1)
	got, _ = Diff(b, c)
	if got[0].String() != "domains[0].dc.replicate: dc2 → dc3" {
		t.Fatal(got)
	}
	if got, _ := Diff(a, a); len(got) != 0 {
		t.Fatal("identical must be empty")
	}
}

func TestDiffSequencesAndSubtrees(t *testing.T) {
	a := []byte("domains:\n  - shadow:\n      - include:\n          - ou: A\n")
	b := []byte("domains:\n  - shadow:\n      - include:\n          - ou: B\n          - ou: C\n      - group: g\n        include:\n          - ou: D\n")
	got, err := Diff(a, b)
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, k := range got {
		s = append(s, k.String())
	}
	want := []string{
		"domains[0].shadow[0].include[0].ou: A → B",
		"+ domains[0].shadow[0].include[1].ou: C",
		"+ domains[0].shadow[1].group: g",
		"+ domains[0].shadow[1].include[0].ou: D",
	}
	if strings.Join(s, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", s)
	}
	// Whole subtree removed: one change per leaf; comments and order ignored.
	got, _ = Diff([]byte("# c\nx:\n  b: 1\n  a: 2\n"), []byte("{}\n"))
	if len(got) != 2 || got[0].String() != "- x.a: 2" || got[1].String() != "- x.b: 1" {
		t.Fatalf("%v", got)
	}
	if got, _ := Diff([]byte("a: 1\nb: 2\n"), []byte("b: 2 # c\na: 1\n")); len(got) != 0 {
		t.Fatalf("order/comment diff: %v", got)
	}
	if _, err := Diff([]byte("a: [\n"), nil); err == nil {
		t.Fatal("bad yaml must error")
	}
}

func TestLeafPaths(t *testing.T) {
	have := map[string]bool{}
	for _, p := range LeafPaths() {
		have[p] = true
	}
	for _, p := range []string{"version", "domains[].dc.replicate", "domains[].shadow[].include[].ou",
		"domains[].audit.scope[]", "domains[].policies.baseline.lockout.duration", "outputs.email.alerts",
		"outputs.syslog[].target", "outputs.jsonl.dir"} {
		if !have[p] {
			t.Errorf("missing leaf %s", p)
		}
	}
	if have["domains"] || have["outputs.email"] || have["domains[]"] {
		t.Error("non-leaf listed")
	}
}

func TestParseRejectsUnknownKey(t *testing.T) {
	_, perr := Parse([]byte("version: 1\nbogus: 1\n"))
	if perr == nil || !strings.Contains(perr.Error(), "bogus") {
		t.Fatalf("%v", perr)
	}
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte("version: 1\nbogus: 1\n"), 0o600)
	_, lerr := Load(p)
	if lerr == nil || strings.TrimPrefix(lerr.Error(), "parse "+p+": ") != strings.TrimPrefix(perr.Error(), "parse config: ") {
		t.Fatalf("Load %v vs Parse %v", lerr, perr)
	}
}

func TestReadHashMatchesHash(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	raw := []byte("version: 1\nbogus: 1\n")
	os.WriteFile(p, raw, 0o600)
	cfg, got, sha, err := Read(p) // invalid config: raw and sha still returned
	if err == nil || cfg != nil || !bytes.Equal(got, raw) {
		t.Fatalf("%v %v", cfg, err)
	}
	h, _ := Hash(p)
	if sha != h {
		t.Fatalf("sha %s != hash %s", sha, h)
	}
}
