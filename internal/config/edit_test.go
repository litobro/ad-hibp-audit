package config

import (
	"strings"
	"testing"
)

const editSample = `# top comment
domains:
    # about dc
    - name: corp.contoso.com
      dc:
        prefer: pdc
        replicate: nearest # keep me

      audit:
        window: "01:00-05:00"
      shadow:
        - include:
            - ou: OU=A,DC=corp,DC=contoso,DC=com
`

func TestSetPathKeepsComments(t *testing.T) {
	out, err := SetPath([]byte(editSample), "domains[0].dc.replicate", "dc7.corp.contoso.com")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(editSample, "replicate: nearest", "replicate: dc7.corp.contoso.com", 1)
	if string(out) != want {
		t.Fatalf("got:\n%s", out)
	}
	out, err = SetPath([]byte(editSample), "domains[0].audit.window", "02:00-04:00")
	if err != nil || !strings.Contains(string(out), `window: "02:00-04:00"`) || !strings.Contains(string(out), "# top comment") {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestSetPathReencodeKeepsComments(t *testing.T) {
	out, err := SetPath([]byte(editSample), "domains[0].shadow[0].include", []OURef{{OU: "OU=B"}})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "# top comment") || !strings.Contains(s, "# about dc") || !strings.Contains(s, "# keep me") || !strings.Contains(s, "OU=B") || strings.Contains(s, "OU=A") {
		t.Fatalf("got:\n%s", s)
	}
}

func TestSetPathCreatesLeaf(t *testing.T) {
	in := "# c\ndomains:\n    - name: x\n      dc:\n        prefer: pdc\n"
	out, err := SetPath([]byte(in), "domains[0].dc.replicate", "nearest")
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := GetPath(out, "domains[0].dc.replicate"); !ok || v != "nearest" || !strings.HasPrefix(string(out), "# c\n") {
		t.Fatalf("%q\n%s", v, out)
	}
	if _, err := SetPath([]byte(in), "domains[1].dc.replicate", "x"); err == nil {
		t.Fatal("missing list index accepted")
	}
	if _, err := SetPath([]byte(in), "domains[0].audit.window", "x"); err == nil {
		t.Fatal("missing parent accepted")
	}
}

func TestGetList(t *testing.T) {
	l, ok := GetList([]byte(editSample), "domains[0].shadow[0].include")
	if !ok || len(l) != 1 || l[0] != "OU=A,DC=corp,DC=contoso,DC=com" {
		t.Fatalf("%v %v", l, ok)
	}
}
