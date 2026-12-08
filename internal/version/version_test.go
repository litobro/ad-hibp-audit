package version

import (
	"errors"
	"testing"
)

func TestStringUnstamped(t *testing.T) {
	if got := String(); got != "adhibp dev (unknown, unknown)" {
		t.Fatalf("got %q", got)
	}
}

func TestParseCompare(t *testing.T) {
	a, _ := Parse("v2.1.0")
	b, _ := Parse("v2.1.0-3-gabc1234")
	c, _ := Parse("2.0.9")
	if Compare(a, b) >= 0 || Compare(c, a) >= 0 || Compare(a, a) != 0 {
		t.Fatal("order")
	}
	if _, err := Parse("dev"); !errors.Is(err, ErrDev) {
		t.Fatal("dev must be ErrDev")
	}
	if _, err := Parse("2.1"); err == nil {
		t.Fatal("2.1 must fail")
	}
}

func TestParseForms(t *testing.T) {
	cases := []struct {
		in   string
		want Semver
	}{
		{"v1.2.3", Semver{1, 2, 3, ""}},
		{"1.2.3", Semver{1, 2, 3, ""}},
		{"v1.2.3-4-gabc1234", Semver{1, 2, 3, "4-gabc1234"}},
		{"v1.2.3-4-gabc1234-dirty", Semver{1, 2, 3, "4-gabc1234-dirty"}},
	}
	for _, c := range cases {
		got, err := Parse(c.in)
		if err != nil || got != c.want {
			t.Fatalf("Parse(%q) = %+v, %v; want %+v", c.in, got, err, c.want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, in := range []string{"", "v1.2", "v1.x.3", "v1.2.3-", "v-1.2.3", "v1.2.3.4", "v+1.2.3"} {
		if _, err := Parse(in); err == nil {
			t.Fatalf("Parse(%q) must fail", in)
		}
	}
}

func TestCompareOrdering(t *testing.T) {
	mustParse := func(s string) Semver {
		t.Helper()
		v, err := Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	// Ascending order. A distance suffix sorts after the bare tag of the
	// same core, and larger distances sort later (numerically, not lexically).
	ordered := []string{
		"v2.0.9",
		"v2.1.0",
		"v2.1.0-2-gaaaaaaa",
		"v2.1.0-9-gaaaaaaa",
		"v2.1.0-10-gaaaaaaa",
		"v2.1.1",
		"v10.0.0",
	}
	for i := 0; i+1 < len(ordered); i++ {
		a, b := mustParse(ordered[i]), mustParse(ordered[i+1])
		if Compare(a, b) >= 0 || Compare(b, a) <= 0 {
			t.Fatalf("Compare(%s, %s) must be negative", ordered[i], ordered[i+1])
		}
	}
	if Compare(mustParse("v2.1.0-10-gaaaaaaa"), mustParse("v2.1.0-10-gaaaaaaa")) != 0 {
		t.Fatal("equal versions must compare 0")
	}
}
