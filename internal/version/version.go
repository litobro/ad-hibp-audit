// Package version holds the build version of adhibp.
package version

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Version, Commit and Date are set at build time with -ldflags "-X
// .../internal/version.Version=<v>" and friends (see the Makefile).
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// ErrDev is returned by Parse for an unstamped build.
var ErrDev = errors.New("version: unstamped dev build")

// String is the human-readable build identity, for `adhibp version`.
func String() string {
	return fmt.Sprintf("adhibp %s (%s, %s)", Version, Commit, Date)
}

// Semver is a parsed release version. Suffix is what follows the first "-"
// after the core, as git describe writes it: "" for a bare tag, or for
// v1.2.3-4-gabc1234-dirty, "4-gabc1234-dirty".
type Semver struct {
	Major, Minor, Patch int
	Suffix              string
}

// Parse reads v1.2.3, 1.2.3 or a git describe form such as
// v1.2.3-4-gabc1234[-dirty]. The unstamped "dev" version is ErrDev.
func Parse(s string) (Semver, error) {
	if s == "dev" {
		return Semver{}, ErrDev
	}
	core, suffix, hasSuffix := strings.Cut(strings.TrimPrefix(s, "v"), "-")
	if hasSuffix && suffix == "" {
		return Semver{}, fmt.Errorf("version: %q has an empty suffix", s)
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return Semver{}, fmt.Errorf("version: %q is not MAJOR.MINOR.PATCH", s)
	}
	var n [3]int
	for i, p := range parts {
		if !isDigits(p) {
			return Semver{}, fmt.Errorf("version: %q has a non-numeric component %q", s, p)
		}
		v, err := strconv.Atoi(p)
		if err != nil {
			return Semver{}, fmt.Errorf("version: %q: %w", s, err)
		}
		n[i] = v
	}
	return Semver{Major: n[0], Minor: n[1], Patch: n[2], Suffix: suffix}, nil
}

// Compare orders two versions: -1 if a < b, 0 if equal, 1 if a > b. The core
// is compared numerically. A bare tag sorts before any suffixed version of
// the same core. Two suffixes whose first part is a number (a git describe
// distance) compare by that distance, then by the rest of the suffix. Any
// other suffixes compare as plain strings.
func Compare(a, b Semver) int {
	for _, pair := range [][2]int{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		if c := cmpInt(pair[0], pair[1]); c != 0 {
			return c
		}
	}
	switch {
	case a.Suffix == b.Suffix:
		return 0
	case a.Suffix == "":
		return -1
	case b.Suffix == "":
		return 1
	}
	da, ra, okA := distance(a.Suffix)
	db, rb, okB := distance(b.Suffix)
	if !okA || !okB {
		return strings.Compare(a.Suffix, b.Suffix)
	}
	if c := cmpInt(da, db); c != 0 {
		return c
	}
	return strings.Compare(ra, rb)
}

// distance splits a suffix "N-rest" into N and rest when N is a number.
func distance(suffix string) (int, string, bool) {
	first, rest, _ := strings.Cut(suffix, "-")
	if !isDigits(first) {
		return 0, "", false
	}
	n, err := strconv.Atoi(first)
	if err != nil {
		return 0, "", false
	}
	return n, rest, true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
