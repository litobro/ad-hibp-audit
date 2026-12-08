package plan

import (
	"strconv"
	"strings"
	"testing"
)

// plan inspects every managed path as an elevated administrator, opening it
// for READ_CONTROL|FILE_READ_ATTRIBUTES (and SYNCHRONIZE). Owner rights give
// only READ_CONTROL, so every path's own DACL must grant Administrators at
// least those metadata rights in a non-inherit-only entry; otherwise the
// next plan fails with "Access is denied" (found on a real host for
// names.key and the spool folders).
func TestLayoutAdministratorsCanInspect(t *testing.T) {
	const need = 0x20000 | 0x80 | 0x100000 // READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE
	for _, p := range layout(`C:\ProgramData\adhibp`) {
		if !adminMask(p.SDDL, need) {
			t.Errorf("%s: SDDL %s does not grant Administrators READ_CONTROL|FILE_READ_ATTRIBUTES|SYNCHRONIZE", p.Path, p.SDDL)
		}
	}
}

func adminMask(sddl string, need uint64) bool {
	for _, ace := range strings.Split(sddl, "(")[1:] {
		f := strings.Split(strings.TrimSuffix(ace, ")"), ";")
		if len(f) < 6 || f[0] != "A" || f[5] != "BA" || strings.Contains(f[1], "IO") {
			continue
		}
		var m uint64
		switch f[2] {
		case "FA":
			m = 0x1f01ff
		case "FR":
			m = 0x120089
		default:
			v, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
			if err != nil {
				continue
			}
			m = v
		}
		if m&need == need {
			return true
		}
	}
	return false
}
