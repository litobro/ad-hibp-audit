package plan

import (
	"strings"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// normalizeSD reduces a self-relative security descriptor to what apply
// manages: the owner (when keepOwner), the protected bit and the explicit
// DACL entries in order. Inherited entries, the group and the SACL are
// dropped, so a freshly set ACL and one read back compare equal.
func normalizeSD(b []byte, keepOwner bool) ([]byte, error) {
	sd, err := ad.ParseSD(b)
	if err != nil {
		return nil, err
	}
	out := &ad.SecurityDescriptor{Control: sd.Control & ad.SEDACLProtected, DACL: &ad.ACL{}}
	if keepOwner {
		out.Owner = sd.Owner
	}
	if sd.DACL != nil {
		out.DACL.Revision = sd.DACL.Revision
		for _, a := range sd.DACL.ACEs {
			if a.Flags&ad.AceInherited == 0 {
				out.DACL.ACEs = append(out.DACL.ACEs, a)
			}
		}
	}
	return out.Marshal()
}

// writeMask is any right that lets a principal change or replace a file.
const writeMask = 0x2 | 0x4 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000 // write/append data, delete, write DAC/owner, generic write/all

// trustedWriters may hold write access to the service binary.
var trustedWriters = map[string]bool{
	"S-1-5-18":     true, // SYSTEM
	"S-1-5-32-544": true, // Administrators
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true, // TrustedInstaller
}

// untrustedWriters lists principals other than SYSTEM, Administrators and
// TrustedInstaller that an allow entry of the DACL lets write the file.
func untrustedWriters(sdBytes []byte) ([]string, error) {
	sd, err := ad.ParseSD(sdBytes)
	if err != nil {
		return nil, err
	}
	var out []string
	if sd.DACL == nil {
		return []string{"(null DACL: everyone)"}, nil
	}
	for _, a := range sd.DACL.ACEs {
		if a.Raw != nil || a.Flags&ad.AceInheritOnly != 0 {
			continue
		}
		if (a.Type == ad.AceAccessAllowed || a.Type == ad.AceAccessAllowedObject) && a.Mask&writeMask != 0 && !trustedWriters[strings.ToUpper(a.SID)] {
			out = append(out, a.SID)
		}
	}
	return out, nil
}
