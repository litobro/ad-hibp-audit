package plan

import (
	"fmt"
	"strings"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// normalizeSD reduces a self-relative security descriptor to what apply
// manages: the owner (when keepOwner), the protected bit and the explicit
// DACL entries in order. Inherited entries, the group and the SACL are
// dropped, so a freshly set ACL and one read back compare equal. A NULL
// DACL (everyone, full control) stays distinct from an empty one: it is
// rendered without a DACL, which no managed ACL ever equals.
func normalizeSD(b []byte, keepOwner bool) ([]byte, error) {
	sd, err := ad.ParseSD(b)
	if err != nil {
		return nil, err
	}
	out := &ad.SecurityDescriptor{Control: sd.Control & ad.SEDACLProtected, DACL: &ad.ACL{}}
	if sd.DACL == nil {
		out.DACL = nil
	}
	if keepOwner {
		out.Owner = sd.Owner
	}
	if sd.DACL != nil && out.DACL != nil {
		out.DACL.Revision = sd.DACL.Revision
		for _, a := range sd.DACL.ACEs {
			if a.Flags&ad.AceInherited == 0 {
				out.DACL.ACEs = append(out.DACL.ACEs, a)
			}
		}
	}
	return out.Marshal()
}

// writeMask is any right that lets a principal change or replace a file:
// write/append data, delete, write DAC/owner, generic write/all. For a
// folder, FILE_DELETE_CHILD (0x40) is added: it lets the holder delete
// and so replace any file inside.
const (
	writeMask     = 0x2 | 0x4 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000
	deleteChild   = 0x40
	aceAllowedCB  = 0x09 // ACCESS_ALLOWED_CALLBACK
	aceAllowedCBO = 0x0B // ACCESS_ALLOWED_CALLBACK_OBJECT
	aceCompound   = 0x04 // ACCESS_ALLOWED_COMPOUND
)

// untrustedWriters lists who, other than SYSTEM, Administrators and
// TrustedInstaller, can change or replace the file or folder: an untrusted
// owner (owners can always rewrite the DACL), an allow entry with a write
// right, and any allow entry this package cannot decode (callback,
// compound or other raw allow types are assumed to grant everything).
func untrustedWriters(sdBytes []byte, isDir bool) ([]string, error) {
	sd, err := ad.ParseSD(sdBytes)
	if err != nil {
		return nil, err
	}
	var out []string
	if sd.Owner != "" && !trustedWriters[strings.ToUpper(sd.Owner)] {
		out = append(out, "owner "+sd.Owner)
	}
	if sd.DACL == nil {
		return append(out, "(null DACL: everyone)"), nil
	}
	mask := uint32(writeMask)
	if isDir {
		mask |= deleteChild
	}
	for _, a := range sd.DACL.ACEs {
		if a.Flags&ad.AceInheritOnly != 0 {
			continue
		}
		if a.Raw != nil {
			if a.Type == aceAllowedCB || a.Type == aceAllowedCBO || a.Type == aceCompound {
				out = append(out, fmt.Sprintf("(undecoded allow entry, type %#x)", a.Type))
			}
			continue
		}
		if (a.Type == ad.AceAccessAllowed || a.Type == ad.AceAccessAllowedObject) && a.Mask&mask != 0 && !trustedWriters[strings.ToUpper(a.SID)] {
			out = append(out, a.SID)
		}
	}
	return out, nil
}

// trustedWriters may own or write the service binary.
var trustedWriters = trustedOwners

// isNullDACL reports whether a self-relative descriptor has no usable DACL
// (NULL or absent): Windows then grants everyone full access.
func isNullDACL(b []byte) (bool, error) {
	sd, err := ad.ParseSD(b)
	if err != nil {
		return false, err
	}
	return sd.DACL == nil, nil
}
