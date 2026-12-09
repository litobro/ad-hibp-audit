package drift

import "github.com/litobro/ad-hibp-audit/internal/ad"

// NormalizeSD reduces a self-relative security descriptor to what apply
// manages: the owner (when keepOwner), the protected bit and the explicit
// DACL entries in order. Inherited entries, the group and the SACL are
// dropped, so a freshly set ACL and one read back compare equal. A NULL
// DACL (everyone, full control) stays distinct from an empty one: it is
// rendered without a DACL, which no managed ACL ever equals.
func NormalizeSD(b []byte, keepOwner bool) ([]byte, error) {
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
