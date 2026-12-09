package ad

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Self-relative security descriptors (MS-DTYP 2.4.6), as stored in
// nTSecurityDescriptor and msDS-GroupMSAMembership. The parser keeps every
// ACE it does not understand as raw bytes so a read-modify-write never drops
// or rewrites ACEs it was not asked to touch.

// Security descriptor control bits.
const (
	SEDACLPresent       uint16 = 0x0004
	SESACLPresent       uint16 = 0x0010
	SEDACLAutoInherited uint16 = 0x0400
	SEDACLProtected     uint16 = 0x1000
	SESelfRelative      uint16 = 0x8000
)

// ACE types.
const (
	AceAccessAllowed       byte = 0x00
	AceAccessDenied        byte = 0x01
	AceSystemAudit         byte = 0x02
	AceAccessAllowedObject byte = 0x05
	AceAccessDeniedObject  byte = 0x06
	AceSystemAuditObject   byte = 0x07
)

// ACE flags.
const (
	AceObjectInherit    byte = 0x01
	AceContainerInherit byte = 0x02
	AceNoPropagate      byte = 0x04
	AceInheritOnly      byte = 0x08
	AceInherited        byte = 0x10
)

// Object ACE flags.
const (
	AceObjectTypePresent          uint32 = 0x1
	AceInheritedObjectTypePresent uint32 = 0x2
)

// Directory access rights.
const (
	RightDSListChildren  uint32 = 0x4     // List Contents
	RightReadControl     uint32 = 0x20000 // READ_CONTROL: read the security descriptor
	RightDSReadProperty  uint32 = 0x10
	RightDSWriteProperty uint32 = 0x20
	RightDSControlAccess uint32 = 0x100
)

const (
	aclRevision   byte = 2
	aclRevisionDS byte = 4
	sdHeaderLen        = 20
	aclHeaderLen       = 8
)

// ErrBadSD is returned for a malformed security descriptor.
var ErrBadSD = errors.New("ad: malformed security descriptor")

// ACE is one access control entry. Known types are decoded; any other type
// is kept verbatim in Raw and re-emitted unchanged.
type ACE struct {
	Type, Flags         byte
	Mask                uint32
	ObjectFlags         uint32 // object ACE types only
	ObjectType          GUID   // valid when ObjectFlags&AceObjectTypePresent
	InheritedObjectType GUID   // valid when ObjectFlags&AceInheritedObjectTypePresent
	SID                 string // S-1-... form
	Raw                 []byte // whole ACE for types this package does not decode
}

// ACL is a list of ACEs.
type ACL struct {
	Revision byte
	ACEs     []ACE
}

// SecurityDescriptor is a parsed self-relative security descriptor. A
// missing owner or group is "". The SACL is kept as raw bytes.
type SecurityDescriptor struct {
	Control      uint16
	Owner, Group string
	SACL         []byte
	DACL         *ACL
}

func isObjectACE(t byte) bool {
	return t == AceAccessAllowedObject || t == AceAccessDeniedObject || t == AceSystemAuditObject
}

func isKnownACE(t byte) bool {
	return t == AceAccessAllowed || t == AceAccessDenied || t == AceSystemAudit || isObjectACE(t)
}

// ParseSID decodes a binary SID and returns its string form and length.
func ParseSID(b []byte) (string, int, error) {
	if len(b) < 8 {
		return "", 0, fmt.Errorf("%w: short SID", ErrBadSD)
	}
	n := int(b[1])
	if b[0] != 1 || n > 15 {
		return "", 0, fmt.Errorf("%w: bad SID header", ErrBadSD)
	}
	size := 8 + 4*n
	if len(b) < size {
		return "", 0, fmt.Errorf("%w: truncated SID", ErrBadSD)
	}
	var auth uint64
	for _, c := range b[2:8] {
		auth = auth<<8 | uint64(c)
	}
	var s strings.Builder
	s.WriteString("S-1-")
	if auth >= 1<<32 {
		fmt.Fprintf(&s, "0x%012X", auth)
	} else {
		s.WriteString(strconv.FormatUint(auth, 10))
	}
	for i := 0; i < n; i++ {
		s.WriteByte('-')
		s.WriteString(strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[8+4*i:])), 10))
	}
	return s.String(), size, nil
}

// SIDBytes encodes a SID string ("S-1-5-21-...") in binary form.
func SIDBytes(sid string) ([]byte, error) {
	parts := strings.Split(sid, "-")
	if len(parts) < 3 || !strings.EqualFold(parts[0], "S") || parts[1] != "1" || len(parts)-3 > 15 {
		return nil, fmt.Errorf("ad: invalid SID %q", sid)
	}
	var auth uint64
	var err error
	if h, ok := strings.CutPrefix(strings.ToLower(parts[2]), "0x"); ok {
		auth, err = strconv.ParseUint(h, 16, 48)
	} else {
		auth, err = strconv.ParseUint(parts[2], 10, 48)
	}
	if err != nil {
		return nil, fmt.Errorf("ad: invalid SID %q", sid)
	}
	subs := parts[3:]
	b := make([]byte, 8+4*len(subs))
	b[0], b[1] = 1, byte(len(subs))
	for i := 0; i < 6; i++ {
		b[7-i] = byte(auth >> (8 * i))
	}
	for i, p := range subs {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("ad: invalid SID %q", sid)
		}
		binary.LittleEndian.PutUint32(b[8+4*i:], uint32(v))
	}
	return b, nil
}

// ParseGUIDString parses "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" into the
// mixed-endian binary layout AD uses on the wire (and in object ACEs).
func ParseGUIDString(s string) (GUID, error) {
	var g GUID
	h := strings.ReplaceAll(strings.Trim(s, "{}"), "-", "")
	if len(h) != 32 || len(s) < 36 {
		return g, fmt.Errorf("ad: invalid GUID %q", s)
	}
	var raw [16]byte
	for i := 0; i < 16; i++ {
		v, err := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
		if err != nil {
			return g, fmt.Errorf("ad: invalid GUID %q", s)
		}
		raw[i] = byte(v)
	}
	g[0], g[1], g[2], g[3] = raw[3], raw[2], raw[1], raw[0]
	g[4], g[5] = raw[5], raw[4]
	g[6], g[7] = raw[7], raw[6]
	copy(g[8:], raw[8:])
	return g, nil
}

// MustGUID is ParseGUIDString for constants.
func MustGUID(s string) GUID {
	g, err := ParseGUIDString(s)
	if err != nil {
		panic(err)
	}
	return g
}

// String renders g in the usual registry form, lower case.
func (g GUID) String() string {
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15])
}

// ParseSD decodes a self-relative security descriptor. Every offset and
// length is bounds-checked; it never panics on hostile input.
func ParseSD(b []byte) (*SecurityDescriptor, error) {
	if len(b) < sdHeaderLen || b[0] != 1 {
		return nil, fmt.Errorf("%w: bad header", ErrBadSD)
	}
	sd := &SecurityDescriptor{Control: binary.LittleEndian.Uint16(b[2:])}
	if sd.Control&SESelfRelative == 0 {
		return nil, fmt.Errorf("%w: not self-relative", ErrBadSD)
	}
	offOwner := binary.LittleEndian.Uint32(b[4:])
	offGroup := binary.LittleEndian.Uint32(b[8:])
	offSACL := binary.LittleEndian.Uint32(b[12:])
	offDACL := binary.LittleEndian.Uint32(b[16:])
	at := func(off uint32) ([]byte, error) {
		if off < sdHeaderLen || uint64(off) >= uint64(len(b)) {
			return nil, fmt.Errorf("%w: offset %d out of range", ErrBadSD, off)
		}
		return b[off:], nil
	}
	if offOwner != 0 {
		p, err := at(offOwner)
		if err != nil {
			return nil, err
		}
		if sd.Owner, _, err = ParseSID(p); err != nil {
			return nil, err
		}
	}
	if offGroup != 0 {
		p, err := at(offGroup)
		if err != nil {
			return nil, err
		}
		if sd.Group, _, err = ParseSID(p); err != nil {
			return nil, err
		}
	}
	if offSACL != 0 && sd.Control&SESACLPresent != 0 {
		p, err := at(offSACL)
		if err != nil {
			return nil, err
		}
		n, err := aclSize(p)
		if err != nil {
			return nil, err
		}
		sd.SACL = append([]byte(nil), p[:n]...)
	}
	if offDACL != 0 && sd.Control&SEDACLPresent != 0 {
		p, err := at(offDACL)
		if err != nil {
			return nil, err
		}
		if sd.DACL, err = parseACL(p); err != nil {
			return nil, err
		}
	}
	return sd, nil
}

func aclSize(b []byte) (int, error) {
	if len(b) < aclHeaderLen {
		return 0, fmt.Errorf("%w: short ACL", ErrBadSD)
	}
	n := int(binary.LittleEndian.Uint16(b[2:]))
	if n < aclHeaderLen || n > len(b) {
		return 0, fmt.Errorf("%w: bad ACL size", ErrBadSD)
	}
	return n, nil
}

func parseACL(b []byte) (*ACL, error) {
	size, err := aclSize(b)
	if err != nil {
		return nil, err
	}
	acl := &ACL{Revision: b[0]}
	count := int(binary.LittleEndian.Uint16(b[4:]))
	p := b[aclHeaderLen:size]
	for i := 0; i < count; i++ {
		if len(p) < 4 {
			return nil, fmt.Errorf("%w: truncated ACE %d", ErrBadSD, i)
		}
		as := int(binary.LittleEndian.Uint16(p[2:]))
		if as < 8 || as > len(p) {
			return nil, fmt.Errorf("%w: bad ACE %d size", ErrBadSD, i)
		}
		a, err := parseACE(p[:as])
		if err != nil {
			return nil, fmt.Errorf("ACE %d: %w", i, err)
		}
		acl.ACEs = append(acl.ACEs, a)
		p = p[as:]
	}
	return acl, nil
}

func parseACE(b []byte) (ACE, error) {
	a := ACE{Type: b[0], Flags: b[1]}
	if !isKnownACE(a.Type) {
		a.Raw = append([]byte(nil), b...)
		return a, nil
	}
	a.Mask = binary.LittleEndian.Uint32(b[4:])
	p := b[8:]
	if isObjectACE(a.Type) {
		if len(p) < 4 {
			return a, fmt.Errorf("%w: short object ACE", ErrBadSD)
		}
		a.ObjectFlags = binary.LittleEndian.Uint32(p)
		p = p[4:]
		if a.ObjectFlags&^(AceObjectTypePresent|AceInheritedObjectTypePresent) != 0 {
			return a, fmt.Errorf("%w: unknown object ACE flags %#x", ErrBadSD, a.ObjectFlags)
		}
		if a.ObjectFlags&AceObjectTypePresent != 0 {
			if len(p) < 16 {
				return a, fmt.Errorf("%w: short object type", ErrBadSD)
			}
			copy(a.ObjectType[:], p)
			p = p[16:]
		}
		if a.ObjectFlags&AceInheritedObjectTypePresent != 0 {
			if len(p) < 16 {
				return a, fmt.Errorf("%w: short inherited object type", ErrBadSD)
			}
			copy(a.InheritedObjectType[:], p)
			p = p[16:]
		}
	}
	sid, n, err := ParseSID(p)
	if err != nil {
		return a, err
	}
	a.SID = sid
	if pad := p[n:]; len(pad) > 0 {
		// Trailing bytes after the SID (application data) are legal but this
		// package cannot round-trip them through the decoded form.
		a = ACE{Type: b[0], Flags: b[1], Raw: append([]byte(nil), b...)}
	}
	return a, nil
}

func (a ACE) marshal() ([]byte, error) {
	if a.Raw != nil {
		return append([]byte(nil), a.Raw...), nil
	}
	sid, err := SIDBytes(a.SID)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 8, 8+4+32+len(sid))
	b[0], b[1] = a.Type, a.Flags
	binary.LittleEndian.PutUint32(b[4:], a.Mask)
	if isObjectACE(a.Type) {
		b = binary.LittleEndian.AppendUint32(b, a.ObjectFlags)
		if a.ObjectFlags&AceObjectTypePresent != 0 {
			b = append(b, a.ObjectType[:]...)
		}
		if a.ObjectFlags&AceInheritedObjectTypePresent != 0 {
			b = append(b, a.InheritedObjectType[:]...)
		}
	}
	b = append(b, sid...)
	if len(b) > 0xFFFF {
		return nil, fmt.Errorf("%w: ACE too large", ErrBadSD)
	}
	binary.LittleEndian.PutUint16(b[2:], uint16(len(b)))
	return b, nil
}

// Marshal encodes the ACL.
func (acl *ACL) Marshal() ([]byte, error) {
	rev := acl.Revision
	if rev == 0 {
		rev = aclRevision
	}
	b := make([]byte, aclHeaderLen)
	for _, a := range acl.ACEs {
		if a.Raw == nil && isObjectACE(a.Type) {
			rev = aclRevisionDS
		}
		ab, err := a.marshal()
		if err != nil {
			return nil, err
		}
		b = append(b, ab...)
	}
	if len(b) > 0xFFFF || len(acl.ACEs) > 0xFFFF {
		return nil, fmt.Errorf("%w: ACL too large", ErrBadSD)
	}
	b[0] = rev
	binary.LittleEndian.PutUint16(b[2:], uint16(len(b)))
	binary.LittleEndian.PutUint16(b[4:], uint16(len(acl.ACEs)))
	return b, nil
}

// Marshal encodes sd in self-relative form: header, owner, group, SACL, DACL.
// The present bits of Control follow the fields.
func (sd *SecurityDescriptor) Marshal() ([]byte, error) {
	b := make([]byte, sdHeaderLen)
	ctl := sd.Control | SESelfRelative
	ctl &^= SESACLPresent | SEDACLPresent
	put := func(off int, part []byte) {
		binary.LittleEndian.PutUint32(b[off:], uint32(len(b)))
		b = append(b, part...)
	}
	if sd.Owner != "" {
		o, err := SIDBytes(sd.Owner)
		if err != nil {
			return nil, err
		}
		put(4, o)
	}
	if sd.Group != "" {
		g, err := SIDBytes(sd.Group)
		if err != nil {
			return nil, err
		}
		put(8, g)
	}
	if sd.SACL != nil {
		ctl |= SESACLPresent
		put(12, sd.SACL)
	}
	if sd.DACL != nil {
		d, err := sd.DACL.Marshal()
		if err != nil {
			return nil, err
		}
		ctl |= SEDACLPresent
		put(16, d)
	}
	b[0] = 1
	binary.LittleEndian.PutUint16(b[2:], ctl)
	return b, nil
}

// Matches reports whether a grants at least want: same allow type, trustee,
// object and inherited object types and inheritance flags (ignoring the
// inherited marker), and a mask that covers want's.
func (a ACE) Matches(want ACE) bool {
	return a.Raw == nil && a.Type == want.Type && strings.EqualFold(a.SID, want.SID) &&
		a.Mask&want.Mask == want.Mask &&
		a.Flags&^AceInherited == want.Flags&^AceInherited &&
		a.ObjectFlags == want.ObjectFlags &&
		(a.ObjectFlags&AceObjectTypePresent == 0 || a.ObjectType == want.ObjectType) &&
		(a.ObjectFlags&AceInheritedObjectTypePresent == 0 || a.InheritedObjectType == want.InheritedObjectType)
}

// HasACE reports whether the DACL already holds an ACE matching want.
func (sd *SecurityDescriptor) HasACE(want ACE) bool {
	if sd.DACL == nil {
		return false
	}
	for _, a := range sd.DACL.ACEs {
		if a.Matches(want) {
			return true
		}
	}
	return false
}

// ErrNilDACL is returned when a security descriptor has no DACL. A NULL
// DACL grants everyone full access; adding one ACE to it would replace
// "everyone" with "only this trustee" in the other direction, so callers
// refuse instead of guessing.
var ErrNilDACL = errors.New("ad: security descriptor has a NULL DACL")

// isDenyType reports whether t is a deny ACE type, callback variants
// included (ACCESS_DENIED_CALLBACK 0x0A, ACCESS_DENIED_CALLBACK_OBJECT 0x0C).
func isDenyType(t byte) bool {
	switch t {
	case AceAccessDenied, AceAccessDeniedObject, 0x0A, 0x0C:
		return true
	}
	return false
}

// WithAddedACE returns a DACL-only descriptor for writing back with the
// DACL_SECURITY_INFORMATION flag: inherited ACEs are dropped (the directory
// recomputes them), the explicit ACEs are kept in order and want is placed
// after the last explicit deny ACE and before the explicit allows, which
// keeps a canonical DACL canonical. A NULL DACL is refused.
func (sd *SecurityDescriptor) WithAddedACE(want ACE) (*SecurityDescriptor, error) {
	if sd.DACL == nil {
		return nil, ErrNilDACL
	}
	out := &SecurityDescriptor{Control: sd.Control & (SEDACLProtected | SEDACLAutoInherited), DACL: &ACL{Revision: aclRevisionDS}}
	var explicit []ACE
	for _, a := range sd.DACL.ACEs {
		if a.Flags&AceInherited == 0 {
			explicit = append(explicit, a)
		}
	}
	pos := 0
	for i, a := range explicit {
		if isDenyType(a.Type) {
			pos = i + 1
		}
	}
	acl := append([]ACE(nil), explicit[:pos]...)
	acl = append(acl, want)
	acl = append(acl, explicit[pos:]...)
	out.DACL.ACEs = acl
	return out, nil
}

// Equal reports whether a and b are the same ACE: type, flags, mask, object
// flags and types (where present), and trustee; an undecoded ACE equals
// only the same bytes.
func (a ACE) Equal(b ACE) bool {
	if a.Raw != nil || b.Raw != nil {
		return a.Raw != nil && b.Raw != nil && string(a.Raw) == string(b.Raw)
	}
	return a.Type == b.Type && a.Flags == b.Flags && a.Mask == b.Mask && a.ObjectFlags == b.ObjectFlags &&
		(a.ObjectFlags&AceObjectTypePresent == 0 || a.ObjectType == b.ObjectType) &&
		(a.ObjectFlags&AceInheritedObjectTypePresent == 0 || a.InheritedObjectType == b.InheritedObjectType) &&
		strings.EqualFold(a.SID, b.SID)
}

// WithoutACE returns a DACL-only descriptor for writing back with the
// DACL_SECURITY_INFORMATION flag: the explicit ACEs in order, minus every
// one Equal to want (inherited ACEs are dropped; the directory recomputes
// them). removed counts the ACEs taken out; it is 0 when want is not an
// explicit ACE of sd. A NULL DACL is refused.
func (sd *SecurityDescriptor) WithoutACE(want ACE) (out *SecurityDescriptor, removed int, err error) {
	if sd.DACL == nil {
		return nil, 0, ErrNilDACL
	}
	out = &SecurityDescriptor{Control: sd.Control & (SEDACLProtected | SEDACLAutoInherited), DACL: &ACL{Revision: aclRevisionDS}}
	for _, a := range sd.DACL.ACEs {
		switch {
		case a.Flags&AceInherited != 0:
		case a.Equal(want):
			removed++
		default:
			out.DACL.ACEs = append(out.DACL.ACEs, a)
		}
	}
	return out, removed, nil
}

// DACLProtected reports whether inheritance from the parent is blocked.
func (sd *SecurityDescriptor) DACLProtected() bool { return sd.Control&SEDACLProtected != 0 }

// SDDL renders the ACE in SDDL form, for display only.
func (a ACE) SDDL() string {
	if a.Raw != nil {
		return fmt.Sprintf("(raw type %#x)", a.Type)
	}
	t := map[byte]string{AceAccessAllowed: "A", AceAccessDenied: "D", AceSystemAudit: "AU",
		AceAccessAllowedObject: "OA", AceAccessDeniedObject: "OD", AceSystemAuditObject: "OU"}[a.Type]
	var fl strings.Builder
	for _, f := range []struct {
		bit byte
		s   string
	}{{AceObjectInherit, "OI"}, {AceContainerInherit, "CI"}, {AceNoPropagate, "NP"}, {AceInheritOnly, "IO"}, {AceInherited, "ID"}} {
		if a.Flags&f.bit != 0 {
			fl.WriteString(f.s)
		}
	}
	var rights string
	switch a.Mask {
	case RightDSControlAccess:
		rights = "CR"
	case RightDSWriteProperty:
		rights = "WP"
	case RightDSReadProperty:
		rights = "RP"
	default:
		rights = fmt.Sprintf("0x%x", a.Mask)
	}
	var ot, it string
	if a.ObjectFlags&AceObjectTypePresent != 0 {
		ot = a.ObjectType.String()
	}
	if a.ObjectFlags&AceInheritedObjectTypePresent != 0 {
		it = a.InheritedObjectType.String()
	}
	return fmt.Sprintf("(%s;%s;%s;%s;%s;%s)", t, fl.String(), rights, ot, it, a.SID)
}
