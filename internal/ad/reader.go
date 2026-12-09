package ad

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// ErrNotReadable means the object was returned but a required attribute was
// not in it (the bound identity cannot read it). The wrapped message names
// the attribute. A vanished object is ErrNotFound instead.
var ErrNotReadable = errors.New("ad: attribute not readable")

// Directory access rights used when checking what a trustee holds.
const (
	RightGenericRead   uint32 = 0x20094
	RightWriteDAC      uint32 = 0x40000
	RightWriteOwner    uint32 = 0x80000
	RightGenericAll    uint32 = 0x10000000
	RightGenericWrite  uint32 = 0x40000000
	RightDSSelf        uint32 = 0x8
	uacAccountDisabled        = 0x2
)

// GroupAttrs is the part of a group that drift compares.
type GroupAttrs struct {
	DN, Name  string
	GroupType int32
}

// GMSAState is the part of a gMSA that drift compares and revert restores.
type GMSAState struct {
	DN, SAM    string
	Retrievers []string // SIDs allowed by msDS-GroupMSAMembership
	// RetrieversExact is false when msDS-GroupMSAMembership is not exactly
	// the form GMSAMembershipSD writes (see GMSARetrievers), even if the
	// SIDs match: a deny ACE, another mask, ACE flags or another owner.
	RetrieversExact bool
	Enabled         bool // userAccountControl ACCOUNTDISABLE clear
	SPNs            []string
}

// ObjectReader reads managed objects by objectGUID. Each method returns
// ErrNotFound when the object is gone and ErrNotReadable when it is returned
// without a required attribute.
type ObjectReader interface {
	ReadPSOByGUID(ctx context.Context, g GUID) (PSOInfo, error)
	// ReadSDByGUID returns the owner and DACL (SD flags 0x5, no SACL).
	ReadSDByGUID(ctx context.Context, g GUID) (*SecurityDescriptor, error)
	ReadGroupAttrs(ctx context.Context, g GUID) (GroupAttrs, error)
	ReadGMSAState(ctx context.Context, g GUID) (GMSAState, error)
	// Visible reads g at base scope with no attribute but objectGUID: nil
	// when the bound identity sees the object, ErrNotFound when it does not
	// (deleted, or hidden by missing List Contents on its parent).
	Visible(ctx context.Context, g GUID) error
}

var _ ObjectReader = (*ldapDir)(nil)

func notReadable(attr, dn string) error {
	return fmt.Errorf("%w: %s of %s", ErrNotReadable, attr, dn)
}

func hasAttr(e *ldap.Entry, attr string) bool { return len(e.GetRawAttributeValue(attr)) > 0 }

// parsePSOEntry parses a msDS-PasswordSettings entry read with psoReadAttrs.
func parsePSOEntry(e *ldap.Entry) (PSOInfo, error) {
	for _, a := range psoAttrNames {
		if !hasAttr(e, a) {
			return PSOInfo{}, notReadable(a, e.DN)
		}
	}
	g, err := guidFromBytes(e.GetRawAttributeValue("objectGUID"))
	if err != nil {
		return PSOInfo{}, err
	}
	s, err := ParsePSOAttributes(e.GetAttributeValue)
	if err != nil {
		return PSOInfo{}, fmt.Errorf("%s: %w", e.DN, err)
	}
	return PSOInfo{GUID: g, DN: e.DN, Name: e.GetAttributeValue("cn"), Settings: s, AppliesTo: e.GetAttributeValues("msDS-PSOAppliesTo")}, nil
}

// parseGMSAEntry parses a gMSA entry read with gmsaAttrs. A missing
// msDS-GroupMSAMembership reads as no retrievers (plan then rewrites it).
func parseGMSAEntry(e *ldap.Entry) (GMSAInfo, error) {
	g, err := guidFromBytes(e.GetRawAttributeValue("objectGUID"))
	if err != nil {
		return GMSAInfo{}, err
	}
	sid, err := sidOf(e)
	if err != nil {
		return GMSAInfo{}, err
	}
	r, exact, err := GMSARetrievers(e.GetRawAttributeValue("msDS-GroupMSAMembership"))
	if err != nil {
		return GMSAInfo{}, fmt.Errorf("ad: %s msDS-GroupMSAMembership: %w", e.DN, err)
	}
	return GMSAInfo{GUID: g, DN: e.DN, SAM: e.GetAttributeValue("sAMAccountName"), SID: sid,
		DNSHostName: e.GetAttributeValue("dNSHostName"), Retrievers: r, RetrieversExact: exact}, nil
}

// parseGMSAState parses a gMSA entry read with gmsaStateAttrs. Unlike
// parseGMSAEntry it requires userAccountControl, and msDS-GroupMSAMembership
// unless absentIsEmpty: LDAP returns an attribute that was cleared exactly
// as one the bound identity cannot read, so only an administrator (who can
// read it) may take absent as no retrievers.
func parseGMSAState(e *ldap.Entry, absentIsEmpty bool) (GMSAState, error) {
	req := []string{"userAccountControl"}
	if !absentIsEmpty {
		req = append(req, "msDS-GroupMSAMembership")
	}
	for _, a := range req {
		if !hasAttr(e, a) {
			return GMSAState{}, notReadable(a, e.DN)
		}
	}
	uac, err := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
	if err != nil {
		return GMSAState{}, fmt.Errorf("ad: %s userAccountControl %q", e.DN, e.GetAttributeValue("userAccountControl"))
	}
	r, exact, err := GMSARetrievers(e.GetRawAttributeValue("msDS-GroupMSAMembership"))
	if err != nil {
		return GMSAState{}, fmt.Errorf("ad: %s msDS-GroupMSAMembership: %w", e.DN, err)
	}
	return GMSAState{DN: e.DN, SAM: e.GetAttributeValue("sAMAccountName"), Retrievers: r, RetrieversExact: exact,
		Enabled: uac&uacAccountDisabled == 0, SPNs: e.GetAttributeValues("servicePrincipalName")}, nil
}

// parseSDEntry parses the nTSecurityDescriptor of an entry.
func parseSDEntry(e *ldap.Entry) (*SecurityDescriptor, error) {
	b := e.GetRawAttributeValue("nTSecurityDescriptor")
	if len(b) == 0 {
		return nil, notReadable("nTSecurityDescriptor", e.DN)
	}
	return ParseSD(b)
}

func parseGroupAttrs(e *ldap.Entry) (GroupAttrs, error) {
	for _, a := range []string{"sAMAccountName", "groupType"} {
		if !hasAttr(e, a) {
			return GroupAttrs{}, notReadable(a, e.DN)
		}
	}
	t, err := strconv.ParseInt(e.GetAttributeValue("groupType"), 10, 32)
	if err != nil {
		return GroupAttrs{}, fmt.Errorf("ad: %s groupType %q", e.DN, e.GetAttributeValue("groupType"))
	}
	return GroupAttrs{DN: e.DN, Name: e.GetAttributeValue("sAMAccountName"), GroupType: int32(t)}, nil
}

var gmsaStateAttrs = []string{"sAMAccountName", "userAccountControl", "msDS-GroupMSAMembership", "servicePrincipalName"}

// guidDN is the LDAP "well-known object" DN form that addresses an object by
// objectGUID: <GUID=hex>.
func guidDN(g GUID) string { return fmt.Sprintf("<GUID=%x>", g[:]) }

func (d *ldapDir) byGUID(ctx context.Context, g GUID, attrs []string, extra ...ldap.Control) (*ldap.Entry, error) {
	return d.one(ctx, guidDN(g), ldap.ScopeBaseObject, "(objectClass=*)", attrs, extra...)
}

// extendedDNOID is LDAP_SERVER_EXTENDED_DN_OID: DN-valued attributes come
// back as "<GUID=hex>;<SID=hex>;dn" (hex format, the default without a
// control value), so a link is resolved to its objectGUID in the same read.
const extendedDNOID = "1.2.840.113556.1.4.529"

func extendedDNControl() ldap.Control {
	return &ldap.ControlString{ControlType: extendedDNOID, Criticality: true}
}

// parseExtendedDN splits an extended DN ("<GUID=hex>;<SID=hex>;dn") into
// the objectGUID and the plain DN. A value without a GUID part returns
// the zero GUID and the value as given.
func parseExtendedDN(v string) (GUID, string, error) {
	var g GUID
	for strings.HasPrefix(v, "<") {
		end := strings.Index(v, ">")
		if end < 0 {
			return GUID{}, "", fmt.Errorf("ad: bad extended DN %q", v)
		}
		part := v[1:end]
		v = strings.TrimPrefix(v[end+1:], ";")
		if h, ok := strings.CutPrefix(part, "GUID="); ok {
			b, err := hex.DecodeString(h)
			if err != nil {
				return GUID{}, "", fmt.Errorf("ad: bad extended DN GUID %q", h)
			}
			if g, err = guidFromBytes(b); err != nil {
				return GUID{}, "", err
			}
		}
	}
	return g, v, nil
}

func (d *ldapDir) ReadPSOByGUID(ctx context.Context, g GUID) (PSOInfo, error) {
	e, err := d.byGUID(ctx, g, psoReadAttrs, extendedDNControl())
	if err != nil {
		return PSOInfo{}, err
	}
	if _, dn, err := parseExtendedDN(e.DN); err == nil {
		e.DN = dn
	}
	p, err := parsePSOEntry(e)
	if err != nil {
		return PSOInfo{}, err
	}
	p.AppliesTo, p.AppliesToGUIDs = nil, nil
	for _, v := range e.GetAttributeValues("msDS-PSOAppliesTo") {
		ag, dn, err := parseExtendedDN(v)
		if err != nil {
			return PSOInfo{}, err
		}
		p.AppliesTo = append(p.AppliesTo, dn)
		p.AppliesToGUIDs = append(p.AppliesToGUIDs, ag)
	}
	return p, nil
}

func (d *ldapDir) Visible(ctx context.Context, g GUID) error {
	_, err := d.byGUID(ctx, g, []string{"objectGUID"})
	return err
}

func (d *ldapDir) ReadSDByGUID(ctx context.Context, g GUID) (*SecurityDescriptor, error) {
	e, err := d.byGUID(ctx, g, []string{"nTSecurityDescriptor"}, sdFlagsControl(secInfoOwner|secInfoDACL))
	if err != nil {
		return nil, err
	}
	return parseSDEntry(e)
}

func (d *ldapDir) ReadGroupAttrs(ctx context.Context, g GUID) (GroupAttrs, error) {
	e, err := d.byGUID(ctx, g, []string{"sAMAccountName", "groupType"})
	if err != nil {
		return GroupAttrs{}, err
	}
	return parseGroupAttrs(e)
}

func (d *ldapDir) ReadGMSAState(ctx context.Context, g GUID) (GMSAState, error) {
	e, err := d.byGUID(ctx, g, gmsaStateAttrs)
	if err != nil {
		return GMSAState{}, err
	}
	return parseGMSAState(e, false)
}

// ReadGMSAStateAdmin is ReadGMSAState for plan, apply and the drift
// commands, run as an administrator: an absent msDS-GroupMSAMembership
// (PrincipalsAllowedToRetrieveManagedPassword cleared) reads as no
// retrievers, so plan rewrites it. The hourly check keeps ReadGMSAState.
func (d *ldapDir) ReadGMSAStateAdmin(ctx context.Context, g GUID) (GMSAState, error) {
	e, err := d.byGUID(ctx, g, gmsaStateAttrs)
	if err != nil {
		return GMSAState{}, err
	}
	return parseGMSAState(e, true)
}

func (d *ldapDir) SetOwner(ctx context.Context, dn, sid string) error {
	b, err := (&SecurityDescriptor{Owner: sid}).Marshal()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	req := ldap.NewModifyRequest(dn, []ldap.Control{sdFlagsControl(secInfoOwner)})
	req.Replace("nTSecurityDescriptor", []string{string(b)})
	return mapErr(d.conn.Modify(req))
}

// SetEnabled flips only the ACCOUNTDISABLE bit of userAccountControl.
func (d *ldapDir) SetEnabled(ctx context.Context, dn string, enabled bool) error {
	e, err := d.one(ctx, dn, ldap.ScopeBaseObject, "(objectClass=*)", []string{"userAccountControl"})
	if err != nil {
		return err
	}
	if !hasAttr(e, "userAccountControl") {
		return notReadable("userAccountControl", dn)
	}
	uac, err := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
	if err != nil {
		return fmt.Errorf("ad: %s userAccountControl %q", dn, e.GetAttributeValue("userAccountControl"))
	}
	if enabled {
		uac &^= uacAccountDisabled
	} else {
		uac |= uacAccountDisabled
	}
	req := ldap.NewModifyRequest(dn, nil)
	req.Replace("userAccountControl", []string{strconv.FormatInt(uac, 10)})
	return mapErr(d.conn.Modify(req))
}

// ClearSPNs removes every servicePrincipalName.
func (d *ldapDir) ClearSPNs(ctx context.Context, dn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	req := ldap.NewModifyRequest(dn, nil)
	req.Replace("servicePrincipalName", []string{})
	return mapErr(d.conn.Modify(req))
}
