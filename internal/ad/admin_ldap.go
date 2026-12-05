package ad

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

var _ Admin = (*ldapDir)(nil)

// LDAP_SERVER_SD_FLAGS_OID selects which parts of nTSecurityDescriptor are
// read or written.
const sdFlagsOID = "1.2.840.113556.1.4.801"

// Security information flags for the SD flags control.
const (
	secInfoOwner = 0x1
	secInfoGroup = 0x2
	secInfoDACL  = 0x4
)

// sdFlagsControl encodes SDFlagsRequestValue ::= SEQUENCE { Flags INTEGER }
// for flags below 128 (all this package uses).
func sdFlagsControl(flags byte) ldap.Control {
	return &ldap.ControlString{ControlType: sdFlagsOID, Criticality: true,
		ControlValue: string([]byte{0x30, 0x03, 0x02, 0x01, flags})}
}

func (d *ldapDir) DomainDN() string { return d.baseDN }

func (d *ldapDir) Server() string { return d.server }

func (d *ldapDir) ReadGroup(ctx context.Context, dn string) (GroupInfo, error) {
	e, err := d.one(ctx, dn, ldap.ScopeBaseObject, "(objectClass=group)", []string{"objectSid", "adminCount"})
	if err != nil {
		return GroupInfo{}, err
	}
	sid, err := sidOf(e)
	if err != nil {
		return GroupInfo{}, err
	}
	return GroupInfo{SID: sid, AdminCount: e.GetAttributeValue("adminCount") == "1"}, nil
}

func sidOf(e *ldap.Entry) (string, error) {
	b := e.GetRawAttributeValue("objectSid")
	if len(b) == 0 {
		return "", fmt.Errorf("ad: %s has no objectSid", e.DN)
	}
	s, _, err := ParseSID(b)
	return s, err
}

func (d *ldapDir) SIDOf(ctx context.Context, sam string) (string, error) {
	e, err := d.one(ctx, d.baseDN, ldap.ScopeWholeSubtree, "(sAMAccountName="+ldap.EscapeFilter(sam)+")", []string{"objectSid"})
	if err != nil {
		return "", err
	}
	return sidOf(e)
}

// DomainFunctionality returns the domain functional level from the rootDSE.
func (d *ldapDir) DomainFunctionality(context.Context) (int, error) {
	n, err := strconv.Atoi(d.funcLevel)
	if err != nil {
		return 0, fmt.Errorf("ad: rootDSE domainFunctionality %q: %w", d.funcLevel, err)
	}
	return n, nil
}

func (d *ldapDir) KDSRootKeys(ctx context.Context) ([]KDSKey, error) {
	if d.configNC == "" {
		return nil, errors.New("ad: rootDSE has no configurationNamingContext")
	}
	base := "CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services," + d.configNC
	es, err := d.search(ctx, base, ldap.ScopeSingleLevel, "(objectClass=msKds-ProvRootKey)", []string{"msKds-CreateTime", "msKds-UseStartTime"})
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []KDSKey
	for _, e := range es {
		c, err := FiletimeToTime(e.GetAttributeValue("msKds-CreateTime"))
		if err != nil {
			return nil, err
		}
		u, err := FiletimeToTime(e.GetAttributeValue("msKds-UseStartTime"))
		if err != nil {
			return nil, err
		}
		out = append(out, KDSKey{Created: c, UseStart: u})
	}
	return out, nil
}

var gmsaAttrs = []string{"objectGUID", "objectSid", "sAMAccountName", "dNSHostName", "msDS-GroupMSAMembership"}

func (d *ldapDir) FindGMSA(ctx context.Context, sam string) (GMSAInfo, error) {
	f := "(&(objectClass=msDS-GroupManagedServiceAccount)(sAMAccountName=" + ldap.EscapeFilter(sam) + "))"
	e, err := d.one(ctx, d.baseDN, ldap.ScopeWholeSubtree, f, gmsaAttrs)
	if err != nil {
		return GMSAInfo{}, err
	}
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

func (d *ldapDir) add(ctx context.Context, req *ldap.AddRequest) (GUID, error) {
	if err := ctx.Err(); err != nil {
		return GUID{}, err
	}
	if err := d.conn.Add(req); err != nil {
		return GUID{}, mapErr(err)
	}
	return d.GUIDOf(ctx, req.DN)
}

func rdnEscape(s string) string {
	return ldap.EscapeDN(s)
}

func (d *ldapDir) CreateGMSA(ctx context.Context, s GMSASpec) (GUID, error) {
	sd, err := GMSAMembershipSD(s.Retrievers)
	if err != nil {
		return GUID{}, err
	}
	req := ldap.NewAddRequest("CN="+rdnEscape(s.Name)+","+s.ParentDN, nil)
	req.Attribute("objectClass", []string{"msDS-GroupManagedServiceAccount"})
	req.Attribute("sAMAccountName", []string{s.Name + "$"})
	req.Attribute("dNSHostName", []string{s.DNSHostName})
	req.Attribute("userAccountControl", []string{strconv.Itoa(uacWorkstationTrust)})
	req.Attribute("msDS-ManagedPasswordInterval", []string{strconv.Itoa(gmsaPasswordIntervalDays)})
	req.Attribute("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(gmsaEncTypesAES)})
	req.Attribute("msDS-GroupMSAMembership", []string{string(sd)})
	return d.add(ctx, req)
}

func (d *ldapDir) SetGMSARetrievers(ctx context.Context, dn string, sids []string) error {
	sd, err := GMSAMembershipSD(sids)
	if err != nil {
		return err
	}
	req := ldap.NewModifyRequest(dn, nil)
	req.Replace("msDS-GroupMSAMembership", []string{string(sd)})
	return mapErr(d.conn.Modify(req))
}

func (d *ldapDir) CreateGroup(ctx context.Context, name, parentDN string) (GUID, error) {
	req := ldap.NewAddRequest("CN="+rdnEscape(name)+","+parentDN, nil)
	req.Attribute("objectClass", []string{"group"})
	req.Attribute("sAMAccountName", []string{name})
	req.Attribute("groupType", []string{strconv.Itoa(groupTypeGlobalSecurity)})
	return d.add(ctx, req)
}

var psoReadAttrs = append([]string{"objectGUID", "cn", "msDS-PSOAppliesTo"}, psoAttrNames...)

func entryToPSO(e *ldap.Entry) (PSOInfo, error) {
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

func (d *ldapDir) ListPSOs(ctx context.Context) ([]PSOInfo, error) {
	es, err := d.search(ctx, PSOContainer(d.baseDN), ldap.ScopeSingleLevel, "(objectClass=msDS-PasswordSettings)", psoReadAttrs)
	if err != nil {
		return nil, err
	}
	out := make([]PSOInfo, 0, len(es))
	for _, e := range es {
		p, err := entryToPSO(e)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DN < out[j].DN })
	return out, nil
}

func (d *ldapDir) CreatePSO(ctx context.Context, name string, s PSOSettings, appliesTo []string) (GUID, error) {
	req := ldap.NewAddRequest("CN="+rdnEscape(name)+","+PSOContainer(d.baseDN), nil)
	req.Attribute("objectClass", []string{"msDS-PasswordSettings"})
	attrs := PSOAttributes(s)
	for _, n := range psoAttrNames {
		req.Attribute(n, []string{attrs[n]})
	}
	if len(appliesTo) > 0 {
		req.Attribute("msDS-PSOAppliesTo", appliesTo)
	}
	return d.add(ctx, req)
}

func (d *ldapDir) UpdatePSO(ctx context.Context, dn string, s PSOSettings) error {
	req := ldap.NewModifyRequest(dn, nil)
	attrs := PSOAttributes(s)
	for _, n := range psoAttrNames {
		req.Replace(n, []string{attrs[n]})
	}
	return mapErr(d.conn.Modify(req))
}

func (d *ldapDir) LinkPSO(ctx context.Context, psoDN, groupDN string) error {
	req := ldap.NewModifyRequest(psoDN, nil)
	req.Add("msDS-PSOAppliesTo", []string{groupDN})
	err := d.conn.Modify(req)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultAttributeOrValueExists) {
		return nil
	}
	return mapErr(err)
}

func (d *ldapDir) ReadSD(ctx context.Context, dn string) (*SecurityDescriptor, error) {
	e, err := d.one(ctx, dn, ldap.ScopeBaseObject, "(objectClass=*)", []string{"nTSecurityDescriptor"},
		sdFlagsControl(secInfoOwner|secInfoGroup|secInfoDACL))
	if err != nil {
		return nil, err
	}
	b := e.GetRawAttributeValue("nTSecurityDescriptor")
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: nTSecurityDescriptor of %s not returned", ErrAccessDenied, dn)
	}
	return ParseSD(b)
}

func (d *ldapDir) WriteDACL(ctx context.Context, dn string, sd *SecurityDescriptor) error {
	if sd.DACL == nil {
		return errors.New("ad: WriteDACL without a DACL")
	}
	only := &SecurityDescriptor{Control: sd.Control & (SEDACLProtected | SEDACLAutoInherited), DACL: sd.DACL}
	b, err := only.Marshal()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	req := ldap.NewModifyRequest(dn, []ldap.Control{sdFlagsControl(secInfoDACL)})
	req.Replace("nTSecurityDescriptor", []string{string(b)})
	return mapErr(d.conn.Modify(req))
}

func (d *ldapDir) ProtectedUnder(ctx context.Context, baseDN string) ([]string, error) {
	f := "(|(objectClass=organizationalUnit)(objectClass=container)(&(objectCategory=person)(objectClass=user)))"
	es, err := d.search(ctx, baseDN, ldap.ScopeWholeSubtree, f, []string{"nTSecurityDescriptor"}, sdFlagsControl(secInfoDACL))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range es {
		b := e.GetRawAttributeValue("nTSecurityDescriptor")
		if len(b) == 0 {
			return nil, fmt.Errorf("%w: nTSecurityDescriptor of %s not returned", ErrAccessDenied, e.DN)
		}
		sd, err := ParseSD(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.DN, err)
		}
		if sd.DACLProtected() {
			out = append(out, e.DN)
		}
	}
	return out, nil
}

func (d *ldapDir) WhenChanged(ctx context.Context, g GUID) (string, error) {
	e, err := d.one(ctx, d.baseDN, ldap.ScopeWholeSubtree, "(objectGUID="+guidFilter(g)+")", []string{"whenChanged"})
	if err != nil {
		return "", err
	}
	w := strings.TrimSpace(e.GetAttributeValue("whenChanged"))
	if w == "" {
		return "", fmt.Errorf("ad: %s has no whenChanged", e.DN)
	}
	return w, nil
}
