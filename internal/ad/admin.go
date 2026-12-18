package ad

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Admin is the directory surface used by plan and apply. It runs as the
// administrator who invokes apply (SSPI on Windows) and is the only code in
// adhibp that creates objects or edits ACLs. The services never use it.
type Admin interface {
	Directory
	GroupFinder
	ObjectReader
	// ReadGMSAStateAdmin is ReadGMSAState with an absent
	// msDS-GroupMSAMembership read as no retrievers (RetrieversExact
	// false): the administrator can read it, so absent means cleared.
	ReadGMSAStateAdmin(ctx context.Context, g GUID) (GMSAState, error)
	// DomainSID is the objectSid of the domain head (the managed domain's
	// SID; Domain Admins is DomainSID-512).
	DomainSID(ctx context.Context) (string, error)
	// DomainDN is the domain naming context, e.g. DC=corp,DC=contoso,DC=com.
	DomainDN() string
	// Server is the DNS name of the domain controller this connection is
	// bound to. Plan records it; apply must use the same DC.
	Server() string
	// ReadGroup returns a group's SID and whether adminCount is set.
	ReadGroup(ctx context.Context, dn string) (GroupInfo, error)
	// SIDOf returns the objectSid of the object with this sAMAccountName.
	SIDOf(ctx context.Context, sam string) (string, error)
	// KDSRootKeys lists the forest's KDS root keys.
	KDSRootKeys(ctx context.Context) ([]KDSKey, error)
	// DomainFunctionality returns the rootDSE domainFunctionality level
	// (7 is Windows Server 2016).
	DomainFunctionality(ctx context.Context) (int, error)
	// FindGMSA looks a gMSA up by sAMAccountName (with the trailing $).
	FindGMSA(ctx context.Context, sam string) (GMSAInfo, error)
	CreateGMSA(ctx context.Context, s GMSASpec) (GUID, error)
	// SetGMSARetrievers replaces PrincipalsAllowedToRetrieveManagedPassword.
	SetGMSARetrievers(ctx context.Context, dn string, sids []string) error
	// CreateGroup creates a global security group whose CN and
	// sAMAccountName are name.
	CreateGroup(ctx context.Context, name, parentDN string) (GUID, error)
	// ListPSOs returns every PSO in the Password Settings Container.
	ListPSOs(ctx context.Context) ([]PSOInfo, error)
	CreatePSO(ctx context.Context, name string, s PSOSettings, appliesTo []string) (GUID, error)
	// UpdatePSO replaces every setting of the PSO.
	UpdatePSO(ctx context.Context, dn string, s PSOSettings) error
	// LinkPSO adds groupDN to the PSO's msDS-PSOAppliesTo.
	LinkPSO(ctx context.Context, psoDN, groupDN string) error
	// ReadSD reads the owner, group and DACL of an object's nTSecurityDescriptor.
	ReadSD(ctx context.Context, dn string) (*SecurityDescriptor, error)
	// WriteDACL writes sd's DACL (DACL_SECURITY_INFORMATION only).
	WriteDACL(ctx context.Context, dn string, sd *SecurityDescriptor) error
	// ProtectedUnder lists the DNs of OUs, containers and users at or under
	// baseDN whose DACL blocks inheritance.
	ProtectedUnder(ctx context.Context, baseDN string) ([]string, error)
	// SetOwner replaces the owner of dn's security descriptor.
	SetOwner(ctx context.Context, dn, sid string) error
	// SetEnabled clears (true) or sets (false) the ACCOUNTDISABLE bit of
	// userAccountControl, leaving the other bits alone.
	SetEnabled(ctx context.Context, dn string, enabled bool) error
	// ClearSPNs removes every servicePrincipalName of dn.
	ClearSPNs(ctx context.Context, dn string) error
	// WhenChanged returns the object's whenChanged (generalized time) as
	// stored on the bound DC.
	WhenChanged(ctx context.Context, g GUID) (string, error)
}

// GroupInfo is the part of a group plan checks before granting rights on it.
type GroupInfo struct {
	SID        string
	AdminCount bool
}

// PrivilegedRIDs are the RIDs of groups whose membership is tier 0:
// Domain Admins (512), Schema Admins (518), Enterprise Admins (519), Group
// Policy Creator Owners (520), Administrators (544), Account Operators
// (548), Server Operators (549), Print Operators (550) and Backup Operators
// (551). DnsAdmins has no well-known RID; plan resolves it by name.
var PrivilegedRIDs = map[uint32]bool{512: true, 518: true, 519: true, 520: true, 544: true, 548: true, 549: true, 550: true, 551: true}

// IsPrivilegedSID reports whether sid ends in a privileged RID.
func IsPrivilegedSID(sid string) bool {
	i := strings.LastIndex(sid, "-")
	if i < 0 {
		return false
	}
	rid, err := strconv.ParseUint(sid[i+1:], 10, 32)
	return err == nil && PrivilegedRIDs[uint32(rid)]
}

// KDSKey is one KDS root key.
type KDSKey struct {
	Created, UseStart time.Time
}

// GMSAInfo is an existing gMSA.
type GMSAInfo struct {
	GUID        GUID
	DN, SAM     string
	SID         string
	DNSHostName string
	Retrievers  []string // SIDs allowed by msDS-GroupMSAMembership
	// RetrieversExact is true only when the descriptor is exactly what
	// GMSAMembershipSD writes (owner Administrators, allow ACEs with mask
	// 0xF01FF and no flags, nothing else).
	RetrieversExact bool
}

// GMSASpec describes a gMSA to create.
type GMSASpec struct {
	Name        string // CN and sAMAccountName without the $
	ParentDN    string
	DNSHostName string
	Retrievers  []string // SIDs
}

// PSOSettings are the settings of a fine-grained password policy. A zero
// MaxAge means passwords never expire; a zero LockoutDuration means locked
// accounts stay locked until an administrator unlocks them.
type PSOSettings struct {
	Precedence       int
	MinLength        int
	History          int
	Complexity       bool
	Reversible       bool
	MaxAge, MinAge   time.Duration
	LockoutThreshold int
	LockoutDuration  time.Duration
	LockoutWindow    time.Duration
}

// PSOInfo is an existing PSO.
type PSOInfo struct {
	GUID      GUID
	DN, Name  string
	Settings  PSOSettings
	AppliesTo []string
	// AppliesToGUIDs are the objectGUIDs of AppliesTo, in the same order.
	// Only ReadPSOByGUID fills them (a zero GUID: not resolved).
	AppliesToGUIDs []GUID
}

// Well-known schema and extended-right GUIDs.
var (
	RightReplGetChanges    = MustGUID("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2") // DS-Replication-Get-Changes
	RightReplGetChangesAll = MustGUID("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") // DS-Replication-Get-Changes-All
	// RightResetPassword (User-Force-Change-Password, "Reset Password").
	// Domain controllers refuse a pwdLastSet write (0 or -1) from a caller
	// that has only WriteProperty on pwdLastSet; with this right on the user
	// both writes succeed. Unexpire-Password is not needed.
	RightResetPassword = MustGUID("00299570-246d-11d0-a768-00aa006e0529")
	AttrMember         = MustGUID("bf9679c0-0de6-11d0-a285-00aa003049e2")
	AttrPwdLastSet     = MustGUID("bf967a0a-0de6-11d0-a285-00aa003049e2")
	ClassUser          = MustGUID("bf967aba-0de6-11d0-a285-00aa003049e2")

	// Schema GUIDs of the PSO setting attributes the PSO identity may write
	// (staged PSO changes). Never precedence, msDS-PSOAppliesTo or reversible
	// encryption.
	AttrMinPwdLength     = MustGUID("b21b3439-4c3a-441c-bb5f-08f20e9b315e") // msDS-MinimumPasswordLength
	AttrPwdHistoryLength = MustGUID("fed81bb7-768c-4c2f-9641-2245de34794d") // msDS-PasswordHistoryLength
	AttrPwdComplexity    = MustGUID("db68054b-c9c3-4bf0-b15b-0fb52552a610") // msDS-PasswordComplexityEnabled
	AttrMaxPwdAge        = MustGUID("fdd337f5-4999-4fce-b252-8ff9c9b43875") // msDS-MaximumPasswordAge
	AttrMinPwdAge        = MustGUID("2a74f878-4d9c-49f9-97b3-6767d1cbd9a3") // msDS-MinimumPasswordAge
	AttrLockoutThreshold = MustGUID("b8c8c35e-4a19-4a95-99d0-69fe4446286f") // msDS-LockoutThreshold
	AttrLockoutDuration  = MustGUID("421f889a-472e-4fe4-8eb9-e1d0bc6071b2") // msDS-LockoutDuration
	AttrLockoutWindow    = MustGUID("b05bda89-76af-468a-b892-1be55558ecc8") // msDS-LockoutObservationWindow
)

// StageableAttributes are the PSO attributes a staged change may write, in a
// fixed order.
var StageableAttributes = []string{
	"msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength", "msDS-PasswordComplexityEnabled",
	"msDS-MaximumPasswordAge", "msDS-MinimumPasswordAge", "msDS-LockoutThreshold",
	"msDS-LockoutDuration", "msDS-LockoutObservationWindow",
}

// PSOSettingsWriter writes only the named setting attributes of a PSO. It is
// the narrow surface of the PSO identity (write-property on exactly the
// StageableAttributes). attrs must be a subset of StageableAttributes, else
// nothing is written. The LDAP directory, *Fake and *FakeAdmin implement it.
type PSOSettingsWriter interface {
	UpdatePSOSettings(ctx context.Context, dn string, s PSOSettings, attrs []string) error
}

// checkStageable returns an error when attrs is empty or names an attribute
// outside StageableAttributes.
func checkStageable(attrs []string) error {
	if len(attrs) == 0 {
		return errors.New("ad: no PSO attributes named")
	}
	for _, a := range attrs {
		if !slices.Contains(StageableAttributes, a) {
			return fmt.Errorf("ad: %s is not a stageable PSO attribute", a)
		}
	}
	return nil
}

// mergeStageable returns cur with only the attrs taken from s.
func mergeStageable(cur, s PSOSettings, attrs []string) (PSOSettings, error) {
	if err := checkStageable(attrs); err != nil {
		return cur, err
	}
	for _, a := range attrs {
		switch a {
		case "msDS-MinimumPasswordLength":
			cur.MinLength = s.MinLength
		case "msDS-PasswordHistoryLength":
			cur.History = s.History
		case "msDS-PasswordComplexityEnabled":
			cur.Complexity = s.Complexity
		case "msDS-MaximumPasswordAge":
			cur.MaxAge = s.MaxAge
		case "msDS-MinimumPasswordAge":
			cur.MinAge = s.MinAge
		case "msDS-LockoutThreshold":
			cur.LockoutThreshold = s.LockoutThreshold
		case "msDS-LockoutDuration":
			cur.LockoutDuration = s.LockoutDuration
		case "msDS-LockoutObservationWindow":
			cur.LockoutWindow = s.LockoutWindow
		}
	}
	return cur, nil
}

// Values written to new objects.
const (
	gmsaPasswordIntervalDays = 30
	gmsaEncTypesAES          = 0x18 // AES128 | AES256: no RC4
	uacWorkstationTrust      = 0x1000
	groupTypeGlobalSecurity  = -2147483646
	gmsaRetrieveMask         = 0x000F01FF
	sidBuiltinAdmins         = "S-1-5-32-544"
)

// intervalNever is the "never" value of AD interval attributes.
const intervalNever = math.MinInt64

// EncodeInterval renders a duration as AD stores intervals: negative
// 100-nanosecond ticks. zeroIsNever maps 0 to the "never" value (max
// password age, lockout duration).
func EncodeInterval(d time.Duration, zeroIsNever bool) string {
	if d == 0 {
		if zeroIsNever {
			return strconv.FormatInt(intervalNever, 10)
		}
		return "0"
	}
	return strconv.FormatInt(-int64(d/100), 10)
}

// DecodeInterval parses an AD interval; "never" decodes as 0.
func DecodeInterval(s string) (time.Duration, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("ad: bad interval %q", s)
	}
	if v == intervalNever || v == 0 {
		return 0, nil
	}
	if v > 0 {
		return 0, fmt.Errorf("ad: positive interval %q", s)
	}
	return time.Duration(-v) * 100, nil
}

// PSOAttributes returns the LDAP attribute values for s.
func PSOAttributes(s PSOSettings) map[string]string {
	b := func(v bool) string {
		if v {
			return "TRUE"
		}
		return "FALSE"
	}
	return map[string]string{
		"msDS-PasswordSettingsPrecedence":          strconv.Itoa(s.Precedence),
		"msDS-PasswordReversibleEncryptionEnabled": b(s.Reversible),
		"msDS-PasswordHistoryLength":               strconv.Itoa(s.History),
		"msDS-PasswordComplexityEnabled":           b(s.Complexity),
		"msDS-MinimumPasswordLength":               strconv.Itoa(s.MinLength),
		"msDS-MinimumPasswordAge":                  EncodeInterval(s.MinAge, false),
		"msDS-MaximumPasswordAge":                  EncodeInterval(s.MaxAge, true),
		"msDS-LockoutThreshold":                    strconv.Itoa(s.LockoutThreshold),
		"msDS-LockoutObservationWindow":            EncodeInterval(s.LockoutWindow, false),
		"msDS-LockoutDuration":                     EncodeInterval(s.LockoutDuration, true),
	}
}

// psoAttrNames lists the setting attributes in a fixed order.
var psoAttrNames = []string{
	"msDS-PasswordSettingsPrecedence", "msDS-PasswordReversibleEncryptionEnabled", "msDS-PasswordHistoryLength",
	"msDS-PasswordComplexityEnabled", "msDS-MinimumPasswordLength", "msDS-MinimumPasswordAge",
	"msDS-MaximumPasswordAge", "msDS-LockoutThreshold", "msDS-LockoutObservationWindow", "msDS-LockoutDuration",
}

// ParsePSOAttributes is the inverse of PSOAttributes.
func ParsePSOAttributes(get func(string) string) (PSOSettings, error) {
	var s PSOSettings
	var errs []error
	num := func(name string) int {
		v, err := strconv.Atoi(get(name))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %q", name, get(name)))
		}
		return v
	}
	iv := func(name string) time.Duration {
		v, err := DecodeInterval(get(name))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
		return v
	}
	s.Precedence = num("msDS-PasswordSettingsPrecedence")
	s.Reversible = strings.EqualFold(get("msDS-PasswordReversibleEncryptionEnabled"), "TRUE")
	s.History = num("msDS-PasswordHistoryLength")
	s.Complexity = strings.EqualFold(get("msDS-PasswordComplexityEnabled"), "TRUE")
	s.MinLength = num("msDS-MinimumPasswordLength")
	s.MinAge = iv("msDS-MinimumPasswordAge")
	s.MaxAge = iv("msDS-MaximumPasswordAge")
	s.LockoutThreshold = num("msDS-LockoutThreshold")
	s.LockoutWindow = iv("msDS-LockoutObservationWindow")
	s.LockoutDuration = iv("msDS-LockoutDuration")
	if len(errs) > 0 {
		return s, fmt.Errorf("ad: PSO attributes: %w", errors.Join(errs...))
	}
	return s, nil
}

// GMSAMembershipSD builds msDS-GroupMSAMembership: owner BUILTIN\Administrators
// and one allow ACE per retriever SID, as the AD PowerShell module writes it.
func GMSAMembershipSD(sids []string) ([]byte, error) {
	sd := &SecurityDescriptor{Owner: sidBuiltinAdmins, DACL: &ACL{Revision: aclRevision}}
	for _, s := range sids {
		sd.DACL.ACEs = append(sd.DACL.ACEs, ACE{Type: AceAccessAllowed, Mask: gmsaRetrieveMask, SID: s})
	}
	return sd.Marshal()
}

// GMSARetrievers returns the SIDs a msDS-GroupMSAMembership value allows,
// and whether the descriptor is exactly in the form GMSAMembershipSD
// writes. Anything else (a raw, callback or deny ACE, another mask, ACE
// flags, another owner, a NULL DACL) is drift that plan rewrites in full.
func GMSARetrievers(b []byte) (sids []string, exact bool, err error) {
	if len(b) == 0 {
		return nil, false, nil
	}
	sd, err := ParseSD(b)
	if err != nil {
		return nil, false, err
	}
	exact = sd.Owner == sidBuiltinAdmins && sd.DACL != nil && sd.SACL == nil
	if sd.DACL != nil {
		for _, a := range sd.DACL.ACEs {
			if a.Raw == nil && a.Type == AceAccessAllowed {
				sids = append(sids, a.SID)
			}
			if a.Raw != nil || a.Type != AceAccessAllowed || a.Mask != gmsaRetrieveMask || a.Flags != 0 {
				exact = false
			}
		}
	}
	return sids, exact, nil
}

// GroupTypeGlobalSecurity is the groupType of a global security group, the
// only kind of group a PSO applies to.
const GroupTypeGlobalSecurity int32 = groupTypeGlobalSecurity

// AdminReader returns a's ObjectReader for the administrator's drift
// commands: ReadGMSAState is a.ReadGMSAStateAdmin.
func AdminReader(a Admin) ObjectReader { return adminReader{a} }

type adminReader struct{ Admin }

func (r adminReader) ReadGMSAState(ctx context.Context, g GUID) (GMSAState, error) {
	return r.Admin.ReadGMSAStateAdmin(ctx, g)
}

// PSOContainer returns the Password Settings Container DN.
func PSOContainer(domainDN string) string {
	return "CN=Password Settings Container,CN=System," + domainDN
}

// FiletimeToTime converts a FILETIME integer string to time; 0 is the zero time.
func FiletimeToTime(s string) (time.Time, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("ad: bad FILETIME %q", s)
	}
	if v == 0 {
		return time.Time{}, nil
	}
	const epoch = 116444736000000000
	return time.Unix(0, (v-epoch)*100).UTC(), nil
}
