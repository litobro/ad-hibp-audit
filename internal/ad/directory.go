// Package ad is the directory access layer: an interface over the LDAP
// operations adhibp needs, an in-memory fake for tests, and the go-ldap
// implementation with Kerberos binds.
package ad

import (
	"context"
	"errors"
)

// GUID is an object's objectGUID in AD's on-the-wire byte order, exactly as
// LDAP returns it.
type GUID [16]byte

// User is the subset of a user object the tool reads.
type User struct {
	GUID            GUID
	SAM, DN         string
	Enabled         bool
	PwdNeverExpires bool
	PwdLastSet      int64 // FILETIME; 0 = must change at next logon
	AdminCount      bool
	HasSPN          bool
	// PwdExpiry is msDS-UserPasswordExpiryTimeComputed (FILETIME). 0 and
	// 0x7FFFFFFFFFFFFFFF mean the password never expires.
	PwdExpiry int64
	// PwdExpiryUnknown is set when that attribute was missing or invalid;
	// the audit then treats the password as already expired.
	PwdExpiryUnknown bool
}

var (
	// ErrNotFound means the object no longer exists (LDAP noSuchObject or no match).
	ErrNotFound = errors.New("ad: object not found")
	// ErrAccessDenied means the bound identity lacks rights (LDAP insufficientAccessRights).
	ErrAccessDenied = errors.New("ad: access denied")
	// ErrUnexpireFailed: pwdLastSet was set to 0 but the following -1 was
	// refused or failed twice, so the password is expired (must change at
	// next sign-in).
	ErrUnexpireFailed = errors.New("ad: password expired, but restarting its clock failed")
	// ErrAmbiguous means a lookup that must match one object matched several.
	ErrAmbiguous = errors.New("ad: more than one object matched")
)

// GroupFinder finds a group by sAMAccountName. The LDAP directory and the
// fake implement it; it is kept off Directory so other test doubles need
// not.
type GroupFinder interface {
	FindGroup(ctx context.Context, sam string) (dn string, err error)
}

// SIDGroupFinder finds a group by well-known SID, so a group that was moved
// out of its default container or renamed is still found. The LDAP directory
// and the fake implement it; it is kept off Directory so other test doubles
// need not.
type SIDGroupFinder interface {
	// GroupByRID returns the DN of the group whose objectSid is S-1-5-32-<rid>
	// when builtin is set, otherwise <domain SID>-<rid>. It returns ErrNotFound
	// when there is no such group.
	GroupByRID(ctx context.Context, builtin bool, rid uint32) (dn string, err error)
}

// Directory is the set of directory operations used by adhibp.
type Directory interface {
	// ResolveGUID returns the DN for a GUID, or ErrNotFound if it is gone.
	ResolveGUID(ctx context.Context, g GUID) (dn string, err error)
	GUIDOf(ctx context.Context, dn string) (GUID, error)
	// SearchUsers is paged; any paging error is returned as an error, never a partial result.
	SearchUsers(ctx context.Context, baseDN, filter string, enabledOnly bool) ([]User, error)
	// InChainUsers returns users in the group transitively (1.2.840.113556.1.4.1941).
	InChainUsers(ctx context.Context, groupDN string) ([]User, error)
	DirectMembers(ctx context.Context, groupDN string) ([]GUID, error)
	// AddMembers and RemoveMembers write in batches of 500.
	AddMembers(ctx context.Context, groupDN string, users []GUID) error
	RemoveMembers(ctx context.Context, groupDN string, users []GUID) error
	// SetPwdLastSetNow restarts the password clock: it writes pwdLastSet = 0
	// and then -1, which AD turns into the current time (a lone -1 on a
	// password that is not expired is ignored). If the first write fails
	// nothing changed. A second write the DC refuses (access denied) is not
	// retried; any other failure of it is retried once. If it still fails
	// the password is left expired (must change at next sign-in) and the
	// error wraps ErrUnexpireFailed.
	SetPwdLastSetNow(ctx context.Context, user GUID) error
	// ExpirePasswordNow writes pwdLastSet = 0: the password has expired and
	// must be changed at next logon.
	ExpirePasswordNow(ctx context.Context, user GUID) error
	// ReadUser reads a user account by GUID. Any other object (a group,
	// computer or gMSA), or none, gives ErrNotFound.
	ReadUser(ctx context.Context, user GUID) (User, error)
	// ReadManagedPassword returns the raw msDS-ManagedPassword blob of a gMSA.
	ReadManagedPassword(ctx context.Context, gmsaSAM string) ([]byte, error)
	// PDC returns the DNS host name of the PDC emulator.
	PDC(ctx context.Context) (string, error)
	Close() error
}

// UnreadableSkipper is implemented by directories that can list users while
// skipping entries whose attributes cannot be read (see
// SearchUsersSkipUnreadable on the LDAP directory). Only informational reads
// may use it.
type UnreadableSkipper interface {
	SearchUsersSkipUnreadable(ctx context.Context, baseDN, filter string, enabledOnly bool) ([]User, []Skipped, error)
}

// Skipped is a user object a lenient search could not parse. GUID is set
// when HasGUID: the objectGUID was readable even though other attributes
// were not.
type Skipped struct {
	DN      string
	GUID    GUID
	HasGUID bool
}
