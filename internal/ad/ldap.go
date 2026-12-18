package ad

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

const (
	pageSize         = 500
	batchSize        = 500
	uacDisabled      = 0x2
	uacPwdNeverExp   = 0x10000
	inChainOID       = "1.2.840.113556.1.4.1941"
	uacBitAndOID     = "1.2.840.113556.1.4.803"
	userAttrList     = "objectGUID,sAMAccountName,distinguishedName,userAccountControl,pwdLastSet,adminCount,servicePrincipalName,msDS-UserPasswordExpiryTimeComputed"
	dialTimeout      = 15 * time.Second
	requestTimeout   = 5 * time.Minute
	defaultLDAPSPort = "636"
)

var userAttrs = strings.Split(userAttrList, ",")

type ldapDir struct {
	conn      *ldap.Conn
	baseDN    string // defaultNamingContext
	configNC  string // configurationNamingContext
	funcLevel string // domainFunctionality
	server    string // DC dnsHostName from rootDSE (dialled host if absent)
	closeFn   func()
}

var _ Directory = (*ldapDir)(nil)
var _ PSOSettingsWriter = (*ldapDir)(nil)

// hostPort returns server with the LDAPS port added when none is given.
func hostPort(server string) (host, addr string) {
	if h, _, err := net.SplitHostPort(server); err == nil {
		return h, server
	}
	return server, net.JoinHostPort(server, defaultLDAPSPort)
}

// Open connects to server over LDAPS and binds with Kerberos as the current
// identity (SSPI on Windows, the KRB5CCNAME credential cache elsewhere).
// LDAPS is required because AD only returns msDS-ManagedPassword over an
// encrypted channel and the SASL GSSAPI binds used here set up no security layer.
func Open(ctx context.Context, server, realm string) (Directory, error) {
	d, err := open(ctx, server, realm)
	if err != nil {
		return nil, err // never a typed-nil interface
	}
	return d, nil
}

// OpenAdmin is Open for plan and apply: the same LDAPS connection and
// Kerberos bind as the current (administrator) identity, with the write
// operations of Admin.
func OpenAdmin(ctx context.Context, server, realm string) (Admin, error) {
	d, err := open(ctx, server, realm)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func open(ctx context.Context, server, realm string) (*ldapDir, error) {
	host, addr := hostPort(server)
	d := &net.Dialer{Timeout: dialTimeout}
	if dl, ok := ctx.Deadline(); ok {
		d.Deadline = dl
	}
	conn, err := ldap.DialURL("ldaps://"+addr, ldap.DialWithDialer(d), ldap.DialWithTLSConfig(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}))
	if err != nil {
		return nil, fmt.Errorf("ad: connect %s: %w", addr, err)
	}
	conn.SetTimeout(requestTimeout)
	closeFn, err := bind(conn, host, realm)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ad: kerberos bind to %s: %w", host, err)
	}
	dir := &ldapDir{conn: conn, closeFn: closeFn, server: host}
	root, err := dir.rootDSE()
	if err != nil {
		dir.Close()
		return nil, err
	}
	dir.baseDN = root.GetAttributeValue("defaultNamingContext")
	if dir.baseDN == "" {
		dir.baseDN = realmToDN(realm)
	}
	dir.configNC = root.GetAttributeValue("configurationNamingContext")
	dir.funcLevel = root.GetAttributeValue("domainFunctionality")
	// Record the DC by its own name (rootDSE dnsHostName), not the string
	// dialled, which may be an alias or address.
	if h := root.GetAttributeValue("dnsHostName"); h != "" {
		dir.server = h
	}
	return dir, nil
}

func realmToDN(realm string) string {
	parts := strings.Split(strings.ToLower(realm), ".")
	for i, p := range parts {
		parts[i] = "DC=" + p
	}
	return strings.Join(parts, ",")
}

func (d *ldapDir) rootDSE() (*ldap.Entry, error) {
	res, err := d.conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{"defaultNamingContext", "configurationNamingContext", "dnsHostName", "domainFunctionality"}, nil))
	if err != nil {
		return nil, mapErr(err)
	}
	if len(res.Entries) != 1 {
		return nil, errors.New("ad: rootDSE returned no entry")
	}
	return res.Entries[0], nil
}

func (d *ldapDir) Close() error {
	if d.closeFn != nil {
		d.closeFn()
	}
	return d.conn.Close()
}

// mapErr translates LDAP result codes to the package sentinels.
func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights):
		return fmt.Errorf("%w: %v", ErrAccessDenied, err)
	case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	return err
}

// guidFilter renders g as an escaped binary LDAP filter value.
func guidFilter(g GUID) string {
	var b strings.Builder
	for _, c := range g {
		fmt.Fprintf(&b, "\\%02x", c)
	}
	return b.String()
}

func guidFromBytes(b []byte) (GUID, error) {
	var g GUID
	if len(b) != len(g) {
		return g, fmt.Errorf("ad: objectGUID has %d bytes", len(b))
	}
	copy(g[:], b)
	return g, nil
}

// checkPage inspects one page of a paged search. It returns the cookie for the
// next page (empty when done) or an error when the response carries no paging
// control, which means the DC ignored paging and the result may be truncated,
// or when it carries referrals.
func checkPage(res *ldap.SearchResult) (cookie []byte, err error) {
	if len(res.Referrals) > 0 {
		return nil, fmt.Errorf("ad: search returned %d referral(s); refusing partial result", len(res.Referrals))
	}
	c := ldap.FindControl(res.Controls, ldap.ControlTypePaging)
	pc, ok := c.(*ldap.ControlPaging)
	if !ok || pc == nil {
		return nil, errors.New("ad: server returned no paging control; result may be incomplete")
	}
	return pc.Cookie, nil
}

// domainScopeOID is LDAP_SERVER_DOMAIN_SCOPE_OID. With it AD does not return
// continuation references to other naming contexts (DomainDnsZones,
// ForestDnsZones, Configuration) for subtree searches from the domain root.
const domainScopeOID = "1.2.840.113556.1.4.1339"

// searchRequest builds one page request: paging plus the domain-scope control
// and any extra controls.
func searchRequest(base string, scope int, filter string, attrs []string, paging *ldap.ControlPaging, extra ...ldap.Control) *ldap.SearchRequest {
	ctls := append([]ldap.Control{paging, &ldap.ControlString{ControlType: domainScopeOID, Criticality: false}}, extra...)
	return ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, 0, false, filter, attrs, ctls)
}

// search runs a paged search. Any error, referral, or missing paging control
// yields (nil, err), never a partial result.
func (d *ldapDir) search(ctx context.Context, base string, scope int, filter string, attrs []string, extra ...ldap.Control) ([]*ldap.Entry, error) {
	var out []*ldap.Entry
	paging := ldap.NewControlPaging(pageSize)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		req := searchRequest(base, scope, filter, attrs, paging, extra...)
		res, err := d.conn.Search(req)
		if err != nil {
			return nil, mapErr(err)
		}
		cookie, err := checkPage(res)
		if err != nil {
			return nil, err
		}
		out = append(out, res.Entries...)
		if len(cookie) == 0 {
			return out, nil
		}
		paging.SetCookie(cookie)
	}
}

func (d *ldapDir) one(ctx context.Context, base string, scope int, filter string, attrs []string, extra ...ldap.Control) (*ldap.Entry, error) {
	es, err := d.search(ctx, base, scope, filter, attrs, extra...)
	if err != nil {
		return nil, err
	}
	if len(es) == 0 {
		return nil, ErrNotFound
	}
	if len(es) > 1 {
		return nil, fmt.Errorf("ad: %d objects matched %s", len(es), filter)
	}
	return es[0], nil
}

func (d *ldapDir) ResolveGUID(ctx context.Context, g GUID) (string, error) {
	e, err := d.one(ctx, d.baseDN, ldap.ScopeWholeSubtree, "(objectGUID="+guidFilter(g)+")", []string{"distinguishedName"})
	if err != nil {
		return "", err
	}
	return e.DN, nil
}

// FindGroup returns the DN of the group whose sAMAccountName is sam (unique
// in a domain). It returns ErrNotFound when there is none, and an error
// wrapping ErrAmbiguous when more than one object matches.
func (d *ldapDir) FindGroup(ctx context.Context, sam string) (string, error) {
	es, err := d.search(ctx, d.baseDN, ldap.ScopeWholeSubtree,
		"(&(objectClass=group)(sAMAccountName="+ldap.EscapeFilter(sam)+"))", []string{"distinguishedName"})
	if err != nil {
		return "", err
	}
	switch len(es) {
	case 0:
		return "", ErrNotFound
	case 1:
		return es[0].DN, nil
	default:
		return "", fmt.Errorf("%w: %d groups named %q", ErrAmbiguous, len(es), sam)
	}
}

var _ SIDGroupFinder = (*ldapDir)(nil)

// GroupByRID finds a group by objectSid (see SIDGroupFinder). Builtin groups
// live in the domain naming context under CN=Builtin, so the search is over
// the whole domain either way.
func (d *ldapDir) GroupByRID(ctx context.Context, builtin bool, rid uint32) (string, error) {
	prefix := "S-1-5-32"
	if !builtin {
		e, err := d.one(ctx, d.baseDN, ldap.ScopeBaseObject, "(objectClass=*)", []string{"objectSid"})
		if err != nil {
			return "", fmt.Errorf("ad: reading the domain SID: %w", err)
		}
		if prefix, err = sidOf(e); err != nil {
			return "", err
		}
	}
	b, err := SIDBytes(fmt.Sprintf("%s-%d", prefix, rid))
	if err != nil {
		return "", err
	}
	var f strings.Builder
	for _, c := range b {
		fmt.Fprintf(&f, "\\%02x", c)
	}
	e, err := d.one(ctx, d.baseDN, ldap.ScopeWholeSubtree, "(&(objectClass=group)(objectSid="+f.String()+"))", []string{"distinguishedName"})
	if err != nil {
		return "", err
	}
	return e.DN, nil
}

func (d *ldapDir) GUIDOf(ctx context.Context, dn string) (GUID, error) {
	e, err := d.one(ctx, dn, ldap.ScopeBaseObject, "(objectClass=*)", []string{"objectGUID"})
	if err != nil {
		return GUID{}, err
	}
	return guidFromBytes(e.GetRawAttributeValue("objectGUID"))
}

func entryToUser(e *ldap.Entry) (User, error) {
	g, err := guidFromBytes(e.GetRawAttributeValue("objectGUID"))
	if err != nil {
		return User{}, err
	}
	uac, err := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
	if err != nil {
		return User{}, fmt.Errorf("ad: %s: userAccountControl missing or invalid", e.DN)
	}
	pls, err := strconv.ParseInt(e.GetAttributeValue("pwdLastSet"), 10, 64)
	if err != nil {
		return User{}, fmt.Errorf("ad: %s: pwdLastSet missing or invalid", e.DN)
	}
	exp, expErr := strconv.ParseInt(e.GetAttributeValue("msDS-UserPasswordExpiryTimeComputed"), 10, 64)
	if expErr != nil {
		exp = 0
	}
	return User{
		GUID: g, SAM: e.GetAttributeValue("sAMAccountName"), DN: e.DN,
		Enabled: uac&uacDisabled == 0, PwdNeverExpires: uac&uacPwdNeverExp != 0,
		PwdLastSet: pls, AdminCount: e.GetAttributeValue("adminCount") == "1",
		HasSPN:    len(e.GetAttributeValues("servicePrincipalName")) > 0,
		PwdExpiry: exp, PwdExpiryUnknown: expErr != nil,
	}, nil
}

func entriesToUsers(es []*ldap.Entry) ([]User, error) {
	out := make([]User, 0, len(es))
	for _, e := range es {
		u, err := entryToUser(e)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

// SearchUsersSkipUnreadable is SearchUsers for broad, informational reads
// (domain-wide member classification and coverage): an entry whose
// userAccountControl or pwdLastSet cannot be read or parsed, such as an
// object whose ACL hides them from the reader, is skipped and its DN
// returned instead of failing the whole search. Reads that decide group
// membership must keep using SearchUsers, which fails closed.
func (d *ldapDir) SearchUsersSkipUnreadable(ctx context.Context, baseDN, filter string, enabledOnly bool) ([]User, []Skipped, error) {
	es, err := d.search(ctx, baseDN, ldap.ScopeWholeSubtree, userSearchFilter(filter, enabledOnly), userAttrs)
	if err != nil {
		return nil, nil, err
	}
	us, skipped := entriesToUsersSkipping(es)
	return us, skipped, nil
}

// entriesToUsersSkipping converts what it can and returns the rest, with
// their objectGUID when that much is readable.
func entriesToUsersSkipping(es []*ldap.Entry) ([]User, []Skipped) {
	out := make([]User, 0, len(es))
	var skipped []Skipped
	for _, e := range es {
		u, err := entryToUser(e)
		if err != nil {
			sk := Skipped{DN: e.DN}
			if g, gerr := guidFromBytes(e.GetRawAttributeValue("objectGUID")); gerr == nil {
				sk.GUID, sk.HasGUID = g, true
			}
			skipped = append(skipped, sk)
			continue
		}
		out = append(out, u)
	}
	return out, skipped
}

func (d *ldapDir) SearchUsers(ctx context.Context, baseDN, filter string, enabledOnly bool) ([]User, error) {
	es, err := d.search(ctx, baseDN, ldap.ScopeWholeSubtree, userSearchFilter(filter, enabledOnly), userAttrs)
	if err != nil {
		return nil, err
	}
	return entriesToUsers(es)
}

// userSearchFilter restricts a SearchUsers filter to user objects. Without
// the person/user terms an empty or narrow filter also matches the base OU
// and other non-user objects, which have no userAccountControl or pwdLastSet.
func userSearchFilter(filter string, enabledOnly bool) string {
	f := "(&(objectCategory=person)(objectClass=user)" + filter
	if enabledOnly {
		f += fmt.Sprintf("(!(userAccountControl:%s:=%d))", uacBitAndOID, uacDisabled)
	}
	return f + ")"
}

func (d *ldapDir) InChainUsers(ctx context.Context, groupDN string) ([]User, error) {
	f := fmt.Sprintf("(&(objectCategory=person)(objectClass=user)(memberOf:%s:=%s))", inChainOID, ldap.EscapeFilter(groupDN))
	es, err := d.search(ctx, d.baseDN, ldap.ScopeWholeSubtree, f, userAttrs)
	if err != nil {
		return nil, err
	}
	return entriesToUsers(es)
}

// DirectMembers uses memberOf (direct only) rather than reading the member
// attribute, which AD range-limits to 1500 values and which holds DNs not GUIDs.
func (d *ldapDir) DirectMembers(ctx context.Context, groupDN string) ([]GUID, error) {
	if _, err := d.GUIDOf(ctx, groupDN); err != nil {
		return nil, err
	}
	es, err := d.search(ctx, d.baseDN, ldap.ScopeWholeSubtree, "(memberOf="+ldap.EscapeFilter(groupDN)+")", []string{"objectGUID"})
	if err != nil {
		return nil, err
	}
	out := make([]GUID, 0, len(es))
	for _, e := range es {
		g, err := guidFromBytes(e.GetRawAttributeValue("objectGUID"))
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}

// selectMembers keeps the users a batch can act on: non-members when adding,
// current members when removing.
func selectMembers(users []GUID, have map[GUID]bool, remove bool) []GUID {
	var todo []GUID
	for _, g := range users {
		if have[g] == remove {
			todo = append(todo, g)
		}
	}
	return todo
}

// memberDNs resolves GUIDs to DNs. Missing objects are skipped when skipGone.
func (d *ldapDir) memberDNs(ctx context.Context, users []GUID, skipGone bool) ([]string, error) {
	dns := make([]string, 0, len(users))
	for _, g := range users {
		dn, err := d.ResolveGUID(ctx, g)
		if errors.Is(err, ErrNotFound) && skipGone {
			continue
		}
		if err != nil {
			return nil, err
		}
		dns = append(dns, dn)
	}
	return dns, nil
}

func (d *ldapDir) AddMembers(ctx context.Context, groupDN string, users []GUID) error {
	return d.modifyMembers(ctx, groupDN, users, false)
}

func (d *ldapDir) RemoveMembers(ctx context.Context, groupDN string, users []GUID) error {
	return d.modifyMembers(ctx, groupDN, users, true)
}

// modifyMembers writes in batches of 500. It first drops entries that would
// make AD reject the whole batch (adding an existing member, removing a
// non-member), and on removal skips users that no longer exist.
func (d *ldapDir) modifyMembers(ctx context.Context, groupDN string, users []GUID, remove bool) error {
	cur, err := d.DirectMembers(ctx, groupDN)
	if err != nil {
		return err
	}
	have := make(map[GUID]bool, len(cur))
	for _, g := range cur {
		have[g] = true
	}
	todo := selectMembers(users, have, remove)
	for start := 0; start < len(todo); start += batchSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := min(start+batchSize, len(todo))
		dns, err := d.memberDNs(ctx, todo[start:end], remove)
		if err != nil {
			return err
		}
		if len(dns) == 0 {
			continue
		}
		req := ldap.NewModifyRequest(groupDN, nil)
		if remove {
			req.Delete("member", dns)
		} else {
			req.Add("member", dns)
		}
		if err := d.conn.Modify(req); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

func (d *ldapDir) SetPwdLastSetNow(ctx context.Context, user GUID) error {
	dn, err := d.ResolveGUID(ctx, user)
	if err != nil {
		return err
	}
	return restartPwdClock(d.conn.Modify, dn)
}

// restartPwdClock writes pwdLastSet = 0 and then -1 to dn. If the 0 fails
// nothing changed and its error is returned. A -1 refused by the DC
// (insufficientAccessRights) is not retried; any other -1 error (a busy
// DC, a timeout, a dropped connection) is retried once. A -1 that still
// fails leaves the password expired and returns an error wrapping
// ErrUnexpireFailed (and the cause).
func restartPwdClock(modify func(*ldap.ModifyRequest) error, dn string) error {
	zero := ldap.NewModifyRequest(dn, nil)
	zero.Replace("pwdLastSet", []string{"0"})
	if err := mapErr(modify(zero)); err != nil {
		return err
	}
	now := ldap.NewModifyRequest(dn, nil)
	now.Replace("pwdLastSet", []string{"-1"}) // turns into the current time
	err := mapErr(modify(now))
	if err != nil && !errors.Is(err, ErrAccessDenied) {
		err = mapErr(modify(now))
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnexpireFailed, err)
	}
	return nil
}

func (d *ldapDir) ExpirePasswordNow(ctx context.Context, user GUID) error {
	dn, err := d.ResolveGUID(ctx, user)
	if err != nil {
		return err
	}
	req := ldap.NewModifyRequest(dn, nil)
	req.Replace("pwdLastSet", []string{"0"})
	return mapErr(d.conn.Modify(req))
}

// readUserFilter matches the user account with GUID g and nothing else: a
// group, computer or gMSA with that GUID gives ErrNotFound.
func readUserFilter(g GUID) string {
	return "(&(objectCategory=person)(objectClass=user)(objectGUID=" + guidFilter(g) + "))"
}

func (d *ldapDir) ReadUser(ctx context.Context, user GUID) (User, error) {
	e, err := d.one(ctx, d.baseDN, ldap.ScopeWholeSubtree, readUserFilter(user), userAttrs)
	if err != nil {
		return User{}, err
	}
	return entryToUser(e)
}

func (d *ldapDir) ReadManagedPassword(ctx context.Context, gmsaSAM string) ([]byte, error) {
	f := "(&(objectClass=msDS-GroupManagedServiceAccount)(sAMAccountName=" + ldap.EscapeFilter(gmsaSAM) + "))"
	e, err := d.one(ctx, d.baseDN, ldap.ScopeWholeSubtree, f, []string{"msDS-ManagedPassword"})
	if err != nil {
		return nil, err
	}
	b := e.GetRawAttributeValue("msDS-ManagedPassword")
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: msDS-ManagedPassword not readable for %s", ErrAccessDenied, gmsaSAM)
	}
	return append([]byte(nil), b...), nil
}

// PDC returns the DNS host name of the PDC emulator: the server object that
// parents the NTDS Settings object named by the domain's fSMORoleOwner.
func (d *ldapDir) PDC(ctx context.Context) (string, error) {
	dom, err := d.one(ctx, d.baseDN, ldap.ScopeBaseObject, "(objectClass=*)", []string{"fSMORoleOwner"})
	if err != nil {
		return "", err
	}
	ntds := dom.GetAttributeValue("fSMORoleOwner")
	_, serverDN, ok := strings.Cut(ntds, ",")
	if !ok {
		return "", fmt.Errorf("ad: unexpected fSMORoleOwner %q", ntds)
	}
	srv, err := d.one(ctx, serverDN, ldap.ScopeBaseObject, "(objectClass=*)", []string{"dNSHostName"})
	if err != nil {
		return "", err
	}
	h := srv.GetAttributeValue("dNSHostName")
	if h == "" {
		return "", errors.New("ad: PDC server object has no dNSHostName")
	}
	return h, nil
}
