// Package syncer keeps the shadow groups in line with their OU rules (design
// section 6.1). A shadow group carries the baseline PSO, so a wrong removal
// drops a user to the weaker domain policy. Every rail here fails closed: an
// LDAP error, an incomplete search or an unresolvable OU means no writes.
package syncer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Registry kinds in state.db. The sync registers only OUs (KindOU, the DN as
// written in the config). Shadow groups are looked up by sAMAccountName on
// every run; KindGroup is kept for older databases.
const (
	KindGroup = "group"
	KindOU    = "ou"
)

// Abort reasons, used in GroupResult.Aborted and the 1601 "reason" field.
const (
	ReasonOUVanished      = "ou_vanished"      // whole sync: an include/exclude OU no longer resolves
	ReasonOULookupFailed  = "ou_lookup_failed" // whole sync: an OU could not be checked
	ReasonLDAPError       = "ldap_error"       // rule: a search or member read failed
	ReasonRemovalLimit    = "removal_limit"    // rule: too many removals
	ReasonGroupNotFound   = "group_not_found"  // rule: no group has the configured sAMAccountName (apply not run?)
	ReasonGroupAmbiguous  = "group_ambiguous"  // rule: more than one object has that sAMAccountName
	ReasonDuplicateGroup  = "duplicate_group"  // rule: two rules name the same group
	ReasonWriteFailed     = "write_failed"     // rule: an add or remove failed part way
	ReasonIncludeEmpty    = "include_empty"    // rule: an include OU search returned no users
	reasonCoverageUnknown = "coverage_unknown" // 1600: gaps could not be computed
)

// removalPercent is the share of the group's current user members that may
// be removed in one run when it is larger than max_removed_per_run.
const removalPercent = 5

// changeTolerance matches the audit's: the tool's own "-1" write lands at or
// just after FlaggedAt and must not count as a user change.
const changeTolerance = 5 * time.Second

const filetimeEpochOffset = 116444736000000000 // 100ns ticks from 1601 to 1970

// userFilter selects user accounts (not computers, gMSAs or contacts).
const userFilter = "(&(objectCategory=person)(objectClass=user))"

// ErrAborted is returned (wrapped) when the whole sync was aborted before any
// write. The Result still lists every rule with its abort reason.
var ErrAborted = errors.New("syncer: sync aborted")

// Registry is the OU tracking table in state.db.
type Registry interface {
	Registry() ([]state.Object, error)
	Register(kind, name string, g ad.GUID, adopted bool) error
}

// FlagReader reads the open flags (from the audit service's snapshot.json).
type FlagReader interface {
	Flags() ([]state.Flag, error)
}

// Emitter receives events.
type Emitter interface {
	Emit(events.Event)
}

// GroupResult is the outcome for one shadow rule. Added and Removed are what
// was applied, or what would apply in a dry run; both are 0 when the rule was
// aborted before writing.
type GroupResult struct {
	Added, Removed int
	Aborted        string
	// Rule is the index of the shadow rule in the config.
	Rule int
	// Err is the underlying error behind an ldap_error abort, for the
	// service's diagnostic log (event 1601 carries only the reason).
	Err error
}

// Result is the outcome of one sync. PerGroup is keyed by the configured
// group name. Gaps is nil when coverage could not be computed.
type Result struct {
	PerGroup      map[string]GroupResult
	Gaps          []ad.User
	RecheckNeeded bool
	// Unreadable lists the DNs of user objects skipped by the domain-wide
	// read because their attributes could not be read (treated as non-user
	// members, never removed).
	Unreadable []string
}

type runner struct {
	d         ad.Directory
	dom       *config.Domain
	bus       Emitter
	dry       bool
	paused    bool // reported in 1600
	wrote     bool // an AD write was attempted
	eventErrs []error

	// users is every user account in the domain, enabled or not, loaded
	// once per run by allUsers. usersErr caches a failed load.
	users      map[ad.GUID]ad.User
	usersErr   error
	nonUser    int // direct members of shadow groups that are not users
	unreadable []string
	// unreadableGUIDs are skipped objects whose GUID was readable; nil
	// together with a non-empty unreadable list means some had no GUID.
	unreadableGUIDs  map[ad.GUID]string
	unreadableNoGUID bool
}

// Run syncs every shadow rule of dom. It writes nothing to AD when dryRun is
// set. The caller decides dryRun from the audit ledger's enforcement mode
// (design section 6.5); dom.Enforcement.Mode is only the seed for a new
// audit.db and plays no part here. paused is reported in event 1600 only: an
// active pause also makes the caller pass dryRun, so nothing is written.
//
// Errors: Run always returns a populated Result. It returns ErrAborted
// (wrapped) when an OU check aborted the whole sync, an error when the
// registry could not be read or written (before any AD write), and an error
// when the ledger could not be read. An event that cannot be built is not
// emitted; that is reported as an error only if no AD write happened, so a
// caller never mistakes a run that changed AD for one that did nothing.
func Run(ctx context.Context, d ad.Directory, dom *config.Domain, reg Registry, ledger FlagReader, bus Emitter, dryRun, paused bool) (res Result, err error) {
	r := &runner{d: d, dom: dom, bus: bus, dry: dryRun}
	r.paused = paused
	res = Result{PerGroup: map[string]GroupResult{}}
	defer func() { res.Unreadable = r.unreadable }()

	objs, err := reg.Registry()
	if err != nil {
		return res, fmt.Errorf("syncer: read registry: %w", err)
	}
	ous, reason, err := r.resolveOUs(ctx, reg, objs)
	if err != nil {
		return res, err
	}
	if reason != "" {
		for _, rule := range dom.Shadow {
			res.PerGroup[rule.Group] = GroupResult{Aborted: reason}
		}
		r.emit(events.EvSyncAborted, map[string]string{"reason": reason})
		recheck, rerr := recheckNeeded(ctx, d, ledger)
		res.RecheckNeeded = recheck
		return res, errors.Join(fmt.Errorf("%w: %s", ErrAborted, reason), rerr, r.eventErr())
	}

	ruleCount := map[string]int{}
	for _, rule := range dom.Shadow {
		ruleCount[strings.ToLower(rule.Group)]++
	}

	covered := map[ad.GUID]bool{}
	coverageKnown := true
	var added, removed int
	for i, rule := range dom.Shadow {
		var gr GroupResult
		var desired map[ad.GUID]bool
		if ruleCount[strings.ToLower(rule.Group)] > 1 {
			gr.Aborted = ReasonDuplicateGroup
		} else {
			gr, desired = r.syncRule(ctx, i, rule, ous)
		}
		if desired == nil {
			coverageKnown = false
		}
		for g := range desired {
			covered[g] = true
		}
		if gr.Aborted != "" && gr.Aborted != ReasonRemovalLimit {
			r.emit(events.EvSyncAborted, map[string]string{"reason": gr.Aborted, "rule": strconv.Itoa(i)})
		}
		gr.Rule = i
		res.PerGroup[rule.Group] = gr
		added += gr.Added
		removed += gr.Removed
	}

	summary := map[string]string{
		"added": strconv.Itoa(added), "removed": strconv.Itoa(removed), "dry_run": strconv.FormatBool(r.dry), "paused": strconv.FormatBool(r.paused),
		"non_user_members": strconv.Itoa(r.nonUser),
	}
	if coverageKnown {
		res.Gaps, err = r.gaps(ctx, covered)
	}
	if !coverageKnown || err != nil {
		res.Gaps = nil
		summary["reason"] = reasonCoverageUnknown
	} else {
		summary["gaps"] = strconv.Itoa(len(res.Gaps))
	}

	recheck, rerr := recheckNeeded(ctx, d, ledger)
	res.RecheckNeeded = recheck
	r.emit(events.EvSyncSummary, summary)
	return res, errors.Join(rerr, r.eventErr())
}

// resolveOUs maps every configured include and exclude DN to the OU's current
// DN. A registered OU is found by GUID, so renames and moves are followed; an
// unregistered one is looked up by DN once and registered. Any OU that does
// not resolve aborts the whole sync: a vanished exclusion would put its
// accounts in scope. It returns an abort reason, or an error for a registry
// write failure.
func (r *runner) resolveOUs(ctx context.Context, reg Registry, objs []state.Object) (map[string]string, string, error) {
	registered := map[string]ad.GUID{}
	for _, o := range objs {
		if o.Kind == KindOU {
			registered[strings.ToLower(o.Name)] = o.GUID
		}
	}
	out := map[string]string{}
	for _, rule := range r.dom.Shadow {
		for _, ref := range append(append([]config.OURef(nil), rule.Include...), rule.Exclude...) {
			if _, done := out[ref.OU]; done {
				continue
			}
			var dn string
			var err error
			if g, ok := registered[strings.ToLower(ref.OU)]; ok {
				dn, err = r.d.ResolveGUID(ctx, g)
			} else {
				var g ad.GUID
				if g, err = r.d.GUIDOf(ctx, ref.OU); err == nil {
					if rerr := reg.Register(KindOU, ref.OU, g, false); rerr != nil {
						return nil, "", fmt.Errorf("syncer: register OU: %w", rerr)
					}
					registered[strings.ToLower(ref.OU)] = g
					dn = ref.OU
				}
			}
			switch {
			case errors.Is(err, ad.ErrNotFound):
				return nil, ReasonOUVanished, nil
			case err != nil:
				return nil, ReasonOULookupFailed, nil
			case dn == "":
				return nil, ReasonOUVanished, nil
			}
			out[ref.OU] = dn
		}
	}
	return out, "", nil
}

// ruleMembers computes a rule's membership: users under its include OUs
// (enabled only when the rule says so), minus every user under its exclude
// OUs. ous maps each configured OU to its current DN. includeEmpty reports
// an include OU whose search returned no users. It only reads.
func ruleMembers(ctx context.Context, d ad.Directory, rule config.Shadow, ous map[string]string) (desired map[ad.GUID]ad.User, includeEmpty bool, err error) {
	desired = map[ad.GUID]ad.User{}
	for _, ref := range rule.Include {
		users, err := d.SearchUsers(ctx, ous[ref.OU], userFilter, rule.OnlyEnabled())
		if err != nil {
			return nil, false, err
		}
		if len(users) == 0 {
			includeEmpty = true
		}
		for _, u := range users {
			desired[u.GUID] = u
		}
	}
	for _, ref := range rule.Exclude {
		users, err := d.SearchUsers(ctx, ous[ref.OU], userFilter, false)
		if err != nil {
			return nil, false, err
		}
		for _, u := range users {
			delete(desired, u.GUID)
		}
	}
	return desired, includeEmpty, nil
}

// WouldBeMembers is the read-only planner the audit uses in report-only
// mode, when the sync runs dry and the scope groups stay empty: the users
// the shadow rules for the audit.scope groups would put in them. It reads
// the directory with the caller's own connection and uses nothing the sync
// writes (no state.db registry: each OU is looked up by its configured DN).
// Any OU that does not resolve, or any search error, is an error: the
// caller fails closed.
func WouldBeMembers(ctx context.Context, d ad.Directory, dom *config.Domain) ([]ad.User, error) {
	return WouldBeMembersOf(ctx, d, dom, dom.Audit.Scope)
}

// WouldBeMembersOf is WouldBeMembers for the shadow rules of the named
// groups (case-insensitive): the users those rules would put in them.
// plan uses it to count the passwords the baseline PSO would expire.
func WouldBeMembersOf(ctx context.Context, d ad.Directory, dom *config.Domain, groups []string) ([]ad.User, error) {
	inScope := map[string]bool{}
	for _, g := range groups {
		inScope[strings.ToLower(g)] = true
	}
	seen := map[ad.GUID]bool{}
	var out []ad.User
	for _, rule := range dom.Shadow {
		if !inScope[strings.ToLower(rule.Group)] {
			continue
		}
		ous := map[string]string{}
		for _, ref := range append(append([]config.OURef(nil), rule.Include...), rule.Exclude...) {
			if _, err := d.GUIDOf(ctx, ref.OU); err != nil {
				return nil, fmt.Errorf("syncer: OU %s: %w", ref.OU, err)
			}
			ous[ref.OU] = ref.OU
		}
		desired, _, err := ruleMembers(ctx, d, rule, ous)
		if err != nil {
			return nil, fmt.Errorf("syncer: rule for %s: %w", rule.Group, err)
		}
		for g, u := range desired {
			if !seen[g] {
				seen[g] = true
				out = append(out, u)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].GUID[:], out[j].GUID[:]) < 0 })
	return out, nil
}

// syncRule applies one rule. desired is the rule's computed membership, or
// nil when it could not be computed.
func (r *runner) syncRule(ctx context.Context, idx int, rule config.Shadow, ous map[string]string) (GroupResult, map[ad.GUID]bool) {
	planned, includeEmpty, err := ruleMembers(ctx, r.d, rule, ous)
	if err != nil {
		return GroupResult{Aborted: ReasonLDAPError, Err: fmt.Errorf("include search: %w", err)}, nil
	}
	desired := make(map[ad.GUID]bool, len(planned))
	for g := range planned {
		desired[g] = true
	}
	// A search that succeeds with no users (an ACL change, an emptied OU)
	// would otherwise drain the group over successive runs.
	if includeEmpty {
		return GroupResult{Aborted: ReasonIncludeEmpty}, desired
	}

	// The group is found by its domain-unique sAMAccountName, never from
	// state.db: nothing apply decided is read from the sync's own database.
	gf, ok := r.d.(ad.GroupFinder)
	if !ok {
		return GroupResult{Aborted: ReasonLDAPError, Err: errors.New("directory cannot look up groups by name")}, desired
	}
	groupDN, err := gf.FindGroup(ctx, rule.Group)
	switch {
	case errors.Is(err, ad.ErrNotFound):
		return GroupResult{Aborted: ReasonGroupNotFound}, desired
	case errors.Is(err, ad.ErrAmbiguous):
		return GroupResult{Aborted: ReasonGroupAmbiguous}, desired
	case err != nil:
		return GroupResult{Aborted: ReasonLDAPError, Err: fmt.Errorf("find group %s: %w", rule.Group, err)}, desired
	}
	members, err := r.d.DirectMembers(ctx, groupDN)
	if err != nil {
		return GroupResult{Aborted: ReasonLDAPError, Err: fmt.Errorf("read members of %s: %w", rule.Group, err)}, desired
	}

	// Only user members are managed. Nested groups, computers and contacts
	// are left alone: a PSO applies through a nested group, so removing one
	// would drop all its users while counting as a single removal.
	users, err := r.allUsers(ctx)
	if err != nil {
		return GroupResult{Aborted: ReasonLDAPError, Err: fmt.Errorf("read all users: %w", err)}, desired
	}
	// Fail closed: a group member that is a user the read could not parse
	// must not be treated as a non-user (and so silently kept). If any
	// skipped object lacked a readable GUID, membership cannot be checked
	// against them, so the rule aborts whenever anything was skipped.
	if len(r.unreadable) > 0 {
		if r.unreadableNoGUID {
			return GroupResult{Aborted: ReasonLDAPError, Err: fmt.Errorf("read all users: %d unreadable user object(s), some without a readable objectGUID: %s", len(r.unreadable), r.unreadable[0])}, desired
		}
		for _, g := range members {
			if dn, bad := r.unreadableGUIDs[g]; bad {
				return GroupResult{Aborted: ReasonLDAPError, Err: fmt.Errorf("member %s of %s is a user object whose attributes cannot be read", dn, rule.Group)}, desired
			}
		}
	}
	current := map[ad.GUID]bool{}
	for _, g := range members {
		if _, isUser := users[g]; isUser {
			current[g] = true
		} else {
			r.nonUser++
		}
	}
	var adds, removes []ad.GUID
	for g := range desired {
		if !current[g] {
			adds = append(adds, g)
		}
	}
	for g := range current {
		if !desired[g] {
			removes = append(removes, g)
		}
	}
	sortGUIDs(adds)
	sortGUIDs(removes)

	limit := rule.MaxRemovedPerRun
	if limit <= 0 {
		limit = config.DefaultMaxRemovedPerRun
	}
	limit = max(limit, len(current)*removalPercent/100)
	if len(removes) > limit {
		r.emit(events.EvSyncAborted, map[string]string{
			"reason": ReasonRemovalLimit, "removed": strconv.Itoa(len(removes)), "limit": strconv.Itoa(limit),
			"rule": strconv.Itoa(idx),
		})
		return GroupResult{Aborted: ReasonRemovalLimit}, desired
	}

	gr := GroupResult{Added: len(adds), Removed: len(removes)}
	if r.dry {
		return gr, desired
	}
	// Adds first, so a failure part way never leaves a user with neither
	// the old nor the new membership.
	if len(adds) > 0 {
		r.wrote = true
		if err := r.d.AddMembers(ctx, groupDN, adds); err != nil {
			return GroupResult{Aborted: ReasonWriteFailed, Err: fmt.Errorf("add members to %s: %w", rule.Group, err)}, desired
		}
	}
	if len(removes) > 0 {
		r.wrote = true
		if err := r.d.RemoveMembers(ctx, groupDN, removes); err != nil {
			return GroupResult{Added: len(adds), Aborted: ReasonWriteFailed, Err: fmt.Errorf("remove members from %s: %w", rule.Group, err)}, desired
		}
	}
	return gr, desired
}

// gaps returns enabled users in the domain that no rule covers, leaving out
// built-in and well-known accounts.
func (r *runner) gaps(ctx context.Context, covered map[ad.GUID]bool) ([]ad.User, error) {
	users, err := r.allUsers(ctx)
	if err != nil {
		return nil, err
	}
	out := []ad.User{}
	for _, u := range users {
		if u.Enabled && !covered[u.GUID] && !wellKnown(u.SAM) {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].GUID[:], out[j].GUID[:]) < 0 })
	return out, nil
}

// allUsers returns every user account in the domain, enabled or disabled,
// from one paged search per run. A failure is cached so every rule that needs
// it aborts the same way.
func (r *runner) allUsers(ctx context.Context) (map[ad.GUID]ad.User, error) {
	if r.users != nil || r.usersErr != nil {
		return r.users, r.usersErr
	}
	base := domainDN(r.dom.Name)
	if base == "" {
		r.usersErr = errors.New("syncer: no domain name")
		return nil, r.usersErr
	}
	// This read only classifies group members and reports coverage gaps, so
	// an object whose attributes the sync cannot read (for example a hidden
	// Kerberos service object) is skipped rather than aborting every rule. A
	// skipped object counts as a non-user member, which is never removed.
	var list []ad.User
	var err error
	if sk, ok := r.d.(ad.UnreadableSkipper); ok {
		var skipped []ad.Skipped
		list, skipped, err = sk.SearchUsersSkipUnreadable(ctx, base, userFilter, false)
		if err == nil {
			r.unreadableGUIDs = map[ad.GUID]string{}
			for _, k := range skipped {
				r.unreadable = append(r.unreadable, k.DN)
				if k.HasGUID {
					r.unreadableGUIDs[k.GUID] = k.DN
				} else {
					r.unreadableNoGUID = true
				}
			}
		}
	} else {
		list, err = r.d.SearchUsers(ctx, base, userFilter, false)
	}
	if err != nil {
		r.usersErr = err
		return nil, err
	}
	r.users = make(map[ad.GUID]ad.User, len(list))
	for _, u := range list {
		r.users[u.GUID] = u
	}
	return r.users, nil
}

// wellKnown reports built-in accounts that no shadow rule is expected to
// cover. sAMAccountName is unique in a domain, so matching by name is exact
// wherever the account lives; a renamed RID-500 Administrator is not
// recognised (ad.User carries no SID) and shows as a gap. Ordinary accounts
// in CN=Users are not excluded. Names ending in "$" are machine or trust
// accounts.
func wellKnown(sam string) bool {
	s := strings.ToLower(sam)
	switch s {
	case "krbtgt", "guest", "administrator", "defaultaccount", "wdagutilityaccount":
		return true
	}
	return strings.HasPrefix(s, "krbtgt_") || strings.HasSuffix(s, "$")
}

// recheckNeeded reports whether any open flag's account has a pwdLastSet newer
// than its flag time plus the tolerance. Accounts that cannot be read are
// skipped; the nightly audit handles deleted accounts.
func recheckNeeded(ctx context.Context, d ad.Directory, ledger FlagReader) (bool, error) {
	if ledger == nil {
		return false, nil
	}
	flags, err := ledger.Flags()
	if err != nil {
		return false, fmt.Errorf("syncer: read ledger: %w", err)
	}
	for _, f := range flags {
		if f.Status == state.StatusClosed {
			continue
		}
		u, err := d.ReadUser(ctx, f.GUID)
		if err != nil {
			continue
		}
		if u.PwdLastSet > fileTime(f.FlaggedAt)+int64(changeTolerance/100) {
			return true, nil
		}
	}
	return false, nil
}

func fileTime(t time.Time) int64 { return t.UTC().UnixNano()/100 + filetimeEpochOffset }

// domainDN turns corp.contoso.com into DC=corp,DC=contoso,DC=com.
func domainDN(name string) string {
	name = strings.Trim(name, ".")
	if name == "" {
		return ""
	}
	return "DC=" + strings.Join(strings.Split(name, "."), ",DC=")
}

func sortGUIDs(g []ad.GUID) {
	sort.Slice(g, func(i, j int) bool { return bytes.Compare(g[i][:], g[j][:]) < 0 })
}

// newEvent is events.New; tests replace it to simulate a build failure.
var newEvent = events.New

// emit builds and sends an event. A build failure is recorded, not emitted.
func (r *runner) emit(id int, fields map[string]string) {
	e, err := newEvent(id, fields)
	if err != nil {
		r.eventErrs = append(r.eventErrs, err)
		return
	}
	r.bus.Emit(e)
}

func (r *runner) eventErr() error {
	if len(r.eventErrs) == 0 || r.wrote {
		return nil
	}
	return fmt.Errorf("syncer: event not emitted: %w", errors.Join(r.eventErrs...))
}
