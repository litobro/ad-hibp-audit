package syncer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

const (
	root     = "DC=corp,DC=contoso,DC=com"
	staffOU  = "OU=Staff," + root
	svcOU    = "OU=Service Accounts,OU=Staff," + root
	otherOU  = "OU=Other," + root
	usersCN  = "CN=Users," + root
	groupDN  = "CN=PSO-Baseline,OU=Groups," + root
	groupCN  = "PSO-Baseline"
	staffOU2 = "OU=Contractors," + root
)

// dir wraps ad.Fake with OU objects, which the fake does not model: an OU
// GUID resolves to its DN and back.
type dir struct {
	*ad.Fake
	ous map[ad.GUID]string
}

func (d *dir) ResolveGUID(ctx context.Context, g ad.GUID) (string, error) {
	if dn, ok := d.ous[g]; ok {
		return dn, nil
	}
	return d.Fake.ResolveGUID(ctx, g)
}

func (d *dir) GUIDOf(ctx context.Context, dn string) (ad.GUID, error) {
	for g, o := range d.ous {
		if strings.EqualFold(o, dn) {
			return g, nil
		}
	}
	return d.Fake.GUIDOf(ctx, dn)
}

type fakeReg struct {
	objs        []state.Object
	registerErr error
}

func (r *fakeReg) Registry() ([]state.Object, error) {
	return append([]state.Object(nil), r.objs...), nil
}

func (r *fakeReg) Register(kind, name string, g ad.GUID, adopted bool) error {
	if r.registerErr != nil {
		return r.registerErr
	}
	for i, o := range r.objs {
		if o.Kind == kind && o.Name == name {
			r.objs[i].GUID = g
			return nil
		}
	}
	r.objs = append(r.objs, state.Object{Kind: kind, Name: name, GUID: g, Adopted: adopted})
	return nil
}

func (r *fakeReg) guidOf(kind, name string) (ad.GUID, bool) {
	for _, o := range r.objs {
		if o.Kind == kind && o.Name == name {
			return o.GUID, true
		}
	}
	return ad.GUID{}, false
}

type fakeLedger struct {
	flags []state.Flag
	err   error
}

func (l *fakeLedger) Flags() ([]state.Flag, error) { return l.flags, l.err }

type bus struct{ got []events.Event }

func (b *bus) Emit(e events.Event) { b.got = append(b.got, e) }

func (b *bus) byID(id int) []events.Event {
	var out []events.Event
	for _, e := range b.got {
		if e.ID == id {
			out = append(out, e)
		}
	}
	return out
}

func ug(n int) ad.GUID {
	var g ad.GUID
	g[0], g[1], g[2] = 0x10, byte(n>>8), byte(n)
	return g
}

func ouGUID(n byte) ad.GUID { var g ad.GUID; g[0], g[1] = 0xA0, n; return g }

type env struct {
	f   *ad.Fake
	d   *dir
	reg *fakeReg
	led *fakeLedger
	bus *bus
	dom *config.Domain
	n   int
}

// newEnv builds a domain with OUs Staff, Service Accounts (under Staff),
// Other, Contractors and the shadow group registered in the registry. The rule
// includes Staff and excludes Service Accounts.
func newEnv(t *testing.T) *env {
	t.Helper()
	f := ad.NewFake()
	d := &dir{Fake: f, ous: map[ad.GUID]string{
		ouGUID(1): staffOU, ouGUID(2): svcOU, ouGUID(3): otherOU, ouGUID(4): staffOU2,
	}}
	gg := f.AddGroup(groupDN)
	_ = gg
	reg := &fakeReg{}
	dom := &config.Domain{
		Name: "corp.contoso.com",
		Shadow: []config.Shadow{{
			Group:            groupCN,
			Include:          []config.OURef{{OU: staffOU}},
			Exclude:          []config.OURef{{OU: svcOU}},
			EnabledOnly:      ptrTrue(),
			MaxRemovedPerRun: 50,
		}},
		Enforcement: config.Enforcement{Mode: "enforced"},
	}
	return &env{f: f, d: d, reg: reg, led: &fakeLedger{}, bus: &bus{}, dom: dom}
}

func (e *env) user(sam, parent string, enabled bool) ad.GUID {
	e.n++
	g := ug(e.n)
	e.f.AddUser(ad.User{GUID: g, SAM: sam, DN: "CN=" + sam + "," + parent, Enabled: enabled})
	return g
}

func (e *env) run(t *testing.T, dry bool) (Result, error) {
	t.Helper()
	return Run(context.Background(), e.d, e.dom, e.reg, e.led, e.bus, dry, false)
}

func (e *env) members(t *testing.T) map[ad.GUID]bool {
	t.Helper()
	m, err := e.f.DirectMembers(context.Background(), groupDN)
	if err != nil {
		t.Fatal(err)
	}
	out := map[ad.GUID]bool{}
	for _, g := range m {
		out[g] = true
	}
	return out
}

func noWrites(t *testing.T, f *ad.Fake) {
	t.Helper()
	if len(f.Calls) != 0 {
		t.Fatalf("expected no AD writes, got %v", f.Calls)
	}
}

func TestSyncAddsAndRemoves(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", staffOU, true)
	bob := e.user("bob", staffOU, true)
	disabled := e.user("dis", staffOU, false)
	svc := e.user("svc-app", svcOU, true)
	stale := e.user("stale", otherOU, true)
	e.f.AddMember(groupDN, bob)
	e.f.AddMember(groupDN, svc)
	e.f.AddMember(groupDN, stale)
	e.f.AddMember(groupDN, disabled)

	res, err := e.run(t, false)
	if err != nil {
		t.Fatal(err)
	}
	gr := res.PerGroup[groupCN]
	if gr.Added != 1 || gr.Removed != 3 || gr.Aborted != "" {
		t.Fatalf("group result %+v", gr)
	}
	m := e.members(t)
	if len(m) != 2 || !m[alice] || !m[bob] {
		t.Fatalf("members %v", m)
	}
	// The OU references were resolved by DN on first use and registered.
	for _, dn := range []string{staffOU, svcOU} {
		if g, ok := e.reg.guidOf(KindOU, dn); !ok || e.d.ous[g] != dn {
			t.Fatalf("OU %s not registered (%v)", dn, ok)
		}
	}
	sum := e.bus.byID(events.EvSyncSummary)
	if len(sum) != 1 || sum[0].Fields["added"] != "1" || sum[0].Fields["removed"] != "3" || sum[0].Fields["dry_run"] != "false" {
		t.Fatalf("1600 %+v", sum)
	}
	if len(e.bus.byID(events.EvSyncAborted)) != 0 {
		t.Fatal("unexpected 1601")
	}
	// Second run is a no-op.
	e.f.Calls = nil
	if _, err := e.run(t, false); err != nil {
		t.Fatal(err)
	}
	noWrites(t, e.f)
}

func TestSyncFollowsRenamedOU(t *testing.T) {
	e := newEnv(t)
	// The registry holds Staff's GUID under its configured DN; the OU has
	// since been renamed, so the configured DN no longer exists.
	e.reg.objs = append(e.reg.objs, state.Object{Kind: KindOU, Name: staffOU, GUID: ouGUID(1)})
	renamed := "OU=People," + root
	e.d.ous[ouGUID(1)] = renamed
	alice := e.user("alice", renamed, true)
	res, err := e.run(t, false)
	if err != nil {
		t.Fatal(err)
	}
	if gr := res.PerGroup[groupCN]; gr.Added != 1 || gr.Aborted != "" {
		t.Fatalf("group result %+v", gr)
	}
	if !e.members(t)[alice] {
		t.Fatal("alice not added from the renamed OU")
	}
}

func TestSyncDryRunWritesNothing(t *testing.T) {
	e := newEnv(t)
	e.user("alice", staffOU, true)
	stale := e.user("stale", otherOU, true)
	e.f.AddMember(groupDN, stale)

	res, err := e.run(t, true)
	if err != nil {
		t.Fatal(err)
	}
	noWrites(t, e.f)
	if gr := res.PerGroup[groupCN]; gr.Added != 1 || gr.Removed != 1 {
		t.Fatalf("dry-run counts %+v", gr)
	}
	sum := e.bus.byID(events.EvSyncSummary)
	if len(sum) != 1 || sum[0].Fields["dry_run"] != "true" || sum[0].Fields["added"] != "1" || sum[0].Fields["removed"] != "1" {
		t.Fatalf("1600 %+v", sum)
	}
}

// TestSyncConfigModeIsOnlyASeed: the config's enforcement.mode does not make
// the sync dry. The caller decides from the audit ledger's mode.
func TestSyncConfigModeIsOnlyASeed(t *testing.T) {
	e := newEnv(t)
	e.dom.Enforcement.Mode = "report-only"
	alice := e.user("alice", staffOU, true)
	if _, err := e.run(t, false); err != nil {
		t.Fatal(err)
	}
	if !e.members(t)[alice] {
		t.Fatal("a report-only config made the sync dry")
	}
	if sum := e.bus.byID(events.EvSyncSummary); len(sum) != 1 || sum[0].Fields["dry_run"] != "false" {
		t.Fatalf("1600 %+v", sum)
	}
}

func TestSyncAbortsOnPagingError(t *testing.T) {
	e := newEnv(t)
	// Two include OUs: the small one succeeds, the larger one fails mid-paging.
	e.dom.Shadow[0].Include = append(e.dom.Shadow[0].Include, config.OURef{OU: staffOU2})
	a := e.user("a", staffOU, true)
	b := e.user("b", staffOU2, true)
	c := e.user("c", staffOU2, true)
	d := e.user("d", staffOU2, true)
	e.f.AddMember(groupDN, b)
	e.f.AddMember(groupDN, c)
	_ = a
	_ = d
	e.f.FailSearchAfter(2)

	res, err := e.run(t, false)
	if err != nil {
		t.Fatal(err)
	}
	noWrites(t, e.f)
	if gr := res.PerGroup[groupCN]; gr.Aborted != ReasonLDAPError || gr.Removed != 0 || gr.Added != 0 {
		t.Fatalf("group result %+v", gr)
	}
	// The underlying error travels with the result so the service can log
	// it with the rule index (the 1601 event carries only the reason).
	if gr := res.PerGroup[groupCN]; gr.Err == nil || gr.Rule != 0 {
		t.Fatalf("group result lost the cause: %+v", gr)
	}
	ab := e.bus.byID(events.EvSyncAborted)
	if len(ab) != 1 || ab[0].Fields["reason"] != ReasonLDAPError {
		t.Fatalf("1601 %+v", ab)
	}
	if m := e.members(t); len(m) != 2 || !m[b] || !m[c] {
		t.Fatalf("members changed: %v", m)
	}
	// Coverage is unknown: no gaps reported from a failed rule.
	if res.Gaps != nil {
		t.Fatalf("gaps %v", res.Gaps)
	}
}

func TestSyncAbortsOnDirectMembersError(t *testing.T) {
	e := newEnv(t)
	e.user("a", staffOU, true)
	for i := 0; i < 3; i++ {
		e.f.AddMember(groupDN, e.user(fmt.Sprintf("o%d", i), otherOU, true))
	}
	e.f.FailSearchAfter(2) // include search returns 1 entry; DirectMembers 3
	res, err := e.run(t, false)
	if err != nil {
		t.Fatal(err)
	}
	noWrites(t, e.f)
	if gr := res.PerGroup[groupCN]; gr.Aborted != ReasonLDAPError || gr.Err == nil {
		t.Fatalf("group result %+v", gr)
	}
}

func TestSyncRemovalLimit(t *testing.T) {
	for _, tc := range []struct {
		size    int
		abort   bool
		removed int
	}{
		{400, true, 0},
		{2000, false, 60},
	} {
		t.Run(fmt.Sprint(tc.size), func(t *testing.T) {
			e := newEnv(t)
			for i := 0; i < tc.size-60; i++ {
				e.f.AddMember(groupDN, e.user(fmt.Sprintf("in%04d", i), staffOU, true))
			}
			for i := 0; i < 60; i++ {
				e.f.AddMember(groupDN, e.user(fmt.Sprintf("out%02d", i), otherOU, true))
			}
			newcomer := e.user("newcomer", staffOU, true)
			res, err := e.run(t, false)
			if err != nil {
				t.Fatal(err)
			}
			gr := res.PerGroup[groupCN]
			ab := e.bus.byID(events.EvSyncAborted)
			if tc.abort {
				noWrites(t, e.f)
				if gr.Aborted != ReasonRemovalLimit || gr.Added != 0 || gr.Removed != 0 {
					t.Fatalf("group result %+v", gr)
				}
				if len(ab) != 1 || ab[0].Fields["reason"] != ReasonRemovalLimit ||
					ab[0].Fields["removed"] != "60" || ab[0].Fields["limit"] != "50" {
					t.Fatalf("1601 %+v", ab)
				}
				if e.members(t)[newcomer] {
					t.Fatal("aborted rule still added members")
				}
				return
			}
			if gr.Aborted != "" || gr.Removed != tc.removed || gr.Added != 1 || len(ab) != 0 {
				t.Fatalf("group result %+v, 1601 %+v", gr, ab)
			}
			if m := e.members(t); len(m) != tc.size-60+1 {
				t.Fatalf("members %d", len(m))
			}
		})
	}
}

func TestSyncAbortsWhenExcludeOUVanished(t *testing.T) {
	e := newEnv(t)
	// The exclude OU was registered earlier and has since been deleted.
	e.reg.objs = append(e.reg.objs, state.Object{Kind: KindOU, Name: svcOU, GUID: ouGUID(2)})
	delete(e.d.ous, ouGUID(2))
	e.user("alice", staffOU, true)
	e.user("svc-app", svcOU, true)
	stale := e.user("stale", otherOU, true)
	e.f.AddMember(groupDN, stale)
	// A second rule that is itself fine must not run either.
	e.f.AddGroup("CN=Other-Shadow,OU=Groups," + root)
	e.dom.Shadow = append(e.dom.Shadow, config.Shadow{Group: "Other-Shadow", Include: []config.OURef{{OU: otherOU}}, MaxRemovedPerRun: 50})

	res, err := e.run(t, false)
	if !errors.Is(err, ErrAborted) {
		t.Fatalf("want ErrAborted, got %v", err)
	}
	noWrites(t, e.f)
	for _, g := range []string{groupCN, "Other-Shadow"} {
		if res.PerGroup[g].Aborted != ReasonOUVanished {
			t.Fatalf("%s: %+v", g, res.PerGroup[g])
		}
	}
	ab := e.bus.byID(events.EvSyncAborted)
	if len(ab) != 1 || ab[0].Fields["reason"] != ReasonOUVanished {
		t.Fatalf("1601 %+v", ab)
	}
	if len(e.bus.byID(events.EvSyncSummary)) != 0 {
		t.Fatal("unexpected 1600 on whole-sync abort")
	}
}

func TestSyncAbortsWhenUnregisteredOUDoesNotResolve(t *testing.T) {
	e := newEnv(t)
	e.dom.Shadow[0].Exclude = []config.OURef{{OU: "OU=Typo," + root}}
	e.user("alice", staffOU, true)
	_, err := e.run(t, false)
	if !errors.Is(err, ErrAborted) {
		t.Fatalf("want ErrAborted, got %v", err)
	}
	noWrites(t, e.f)
	if ab := e.bus.byID(events.EvSyncAborted); len(ab) != 1 || ab[0].Fields["reason"] != ReasonOUVanished {
		t.Fatalf("1601 %+v", ab)
	}
}

func TestSyncGroupProblemsAbortOnlyThatRule(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", staffOU, true)
	e.user("olivia", otherOU, true)
	e.dom.Shadow = append(e.dom.Shadow,
		config.Shadow{Group: "Never-Applied", Include: []config.OURef{{OU: otherOU}}, MaxRemovedPerRun: 50},
		config.Shadow{Group: "Gone", Include: []config.OURef{{OU: otherOU}}, MaxRemovedPerRun: 50})
	e.f.AddGroup("CN=Twin,OU=Groups," + root)
	e.f.AddGroup("CN=Twin,OU=Other," + root)
	e.dom.Shadow = append(e.dom.Shadow, config.Shadow{Group: "Twin", Include: []config.OURef{{OU: otherOU}}, MaxRemovedPerRun: 50})
	res, err := e.run(t, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.PerGroup["Never-Applied"].Aborted != ReasonGroupNotFound || res.PerGroup["Gone"].Aborted != ReasonGroupNotFound ||
		res.PerGroup["Twin"].Aborted != ReasonGroupAmbiguous {
		t.Fatalf("%+v", res.PerGroup)
	}
	if !e.members(t)[alice] {
		t.Fatal("healthy rule did not run")
	}
}

func TestSyncDuplicateGroupRulesAbort(t *testing.T) {
	e := newEnv(t)
	e.user("alice", staffOU, true)
	e.dom.Shadow = append(e.dom.Shadow, config.Shadow{Group: strings.ToLower(groupCN), Include: []config.OURef{{OU: otherOU}}, MaxRemovedPerRun: 50})
	res, err := e.run(t, false)
	if err != nil {
		t.Fatal(err)
	}
	noWrites(t, e.f)
	if res.PerGroup[groupCN].Aborted != ReasonDuplicateGroup {
		t.Fatalf("%+v", res.PerGroup)
	}
}

func TestSyncCoverageGaps(t *testing.T) {
	e := newEnv(t)
	e.user("alice", staffOU, true)
	for _, sam := range []string{"krbtgt", "Guest", "Administrator", "DefaultAccount", "WDAGUtilityAccount", "krbtgt_12345"} {
		e.user(sam, usersCN, true)
	}
	e.user("TRUSTED$", usersCN, true)
	e.user("dave", otherOU, false) // disabled: not a gap
	bob := e.user("bob", otherOU, true)
	carol := e.user("carol", usersCN, true) // ordinary account in CN=Users
	svc := e.user("svc-app", svcOU, true)   // excluded by the rule: a gap
	res, err := e.run(t, true)
	if err != nil {
		t.Fatal(err)
	}
	got := map[ad.GUID]bool{}
	for _, u := range res.Gaps {
		got[u.GUID] = true
	}
	if len(res.Gaps) != 3 || !got[bob] || !got[carol] || !got[svc] {
		t.Fatalf("gaps %+v", res.Gaps)
	}
	sum := e.bus.byID(events.EvSyncSummary)
	if len(sum) != 1 || sum[0].Fields["gaps"] != "3" {
		t.Fatalf("1600 %+v", sum)
	}
	for k, v := range sum[0].Fields {
		if strings.Contains(v, "bob") || strings.Contains(v, "carol") || k == "user" {
			t.Fatalf("1600 carries a name: %s=%s", k, v)
		}
	}
	if sum[0].Account != "" {
		t.Fatalf("1600 account %q", sum[0].Account)
	}
}

func TestSyncRecheckWhenFlaggedPwdChanged(t *testing.T) {
	t0 := time.Date(2026, 11, 1, 2, 0, 0, 0, time.UTC)
	ft := func(t time.Time) int64 { return t.UnixNano()/100 + 116444736000000000 }
	for _, tc := range []struct {
		name string
		pls  time.Time
		want bool
	}{
		{"changed", t0.Add(time.Hour), true},
		{"own reset within tolerance", t0.Add(3 * time.Second), false},
		{"unchanged", t0.Add(-24 * time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.user("alice", staffOU, true)
			g := ug(e.n + 1)
			e.f.AddUser(ad.User{GUID: g, SAM: "flagged", DN: "CN=flagged," + staffOU, Enabled: true, PwdLastSet: ft(tc.pls)})
			e.led.flags = []state.Flag{
				{GUID: ug(4000), SAM: "deleted", FlaggedAt: t0, Status: state.StatusFlagged},
				{GUID: g, SAM: "flagged", FlaggedAt: t0, Status: state.StatusFlagged},
			}
			res, err := e.run(t, false)
			if err != nil {
				t.Fatal(err)
			}
			if res.RecheckNeeded != tc.want {
				t.Fatalf("RecheckNeeded = %v", res.RecheckNeeded)
			}
		})
	}
}

func TestSyncLedgerErrorReported(t *testing.T) {
	e := newEnv(t)
	e.user("alice", staffOU, true)
	e.led.err = errors.New("disk")
	res, err := e.run(t, false)
	if err == nil || res.RecheckNeeded {
		t.Fatalf("err=%v recheck=%v", err, res.RecheckNeeded)
	}
	if res.PerGroup[groupCN].Added != 1 {
		t.Fatalf("sync did not run: %+v", res.PerGroup)
	}
}

func mustGUID(t *testing.T, f *ad.Fake, dn string) ad.GUID {
	t.Helper()
	g, err := f.GUIDOf(context.Background(), dn)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestSyncEventBuildFailure(t *testing.T) {
	orig := newEvent
	t.Cleanup(func() { newEvent = orig })
	newEvent = func(int, map[string]string) (events.Event, error) { return events.Event{}, errors.New("bad field") }

	// No AD writes: the failure is returned.
	e := newEnv(t)
	if _, err := e.run(t, true); err == nil {
		t.Fatal("want error when an event could not be built and nothing was written")
	}
	if len(e.bus.got) != 0 {
		t.Fatalf("emitted %+v", e.bus.got)
	}

	// AD writes happened: no error, so the caller does not think nothing changed.
	e = newEnv(t)
	e.user("alice", staffOU, true)
	res, err := e.run(t, false)
	if err != nil {
		t.Fatalf("unexpected error after writes: %v", err)
	}
	if res.PerGroup[groupCN].Added != 1 || len(e.f.Calls) != 1 {
		t.Fatalf("%+v %v", res.PerGroup, e.f.Calls)
	}
}

func TestSyncRegisterErrorStopsBeforeWrites(t *testing.T) {
	e := newEnv(t)
	e.user("alice", staffOU, true)
	e.reg.registerErr = errors.New("state.db locked")
	if _, err := e.run(t, false); err == nil || errors.Is(err, ErrAborted) {
		t.Fatalf("want registry error, got %v", err)
	}
	noWrites(t, e.f)
}

func TestSyncLeavesNonUserMembers(t *testing.T) {
	e := newEnv(t)
	nested := e.f.AddGroup("CN=Nested,OU=Groups," + root)
	computer := ad.GUID{0xC0, 1} // a member the user search does not return
	e.f.AddMember(groupDN, nested)
	e.f.AddMember(groupDN, computer)
	// 1000 user members, 60 of them now out of scope: limit 50 (5% of the
	// 1000 users is 50), so 60 removals abort. The non-user members must
	// neither be removed nor count toward the 5% base.
	for i := 0; i < 940; i++ {
		e.f.AddMember(groupDN, e.user(fmt.Sprintf("in%04d", i), staffOU, true))
	}
	for i := 0; i < 60; i++ {
		e.f.AddMember(groupDN, e.user(fmt.Sprintf("out%02d", i), otherOU, true))
	}
	// Pad with non-user members: if they counted, 5% of 1000+n would exceed 60.
	for i := 0; i < 300; i++ {
		g := ad.GUID{0xC1, byte(i >> 8), byte(i)}
		e.f.AddMember(groupDN, g)
	}
	res, err := e.run(t, false)
	if err != nil {
		t.Fatal(err)
	}
	if gr := res.PerGroup[groupCN]; gr.Aborted != ReasonRemovalLimit {
		t.Fatalf("non-user members widened the limit: %+v", gr)
	}
	noWrites(t, e.f)

	// Within the limit: the users are removed, the non-users stay.
	e2 := newEnv(t)
	nested = e2.f.AddGroup("CN=Nested,OU=Groups," + root)
	e2.f.AddMember(groupDN, nested)
	e2.f.AddMember(groupDN, computer)
	e2.user("alice", staffOU, true)
	stale := e2.user("stale", otherOU, true)
	e2.f.AddMember(groupDN, stale)
	res, err = e2.run(t, false)
	if err != nil {
		t.Fatal(err)
	}
	if gr := res.PerGroup[groupCN]; gr.Removed != 1 || gr.Added != 1 || gr.Aborted != "" {
		t.Fatalf("%+v", gr)
	}
	m := e2.members(t)
	if !m[nested] || !m[computer] || m[stale] {
		t.Fatalf("members %v", m)
	}
	if sum := e2.bus.byID(events.EvSyncSummary); len(sum) != 1 || sum[0].Fields["non_user_members"] != "2" {
		t.Fatalf("1600 %+v", sum)
	}
}

func TestSyncAbortsOnEmptyInclude(t *testing.T) {
	e := newEnv(t)
	e.dom.Shadow[0].Include = append(e.dom.Shadow[0].Include, config.OURef{OU: staffOU2})
	e.user("alice", staffOU, true)
	e.user("gone", staffOU2, false) // disabled: the enabled-only search returns 0
	stale := e.user("stale", otherOU, true)
	e.f.AddMember(groupDN, stale)
	res, err := e.run(t, false)
	if err != nil {
		t.Fatal(err)
	}
	noWrites(t, e.f)
	if gr := res.PerGroup[groupCN]; gr.Aborted != ReasonIncludeEmpty || gr.Added != 0 || gr.Removed != 0 {
		t.Fatalf("%+v", gr)
	}
	if ab := e.bus.byID(events.EvSyncAborted); len(ab) != 1 || ab[0].Fields["reason"] != ReasonIncludeEmpty {
		t.Fatalf("1601 %+v", ab)
	}
}

func TestSyncEnabledOnlyDefaultsTrue(t *testing.T) {
	e := newEnv(t)
	e.dom.Shadow[0].EnabledOnly = nil
	e.user("alice", staffOU, true)
	dis := e.user("dis", staffOU, false)
	if _, err := e.run(t, false); err != nil {
		t.Fatal(err)
	}
	if e.members(t)[dis] {
		t.Fatal("disabled user added with enabled_only omitted")
	}
	f := false
	e = newEnv(t)
	e.dom.Shadow[0].EnabledOnly = &f
	e.user("alice", staffOU, true)
	dis = e.user("dis", staffOU, false)
	if _, err := e.run(t, false); err != nil {
		t.Fatal(err)
	}
	if !e.members(t)[dis] {
		t.Fatal("explicit enabled_only: false not honoured")
	}
}
func ptrTrue() *bool { b := true; return &b }

// TestSyncIgnoresRegistryForGroups: a group row in state.db (writable by the
// sync identity) must not redirect writes; the group is found by name.
func TestSyncIgnoresRegistryForGroups(t *testing.T) {
	e := newEnv(t)
	decoy := e.f.AddGroup("CN=Domain Admins,CN=Users," + root)
	e.reg.objs = append(e.reg.objs, state.Object{Kind: KindGroup, Name: groupCN, GUID: decoy})
	alice := e.user("alice", staffOU, true)
	if _, err := e.run(t, false); err != nil {
		t.Fatal(err)
	}
	if !e.members(t)[alice] {
		t.Fatal("alice not added to the configured group")
	}
	if m, _ := e.f.DirectMembers(context.Background(), "CN=Domain Admins,CN=Users,"+root); len(m) != 0 {
		t.Fatalf("decoy group written: %v", m)
	}
}

// TestWouldBeMembersIsReadOnly: the audit's report-only planner computes
// the rule membership with its own reads, uses no registry, writes nothing,
// and covers only rules whose group is in audit.scope.
func TestWouldBeMembersIsReadOnly(t *testing.T) {
	e := newEnv(t)
	e.dom.Audit.Scope = []string{"pso-baseline"}
	alice := e.user("alice", staffOU, true)
	e.user("off", staffOU, false)
	e.user("svc", svcOU, true)
	e.user("elsewhere", otherOU, true)
	e.dom.Shadow = append(e.dom.Shadow, config.Shadow{Group: "PSO-Other", Include: []config.OURef{{OU: otherOU}}})

	users, err := WouldBeMembers(context.Background(), e.d, e.dom)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].GUID != alice {
		t.Fatalf("would-be members %+v, want alice only", users)
	}
	noWrites(t, e.f)

	// An OU that does not resolve fails closed.
	e.dom.Shadow[0].Exclude = []config.OURef{{OU: "OU=Gone," + root}}
	if _, err := WouldBeMembers(context.Background(), e.d, e.dom); err == nil {
		t.Fatal("a vanished exclude OU was ignored")
	}
}

// TestWouldBeMembersOf: the same planner for named groups, whatever
// audit.scope says (plan uses it for the baseline group).
func TestWouldBeMembersOf(t *testing.T) {
	e := newEnv(t)
	e.dom.Audit.Scope = []string{"pso-baseline"}
	e.user("alice", staffOU, true)
	other := e.user("elsewhere", otherOU, true)
	e.dom.Shadow = append(e.dom.Shadow, config.Shadow{Group: "PSO-Other", Include: []config.OURef{{OU: otherOU}}})
	users, err := WouldBeMembersOf(context.Background(), e.d, e.dom, []string{"pso-other"})
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].GUID != other {
		t.Fatalf("would-be members %+v, want elsewhere only", users)
	}
	noWrites(t, e.f)
}

// skipDir reports some user objects as unreadable in the domain-wide read,
// as a directory does for an object whose ACL hides userAccountControl
// (found on a real domain: the hidden Kerberos object aborted every rule).
type skipDir struct {
	*dir
	skipped []ad.Skipped
}

func (s *skipDir) SearchUsersSkipUnreadable(ctx context.Context, base, filter string, enabledOnly bool) ([]ad.User, []ad.Skipped, error) {
	us, err := s.SearchUsers(ctx, base, filter, enabledOnly)
	return us, s.skipped, err
}

func TestSyncSkipsUnreadableUsersInDomainWideRead(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", staffOU, true)
	other := ug(901) // a non-user member (for example a nested group)
	e.f.AddMember(groupDN, other)
	// An unreadable object that is NOT a member of the group.
	sd := &skipDir{dir: e.d, skipped: []ad.Skipped{{DN: "CN=hidden-kerberos,CN=Users,DC=corp,DC=contoso,DC=com", GUID: ug(900), HasGUID: true}}}
	res, err := Run(context.Background(), sd, e.dom, e.reg, e.led, e.bus, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if gr := res.PerGroup[groupCN]; gr.Aborted != "" || gr.Added != 1 {
		t.Fatalf("group result %+v, want the rule to run", gr)
	}
	if len(res.Unreadable) != 1 {
		t.Fatalf("Unreadable = %v", res.Unreadable)
	}
	m := e.members(t)
	if !m[alice] || !m[other] {
		t.Fatalf("members %v: alice must be added and the non-user member left alone", m)
	}
}

// Fail closed: an unreadable user object that IS a member of the shadow
// group aborts the rule instead of being kept as a "non-user".
func TestSyncAbortsWhenAnUnreadableUserIsAMember(t *testing.T) {
	e := newEnv(t)
	e.user("alice", staffOU, true)
	hidden := ug(900)
	e.f.AddMember(groupDN, hidden)
	sd := &skipDir{dir: e.d, skipped: []ad.Skipped{{DN: "CN=hidden,OU=Staff,DC=corp,DC=contoso,DC=com", GUID: hidden, HasGUID: true}}}
	res, _ := Run(context.Background(), sd, e.dom, e.reg, e.led, e.bus, false, false)
	if gr := res.PerGroup[groupCN]; gr.Aborted != ReasonLDAPError {
		t.Fatalf("group result %+v, want ldap_error abort", gr)
	}
	noWrites(t, e.f)
}

func TestSyncAbortsWhenAnUnreadableUserHasNoGUID(t *testing.T) {
	e := newEnv(t)
	e.user("alice", staffOU, true)
	sd := &skipDir{dir: e.d, skipped: []ad.Skipped{{DN: "CN=x,DC=corp,DC=contoso,DC=com"}}}
	res, _ := Run(context.Background(), sd, e.dom, e.reg, e.led, e.bus, false, false)
	if gr := res.PerGroup[groupCN]; gr.Aborted != ReasonLDAPError {
		t.Fatalf("group result %+v, want ldap_error abort", gr)
	}
	noWrites(t, e.f)
}

// TestSyncSummaryPausedField: 1600 carries paused=true|false; a paused run is
// dry and writes nothing.
func TestSyncSummaryPausedField(t *testing.T) {
	e := newEnv(t)
	if _, err := Run(context.Background(), e.d, e.dom, e.reg, e.led, e.bus, true, true); err != nil {
		t.Fatal(err)
	}
	noWrites(t, e.f)
	sum := e.bus.byID(events.EvSyncSummary)
	if len(sum) != 1 || sum[0].Fields["paused"] != "true" || sum[0].Fields["dry_run"] != "true" {
		t.Fatalf("paused 1600: %+v", sum)
	}
	e = newEnv(t)
	if _, err := e.run(t, false); err != nil {
		t.Fatal(err)
	}
	sum = e.bus.byID(events.EvSyncSummary)
	if len(sum) != 1 || sum[0].Fields["paused"] != "false" {
		t.Fatalf("normal 1600: %+v", sum)
	}
}
