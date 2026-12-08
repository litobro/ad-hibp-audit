package plan

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
)

func daysAgo(n int) int64 {
	return time.Now().Add(-time.Duration(n)*24*time.Hour).UnixNano()/100 + 116444736000000000
}

func hasWarning(ws []string, sub string) bool {
	for _, w := range ws {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

// TestBaselineMassExpiryWarning: with baseline.max_age set, plan counts the
// in-scope users the sync would add to the baseline group whose password is
// older than max_age. pwdLastSet 0 (must change already), never-expiring
// passwords, users outside the rules and current members are not counted.
// It is a warning only.
func TestBaselineMassExpiryWarning(t *testing.T) {
	e := newEnv(t)
	e.cfg.Domains[0].Policies.Baseline.MaxAge = config.Duration(180 * 24 * time.Hour)
	set := func(n byte, sam, dn string, pls int64, never bool) {
		e.ad.AddUser(ad.User{GUID: userGUID(n), SAM: sam, DN: "CN=" + sam + "," + dn, Enabled: true, PwdLastSet: pls, PwdNeverExpires: never})
	}
	set(1, "alice", staffOU, daysAgo(400), false)                          // counted
	set(2, "bob", "OU=Sales,"+staffOU, daysAgo(10), false)                 // recent
	set(3, "svc-app", "OU=Service Accounts,"+staffOU, daysAgo(400), false) // excluded OU
	set(4, "carol", staffOU, 0, false)                                     // must change already
	set(5, "dave", staffOU, daysAgo(400), true)                            // never expires
	set(6, "erin", "OU=Sales,"+staffOU, daysAgo(181), false)               // counted
	set(7, "frank", staffOU, daysAgo(500), false)                          // already a member
	e.ad.AddGroupNamed("PSO-Baseline", usersCN)
	e.ad.AddMember("CN=PSO-Baseline,"+usersCN, userGUID(7))
	e.ad.AddPSO("PSO-Baseline", psoSettings(e.cfg.Domains[0].Policies.Baseline), "CN=PSO-Baseline,"+usersCN)

	p := e.build(t)
	if !hasWarning(p.ExpiryWarnings, "2 passwords will expire at once when the sync first writes the baseline group") {
		t.Fatalf("expiry warnings %q", p.ExpiryWarnings)
	}
	var out strings.Builder
	p.Render(&out)
	if !strings.Contains(out.String(), "2 passwords will expire at once when the sync first writes the baseline group") {
		t.Fatalf("not rendered:\n%s", out.String())
	}
	// The count is not part of what apply compares: it changes as
	// passwords age, and a warning never blocks apply.
	e.ad.AddUser(ad.User{GUID: userGUID(2), SAM: "bob", DN: "CN=bob,OU=Sales," + staffOU, Enabled: true, PwdLastSet: daysAgo(300)})
	if err := e.apply(t, p); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(e.ad.AdminCalls) == 0 {
		t.Fatal("apply did nothing")
	}

	// max_age 0: no count.
	e2 := newEnv(t)
	e2.ad.AddUser(ad.User{GUID: userGUID(1), SAM: "alice", DN: "CN=alice," + staffOU, Enabled: true, PwdLastSet: daysAgo(4000)})
	if p := e2.build(t); len(p.ExpiryWarnings) != 0 {
		t.Fatalf("warnings with max_age 0: %q", p.ExpiryWarnings)
	}
}

// TestRotateMassExpiryWarning: an adopted rotate PSO whose max age drops to
// grace_days expires current members older than that at once.
func TestRotateMassExpiryWarning(t *testing.T) {
	for _, tc := range []struct {
		name string
		cur  time.Duration
		want bool
	}{{"lowered from never", 0, true}, {"lowered from 60d", 60 * 24 * time.Hour, true}, {"unchanged", 14 * 24 * time.Hour, false}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			grp := "CN=PSO-Rotate," + usersCN
			e.ad.AddGroupNamed("PSO-Rotate", usersCN)
			e.ad.AddUser(ad.User{GUID: userGUID(1), SAM: "alice", DN: "CN=alice," + staffOU, Enabled: true, PwdLastSet: daysAgo(30)})
			e.ad.AddUser(ad.User{GUID: userGUID(2), SAM: "bob", DN: "CN=bob,OU=Sales," + staffOU, Enabled: true, PwdLastSet: daysAgo(3)})
			e.ad.AddUser(ad.User{GUID: userGUID(4), SAM: "carol", DN: "CN=carol," + staffOU, Enabled: true})
			for _, n := range []byte{1, 2, 4} {
				e.ad.AddMember(grp, userGUID(n))
			}
			_, rot := e.cfg.Domains[0].ResolvedPolicies()
			s := psoSettings(rot)
			s.MaxAge = tc.cur
			e.ad.AddPSO("PSO-Rotate", s, grp)
			p := e.build(t)
			got := hasWarning(p.ExpiryWarnings, "1 passwords of current members of PSO-Rotate will expire at once")
			if got != tc.want {
				t.Fatalf("warning %t, want %t: %q", got, tc.want, p.ExpiryWarnings)
			}
		})
	}
}

// TestRotateExpiryWarningSeparatesAlreadyExpired: when the max age is
// lowered from one limit to another, passwords already past the current
// limit have expired before apply; only those between the two limits expire
// because of it. The warning counts those, and names the others apart.
func TestRotateExpiryWarningSeparatesAlreadyExpired(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ages    []int
		want    string
		already string
	}{
		{"some newly", []int{30, 17, 3}, "1 passwords of current members of PSO-Rotate will expire at once", "1 more had already expired under the current maximum age (20d)"},
		{"none newly", []int{30, 40, 3}, "", ""},
		{"none already", []int{17, 3}, "1 passwords of current members of PSO-Rotate will expire at once", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			grp := "CN=PSO-Rotate," + usersCN
			e.ad.AddGroupNamed("PSO-Rotate", usersCN)
			for i, age := range tc.ages {
				n := byte(i + 1)
				e.ad.AddUser(ad.User{GUID: userGUID(n), SAM: fmt.Sprintf("u%d", n), DN: fmt.Sprintf("CN=u%d,%s", n, staffOU), Enabled: true, PwdLastSet: daysAgo(age)})
				e.ad.AddMember(grp, userGUID(n))
			}
			_, rot := e.cfg.Domains[0].ResolvedPolicies()
			s := psoSettings(rot)
			s.MaxAge = 20 * 24 * time.Hour
			e.ad.AddPSO("PSO-Rotate", s, grp)
			p := e.build(t)
			if tc.want == "" {
				if hasWarning(p.ExpiryWarnings, "PSO-Rotate") {
					t.Fatalf("no password newly expires, but: %q", p.ExpiryWarnings)
				}
				return
			}
			if tc.already == "" {
				if !hasWarning(p.ExpiryWarnings, tc.want) || hasWarning(p.ExpiryWarnings, "already expired") {
					t.Fatalf("want %q without an already-expired count in %q", tc.want, p.ExpiryWarnings)
				}
				return
			}
			if !hasWarning(p.ExpiryWarnings, tc.want) || !hasWarning(p.ExpiryWarnings, tc.already) {
				t.Fatalf("want %q and %q in %q", tc.want, tc.already, p.ExpiryWarnings)
			}
		})
	}
}

// failInChain fails the in-chain member read the expiry count makes.
type failInChain struct{ *ad.FakeAdmin }

func (failInChain) InChainUsers(context.Context, string) ([]ad.User, error) {
	return nil, context.DeadlineExceeded
}

// TestMassExpiryCountFailureIsAWarning: a failed read is reported, not fatal.
func TestMassExpiryCountFailureIsAWarning(t *testing.T) {
	e := newEnv(t)
	e.cfg.Domains[0].Policies.Baseline.MaxAge = config.Duration(180 * 24 * time.Hour)
	e.ad.AddGroupNamed("PSO-Rotate", usersCN)
	p, err := Build(context.Background(), e.cfg, e.hash, failInChain{e.ad}, e.reg, e.host)
	if err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	if !hasWarning(p.ExpiryWarnings, "could not count") {
		t.Fatalf("%q", p.ExpiryWarnings)
	}
}
