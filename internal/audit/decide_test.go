package audit

import (
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

var t0 = time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)

func user(mod func(*ad.User)) ad.User {
	u := ad.User{SAM: "jdoe", Enabled: true, PwdLastSet: FileTime(t0.Add(-90 * 24 * time.Hour))}
	if mod != nil {
		mod(&u)
	}
	return u
}

func flag(status string) *state.Flag {
	return &state.Flag{SAM: "jdoe", FlaggedAt: t0, Status: status}
}

func TestDecideTable(t *testing.T) {
	changed := user(func(u *ad.User) { u.PwdLastSet = FileTime(t0.Add(time.Hour)) })
	unchanged := user(func(u *ad.User) { u.PwdLastSet = FileTime(t0) })
	cases := []struct {
		name     string
		in       Input
		action   Action
		event    int
		sev      int
		reasonIn string
	}{
		{"normal breached", Input{User: user(nil), Breached: true, RunComplete: true}, Flag, 1100, 0, ""},
		{"normal clean", Input{User: user(nil), RunComplete: true}, None, 0, 0, ""},
		{"privileged breached", Input{User: user(nil), Privileged: true, Breached: true}, FlagNoGrace, 1102, 9, ""},
		{"privileged spn", Input{User: user(func(u *ad.User) { u.HasSPN = true }), Privileged: true, Breached: true}, ReportOnly, 1104, 9, ""},
		{"never expires", Input{User: user(func(u *ad.User) { u.PwdNeverExpires = true }), Breached: true}, ReportOnly, 1103, 0, ""},
		{"spn", Input{User: user(func(u *ad.User) { u.HasSPN = true }), Breached: true}, ReportOnly, 1104, 0, ""},
		{"excepted", Input{User: user(nil), Excepted: true, Breached: true}, ReportOnly, 1105, 0, ""},
		{"privileged excepted keeps severity", Input{User: user(nil), Privileged: true, Excepted: true, Breached: true}, ReportOnly, 1105, 9, ""},
		{"flagged unchanged breached", Input{User: unchanged, Breached: true, InRotateGroup: true, RunComplete: true, Flag: flag("flagged")}, None, 0, 0, ""},
		{"flagged changed breached", Input{User: changed, Breached: true, InRotateGroup: true, RunComplete: true, Flag: flag("flagged")}, Repeat, 1106, 0, ""},
		{"flagged changed clean complete", Input{User: changed, InRotateGroup: true, RunComplete: true, Flag: flag("flagged")}, Clear, 1101, 0, ""},
		{"flagged changed clean partial", Input{User: changed, InRotateGroup: true, Flag: flag("flagged")}, None, 0, 0, ""},
		{"own -1 reset within tolerance", Input{User: user(func(u *ad.User) { u.PwdLastSet = FileTime(t0.Add(3 * time.Second)) }), Breached: true, Flag: flag("flagged")}, None, 0, 0, ""},
		{"adopt breached", Input{User: user(nil), InRotateGroup: true, Breached: true, RunComplete: true}, Adopt, 1100, 0, "adopted"},
		{"adopt clean complete", Input{User: user(nil), InRotateGroup: true, RunComplete: true}, Clear, 1101, 0, ""},
		{"adopt clean partial", Input{User: user(nil), InRotateGroup: true}, None, 0, 0, ""},
		{"flagged now disabled", Input{User: user(func(u *ad.User) { u.Enabled = false }), Breached: true, InRotateGroup: true, Flag: flag("flagged")}, Close, 1101, 0, "disabled"},
		{"disabled unflagged", Input{User: user(func(u *ad.User) { u.Enabled = false }), Breached: true}, None, 0, 0, ""},
		{"pwdLastSet 0", Input{User: user(func(u *ad.User) { u.PwdLastSet = 0 }), Breached: true}, Flag, 1100, 0, "no-reset"},
		{"enforce_failed breached", Input{User: unchanged, Breached: true, Flag: flag("enforce_failed")}, EnforceRetry, 1107, 0, ""},
		{"enforce_failed clean complete", Input{User: unchanged, RunComplete: true, Flag: flag("enforce_failed")}, Clear, 1101, 0, ""},
		{"closed flag treated as none", Input{User: user(nil), Breached: true, Flag: flag("closed")}, Flag, 1100, 0, ""},
		{"excepted flagged clean partial", Input{User: unchanged, Excepted: true, InRotateGroup: true, Flag: flag("flagged")}, Clear, 1101, 0, "excepted"},
		{"excepted flagged breached", Input{User: unchanged, Excepted: true, Breached: true, InRotateGroup: true, Flag: flag("flagged")}, Clear, 1101, 0, "excepted"},
		// No unicodePwd: never cleared as clean (fail closed), still reported.
		{"flagged changed no password", Input{User: changed, NoPassword: true, InRotateGroup: true, RunComplete: true, Flag: flag("flagged")}, None, 0, 0, ""},
		{"enforce_failed no password", Input{User: unchanged, NoPassword: true, RunComplete: true, Flag: flag("enforce_failed")}, None, 0, 0, ""},
		{"in group no ledger row no password", Input{User: user(nil), NoPassword: true, InRotateGroup: true, RunComplete: true}, None, 0, 0, ""},
		{"unflagged no password", Input{User: user(nil), NoPassword: true, RunComplete: true}, None, 0, 0, ""},
		{"excepted enforce_failed", Input{User: unchanged, Excepted: true, Breached: true, Flag: flag("enforce_failed")}, Clear, 1101, 0, "excepted"},
		{"excepted adopted", Input{User: user(nil), Excepted: true, Breached: true, InRotateGroup: true}, Clear, 1101, 0, "excepted"},
		{"adopted spn", Input{User: user(func(u *ad.User) { u.HasSPN = true }), Breached: true, InRotateGroup: true}, ReportOnly, 1104, 0, ""},
		{"adopted pne", Input{User: user(func(u *ad.User) { u.PwdNeverExpires = true }), Breached: true, InRotateGroup: true}, ReportOnly, 1103, 0, ""},
		{"flagged later spn keeps flag rules", Input{User: user(func(u *ad.User) { u.HasSPN = true; u.PwdLastSet = FileTime(t0.Add(time.Hour)) }), Breached: true, InRotateGroup: true, Flag: flag("flagged")}, Repeat, 1106, 0, ""},
		{"disabled privileged flagged", Input{User: user(func(u *ad.User) { u.Enabled = false }), Privileged: true, Breached: true, Flag: flag("flagged")}, Close, 1101, 0, "disabled"},
		{"disabled in group no ledger", Input{User: user(func(u *ad.User) { u.Enabled = false }), InRotateGroup: true}, Close, 1101, 0, "disabled"},
		{"adopted privileged breached", Input{User: user(nil), Privileged: true, InRotateGroup: true, Breached: true}, Adopt, 1100, 9, ""},
		{"adminCount counts as privileged", Input{User: user(func(u *ad.User) { u.AdminCount = true }), Breached: true}, FlagNoGrace, 1102, 9, ""},
		{"privileged pwdLastSet 0", Input{User: user(func(u *ad.User) { u.PwdLastSet = 0 }), Privileged: true, Breached: true}, FlagNoGrace, 1102, 9, ""},
		{"enforce_failed clean partial", Input{User: unchanged, Flag: flag("enforce_failed")}, None, 0, 0, ""},
		{"enforce_failed privileged breached", Input{User: unchanged, Privileged: true, Breached: true, Flag: flag("enforce_failed")}, FlagNoGrace, 1102, 9, ""},
		{"exact 5s boundary not changed", Input{User: user(func(u *ad.User) { u.PwdLastSet = FileTime(t0) + 5*10_000_000 }), Breached: true, Flag: flag("flagged")}, None, 0, 0, ""},
		{"5s plus one tick changed", Input{User: user(func(u *ad.User) { u.PwdLastSet = FileTime(t0) + 5*10_000_000 + 1 }), Breached: true, Flag: flag("flagged")}, Repeat, 1106, 0, ""},
		{"zero FlaggedAt not changed", Input{User: unchanged, Breached: true, Flag: &state.Flag{Status: "flagged"}}, None, 0, 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.in.Known = true
			d := Decide(c.in)
			if d.Action != c.action || d.Event != c.event || d.Severity != c.sev {
				t.Fatalf("got %+v, want action=%d event=%d sev=%d", d, c.action, c.event, c.sev)
			}
			if c.reasonIn != "" && !strings.Contains(d.Reason, c.reasonIn) {
				t.Fatalf("reason %q lacks %q", d.Reason, c.reasonIn)
			}
		})
	}
}

func TestFileTime(t *testing.T) {
	if got := FileTime(time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)); got != 116444736000000000 {
		t.Fatalf("epoch: %d", got)
	}
}

func TestDecideUnknownUserIsNone(t *testing.T) {
	for _, in := range []Input{
		{Flag: flag("flagged"), InRotateGroup: true, RunComplete: true},
		{InRotateGroup: true, RunComplete: true},
		{Breached: true, Privileged: true},
		{Excepted: true, InRotateGroup: true},
	} {
		if d := Decide(in); d.Action != None {
			t.Fatalf("%+v: got %+v", in, d)
		}
	}
}

func TestDecideNoReset(t *testing.T) {
	u := user(func(u *ad.User) { u.PwdLastSet = 0 })
	if d := Decide(Input{Known: true, User: u, Breached: true}); !d.NoReset || d.Action != Flag {
		t.Fatalf("flag: %+v", d)
	}
	if d := Decide(Input{Known: true, User: u, Breached: true, Flag: flag("enforce_failed")}); !d.NoReset || d.Action != EnforceRetry {
		t.Fatalf("retry: %+v", d)
	}
}

func TestPasswordExpired(t *testing.T) {
	now := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	cases := []struct {
		u    ad.User
		want bool
	}{
		{ad.User{PwdExpiry: FileTime(now)}, true}, // <= now
		{ad.User{PwdExpiry: FileTime(now.Add(-time.Hour))}, true},
		{ad.User{PwdExpiry: FileTime(now.Add(time.Second))}, false},
		{ad.User{PwdExpiry: 0}, false},                  // never expires
		{ad.User{PwdExpiry: 0x7FFFFFFFFFFFFFFF}, false}, // never expires
		{ad.User{PwdExpiryUnknown: true}, true},         // unreadable: stricter
	}
	for i, c := range cases {
		if got := PasswordExpired(c.u, now); got != c.want {
			t.Errorf("case %d: got %v", i, got)
		}
	}
	d := Decide(Input{Known: true, User: ad.User{Enabled: true, PwdLastSet: 5}, Breached: true, PwdExpired: true})
	if d.Action != Flag || !d.NoReset || reasonCode(d) != "already_expired" {
		t.Fatalf("expired: %+v", d)
	}
}
