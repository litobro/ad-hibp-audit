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
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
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
