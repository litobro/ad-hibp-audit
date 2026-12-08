package service

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/audit"
	"github.com/litobro/ad-hibp-audit/internal/events"
)

func putOverride(t *testing.T, e *auditEnv, o Override) {
	t.Helper()
	if err := WriteOverride(e.svc.Paths.Override(), o); err != nil {
		t.Fatal(err)
	}
}

func goodOverride() Override {
	return Override{Reason: "month-end recheck", Caller: `CORP\admin1`, Created: at(11, 58), Expires: at(12, 40), Nonce: "0123456789abcdef"}
}

func TestAuditHonoursOverrideOnce(t *testing.T) {
	e := newAuditEnv(t)
	e.now = at(12, 0) // the window is 01:00-05:00
	putOverride(t, e, goodOverride())
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatalf("override run: %v", err)
	}
	if len(e.kinds) != 1 || e.kinds[0] != audit.Nightly {
		t.Fatalf("kinds %v, want one nightly", e.kinds)
	}
	if !e.deps[0].Window.Contains(e.now) {
		t.Fatal("the run's own window excludes now: audit.Run would stop at once")
	}
	if _, err := os.Stat(e.svc.Paths.Override()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("override not consumed: %v", err)
	}
	ev := e.bus.byID(events.EvAdminAction)
	if len(ev) != 1 || ev[0].Fields["action"] != "outside_window" || ev[0].Fields["caller"] != `CORP\admin1` || ev[0].Fields["reason"] != "month-end recheck" {
		t.Fatalf("1900: %+v", ev)
	}
	// Once: the next start finds nothing and is refused.
	if err := e.svc.RunOnce(context.Background()); !errors.Is(err, ErrOutsideWindow) {
		t.Fatalf("second run: %v", err)
	}
	if len(e.kinds) != 1 {
		t.Fatal("override honoured twice")
	}
}

func TestAuditIgnoresExpiredAndInvalidOverrides(t *testing.T) {
	long := goodOverride()
	long.Expires = long.Created.Add(2 * time.Hour)
	future := goodOverride()
	future.Created, future.Expires = at(12, 10), at(12, 50)
	expired := goodOverride()
	expired.Created, expired.Expires = at(10, 0), at(10, 30)
	noReason := goodOverride()
	noReason.Reason = ""
	noCaller := goodOverride()
	noCaller.Caller = ""
	backwards := goodOverride()
	backwards.Expires = backwards.Created.Add(-time.Minute)
	for name, o := range map[string]Override{
		"expired": expired, "lives over an hour": long, "created in the future": future,
		"no reason": noReason, "no caller": noCaller, "expires before created": backwards,
	} {
		e := newAuditEnv(t)
		e.now = at(12, 0)
		putOverride(t, e, o)
		if err := e.svc.RunOnce(context.Background()); !errors.Is(err, ErrOutsideWindow) {
			t.Errorf("%s: err %v", name, err)
		}
		if len(e.kinds) != 0 {
			t.Errorf("%s: ran", name)
		}
		if _, err := os.Stat(e.svc.Paths.Override()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: file left behind", name)
		}
	}
	good, _ := json.Marshal(goodOverride())
	for name, raw := range map[string]string{
		"garbage":       "not json",
		"unknown field": strings.Replace(string(good), `"nonce"`, `"extra":1,"nonce"`, 1),
		"trailing data": string(good) + `{"x":1}`,
		"oversized":     `{"reason":"` + strings.Repeat("a", 8192) + `"}`,
		"empty":         "",
	} {
		e := newAuditEnv(t)
		e.now = at(12, 0)
		if err := os.WriteFile(e.svc.Paths.Override(), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.RunOnce(context.Background()); !errors.Is(err, ErrOutsideWindow) || len(e.kinds) != 0 {
			t.Errorf("%s: err %v kinds %v", name, err, e.kinds)
		}
		if _, err := os.Stat(e.svc.Paths.Override()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: file left behind", name)
		}
	}
}

func TestOverrideInWindowIsDeletedNotUsed(t *testing.T) {
	e := newAuditEnv(t)
	e.now = at(2, 0)
	o := goodOverride()
	o.Created, o.Expires = at(1, 55), at(2, 30)
	putOverride(t, e, o)
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.svc.Paths.Override()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale override left to fire tomorrow")
	}
	if len(e.bus.byID(events.EvAdminAction)) != 0 {
		t.Fatal("an override was reported although the window was open")
	}
}
