package events

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func mk(t *testing.T, id int, f map[string]string) Event {
	t.Helper()
	e, err := New(id, f)
	if err != nil {
		t.Fatal(err)
	}
	e.Time = time.Date(2026, 12, 4, 1, 2, 3, 4000000, time.UTC)
	return e
}

func TestCEFEscaping(t *testing.T) {
	e := mk(t, EvAdminAction, map[string]string{"user": `a\b`, "action": "x=y", "outcome": "l1\nl2"})
	got := CEF(e, "1|2")
	if !strings.HasPrefix(got, `CEF:0|ad-hibp-audit|adhibp|1\|2|1900|Admin action|3|`) {
		t.Errorf("header: %s", got)
	}
	for _, w := range []string{`duser=a\\b`, `act=x\=y`, `outcome=l1\nl2`} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in %s", w, got)
		}
	}
	if strings.Contains(got, "\n") {
		t.Error("raw newline")
	}
}

func TestCEF1100(t *testing.T) {
	e := mk(t, EvFlagged, map[string]string{"user": "alice", "domain": "CORP", "objectGUID": "g", "pwdLastSet_original": "133", "run_id": "r1", "extra": "z"})
	want := `CEF:0|ad-hibp-audit|adhibp|2.0|1100|Account flagged|5|rt=1796346123004 duser=alice dntdom=CORP cs1=g cs1Label=objectGUID cs2=r1 cs2Label=runId cs3=133 cs3Label=pwdLastSetOriginal msg=extra\=z`
	if got := CEF(e, "2.0"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestFrame5424OctetCount(t *testing.T) {
	e := mk(t, EvPrivilegedFlag, nil) // sev 9 -> crit(2); auth(4) -> PRI 34
	got := string(Frame5424(e, "dc 1", "adhibp", []byte("hi")))
	msg := `<34>1 2026-12-04T01:02:03.004000Z dc1 adhibp - 1102 - hi`
	if want := "56 " + msg; len(msg) != 56 || got != want {
		t.Errorf("got %q want %q (len %d)", got, want, len(msg))
	}
	if !bytes.Equal(Message5424(e, "dc1", "adhibp", []byte("hi")), []byte(msg)) {
		t.Error("unframed differs")
	}
}

func TestSyslogSeverity(t *testing.T) {
	for in, want := range map[int]int{9: 2, 8: 2, 7: 3, 6: 4, 5: 4, 4: 6, 1: 6, 0: 7} {
		if SyslogSeverity(in) != want {
			t.Errorf("%d", in)
		}
	}
}

func TestSeverityTable(t *testing.T) {
	want := map[int]int{1000: 1, 1001: 1, 1100: 5, 1101: 1, 1102: 9, 1103: 5, 1104: 5, 1105: 5, 1106: 6, 1107: 7,
		1200: 8, 1300: 6, 1301: 6, 1302: 6, 1303: 7, 1304: 6, 1305: 7, 1310: 8, 1400: 7, 1401: 1, 1402: 6, 1600: 1, 1601: 7, 1700: 0, 1800: 5, 1801: 7, 1802: 7, 1803: 7, 1900: 3, 1910: 5, 1920: 5, 1921: 3, 1922: 7, 1930: 3, 1931: 7}
	if len(want) != len(table) {
		t.Errorf("table has %d ids, want %d", len(table), len(want))
	}
	for id, sev := range want {
		e, err := New(id, nil)
		if err != nil || e.Severity != sev || e.Name == "" {
			t.Errorf("%d: %+v %v", id, e, err)
		}
	}
	if _, err := New(9999, nil); err == nil {
		t.Error("unknown id accepted")
	}
}

func TestNamesHashedStable(t *testing.T) {
	e := mk(t, EvCleared, map[string]string{"user": "Alice"})
	k := []byte("k")
	a, b := ApplyNames(e, "hashed", k), ApplyNames(mk(t, EvCleared, map[string]string{"user": "ALICE"}), "hashed", k)
	if a.Account != b.Account || len(a.Account) != 16 || a.Account == "alice" {
		t.Errorf("%q %q", a.Account, b.Account)
	}
	if ApplyNames(e, "hashed", []byte("other")).Account == a.Account {
		t.Error("key ignored")
	}
	if ApplyNames(e, "plain", k).Account != "Alice" || ApplyNames(e, "none", k).Account != "" {
		t.Error("plain/none")
	}
	if ApplyNames(e, "hashed", nil).Account != "" || ApplyNames(e, "bogus", k).Account != "" {
		t.Error("fail-closed")
	}
	if e.Account != "Alice" {
		t.Error("input mutated")
	}
	e.Fields["user"] = "Alice"
	if got := ApplyNames(e, "hashed", k).Fields["user"]; got != a.Account {
		t.Errorf("user field %q", got)
	}
	if _, ok := ApplyNames(e, "none", k).Fields["user"]; ok {
		t.Error("user field kept")
	}
}

func TestNewRejectsHashMaterial(t *testing.T) {
	h := "8846F7EAEE8FB117AD06BDD830B7586C"
	for _, f := range []map[string]string{{"detail": h}, {"detail": "x " + strings.ToLower(h) + " y"}, {h: "v"}} {
		if _, err := New(EvFlagged, f); err == nil {
			t.Errorf("accepted %v", f)
		}
	}
	if _, err := New(EvFlagged, map[string]string{"objectGUID": h}); err != nil {
		t.Errorf("allow-listed GUID rejected: %v", err)
	}
	if _, err := New(EvFlagged, map[string]string{"detail": "8846F7EA-EE8F-B117-AD06-BDD830B7586C"}); err != nil {
		t.Errorf("dashed GUID rejected: %v", err)
	}
}

// The account name comes from the directory and is never hash material:
// a name with a long hex run (a service account named after a GUID) must
// not lose its events.
func TestNewAllowsHexAccountName(t *testing.T) {
	name := "svc-" + strings.Repeat("0123456789abcdef", 2)
	e, err := New(EvFlagged, map[string]string{"user": name})
	if err != nil {
		t.Fatalf("account name rejected: %v", err)
	}
	if e.Account != name {
		t.Fatalf("Account = %q", e.Account)
	}
}

func TestMessage5424MicrosecondTimestamp(t *testing.T) {
	e := mk(t, EvHeartbeat, nil)
	e.Time = time.Date(2026, 12, 4, 1, 2, 3, 123456789, time.UTC)
	if m := string(Message5424(e, "h", "a", nil)); !strings.Contains(m, " 2026-12-04T01:02:03.123456Z ") {
		t.Errorf("timestamp: %s", m)
	}
}

func TestApplyNamesLeavesNoIdentifiers(t *testing.T) {
	const guid, dn = "5f3a9c1e-1111-2222-3333-444455556666", "CN=Alice Smith,OU=Staff,DC=corp,DC=contoso,DC=com"
	for _, mode := range []string{"hashed", "none"} {
		e := mk(t, EvFlagged, map[string]string{"user": "alice.smith", "objectGUID": guid, "dn": dn,
			"upn": "alice.smith@corp.contoso.com", "sam": "asmith", "sAMAccountName": "asmith",
			"msg": "alice.smith flagged", "note": "Alice Smith", "detail": "stale", "caller": "CORP\\admin.bob",
			"run_id": "r1", "pwdLastSet_original": "133", "extra": "alice"})
		o := ApplyNames(e, mode, []byte("k"))
		out := CEF(o, "1") + string(JSON(o))
		for _, bad := range []string{"alice", "Alice", "smith", "asmith", guid, "5f3a9c1e", "CN=", "contoso", "bob", "admin"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s: %q survives in %s", mode, bad, out)
			}
		}
		for _, keep := range []string{"r1", "133", `"detail":"stale"`} {
			if !strings.Contains(out, keep) {
				t.Errorf("%s: lost %q", mode, keep)
			}
		}
		if mode == "hashed" && (len(o.Fields["objectGUID"]) != 16 || len(o.Fields["caller"]) != 16) {
			t.Errorf("guid/caller not hashed: %v", o.Fields)
		}
		if mode == "none" && (o.Fields["objectGUID"] != "" || o.Fields["caller"] != "") {
			t.Errorf("guid/caller kept: %v", o.Fields)
		}
	}
}

func TestJSON(t *testing.T) {
	e := mk(t, EvRepeatOffence, map[string]string{"user": "a", "offences": "2"})
	var m map[string]any
	if err := json.Unmarshal(JSON(e), &m); err != nil || m["id"] != float64(1106) || m["account"] != "a" || m["time"] != "2026-12-04T01:02:03.004Z" {
		t.Errorf("%v %v", m, err)
	}
}

func TestSyncNumericFieldsSurviveNameHiding(t *testing.T) {
	e, err := New(EvSyncSummary, map[string]string{"non_user_members": "3", "rule": "0", "added": "1"})
	if err != nil {
		t.Fatal(err)
	}
	got := ApplyNames(e, "none", nil)
	if got.Fields["non_user_members"] != "3" || got.Fields["rule"] != "0" {
		t.Fatalf("fields = %v", got.Fields)
	}
}

func TestAlertRelayEventName(t *testing.T) {
	e, err := New(EvAlertsDropped, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.Name != "Audit alert relay behind; remaining alerts follow" {
		t.Fatalf("name = %q", e.Name)
	}
}

// config_sha256 and sha256 carry the SHA-256 of a config or exe file, never
// anything derived from a password; every other field still refuses hex runs.
func TestShaFieldsAllowed(t *testing.T) {
	sum := strings.Repeat("0123456789abcdef", 4)
	for _, k := range []string{"config_sha256", "sha256"} {
		if _, err := New(EvAdminAction, map[string]string{k: sum}); err != nil {
			t.Errorf("%s rejected: %v", k, err)
		}
	}
	for _, k := range []string{"detail", "reason", "config_version", "caller", "sha1"} {
		if _, err := New(EvAdminAction, map[string]string{k: sum}); err == nil {
			t.Errorf("%s accepted a hex run", k)
		}
	}
}

func TestAuditTrailFieldsSurviveNameHiding(t *testing.T) {
	f := map[string]string{
		"sha256":         strings.Repeat("ab", 32),
		"config_sha256":  strings.Repeat("cd", 32),
		"version":        "v2.0.0",
		"config_version": "7",
		"from_version":   "6",
	}
	e := mk(t, EvAdminAction, f)
	for _, mode := range []string{"hashed", "none"} {
		got := ApplyNames(e, mode, []byte("k"))
		for k, v := range f {
			if got.Fields[k] != v {
				t.Errorf("%s: %s = %q, want %q", mode, k, got.Fields[k], v)
			}
		}
	}
}

// Drift events name managed objects; their values may not (a DN in
// applies_to, a SID, an account): expected and found survive only in plain
// mode, change (code and number values only) survives every mode.
func TestDriftEventsSurviveNameHiding(t *testing.T) {
	f := map[string]string{"object": "PSO-Baseline", "attribute": "min_length", "expected": "15", "found": "12",
		"change": "15 → 12", "version": "7", "kind": "pso"}
	if got := ApplyNames(mk(t, EvDriftDetected, f), "plain", nil); got.Fields["expected"] != "15" || got.Fields["found"] != "12" {
		t.Errorf("plain: %v", got.Fields)
	}
	for _, mode := range []string{"hashed", "none"} {
		got := ApplyNames(mk(t, EvDriftDetected, f), mode, []byte("k"))
		for _, k := range []string{"object", "attribute", "change", "version", "kind"} {
			if got.Fields[k] != f[k] {
				t.Errorf("%s: 1400 field %s = %q", mode, k, got.Fields[k])
			}
		}
		if _, ok := got.Fields["expected"]; ok {
			t.Errorf("%s: expected kept", mode)
		}
		if _, ok := got.Fields["found"]; ok {
			t.Errorf("%s: found kept", mode)
		}
		c := ApplyNames(mk(t, EvDriftCleared, map[string]string{"object": "o", "attribute": "a", "kind": "group"}), mode, []byte("k"))
		if c.Fields["object"] != "o" || c.Fields["attribute"] != "a" || c.Fields["kind"] != "group" {
			t.Errorf("%s: 1401 %v", mode, c.Fields)
		}
		x := ApplyNames(mk(t, EvDriftFailed, map[string]string{"detail": "not_readable", "rows": "gmsa adhibp-sync$ state"}), mode, []byte("k"))
		if x.Fields["detail"] != "not_readable" || x.Fields["rows"] != "gmsa adhibp-sync$ state" {
			t.Errorf("%s: 1402 %v", mode, x.Fields)
		}
	}
}

func TestEventsPauseFieldsSurviveHashedNames(t *testing.T) {
	e := mk(t, EvPaused, map[string]string{"until": "2026-12-05T00:00:00Z", "since": "2026-12-04T20:00:00Z", "via": "ui", "caller": `CORP\admin`, "reason": "patching"})
	out := ApplyNames(e, "hashed", []byte("k"))
	for _, k := range []string{"until", "since", "via", "reason"} {
		if out.Fields[k] != e.Fields[k] {
			t.Errorf("%s = %q", k, out.Fields[k])
		}
	}
	if c := out.Fields["caller"]; len(c) != 16 || strings.Contains(c, "admin") {
		t.Errorf("caller = %q", c)
	}
	if _, err := New(EvResumed, nil); err != nil {
		t.Error(err)
	}
	if _, err := New(EvStillPaused, nil); err != nil {
		t.Error(err)
	}
}

func TestStagedEventsKeepSafeFields(t *testing.T) {
	for _, id := range []int{EvStagedApplied, EvStagedNotApplied, EvWeakenStaged} {
		e := mk(t, id, map[string]string{"id": "s20270101T000000-abcd", "pso": "PSO-Baseline", "before": "12", "after": "15",
			"weaken": "false", "settings": "min_length", "due": "2027-01-01T00:00:00Z", "detail": "late", "dn": "CN=x"})
		out := ApplyNames(e, "none", nil)
		for _, k := range []string{"id", "pso", "before", "after", "weaken", "settings", "due", "detail"} {
			if out.Fields[k] != e.Fields[k] {
				t.Errorf("%d: field %s dropped", id, k)
			}
		}
		if _, ok := out.Fields["dn"]; ok {
			t.Errorf("%d: dn kept", id)
		}
	}
}
