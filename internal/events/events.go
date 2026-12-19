// Package events defines the adhibp event model and its CEF, JSON and
// RFC 5424 formatters. Event IDs, names and severities follow design spec
// section 8, plus 1103-1107 from section 6.4.
package events

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Event IDs.
const (
	EvJobStart        = 1000
	EvJobEnd          = 1001
	EvFlagged         = 1100
	EvCleared         = 1101
	EvPrivilegedFlag  = 1102
	EvReportNoExpire  = 1103
	EvReportSPN       = 1104
	EvReportException = 1105
	EvRepeatOffence   = 1106
	EvEnforceFailed   = 1107
	EvCircuitBreaker  = 1200
	EvStoreInvalid    = 1300
	EvDownloadFailed  = 1301
	EvRunMissedWindow = 1302
	EvPrivLookupFail  = 1303
	EvPipeUnavailable = 1304
	EvAlertsDropped   = 1305
	EvStopTimeout     = 1310
	// Drift (design R2 6.2): a new difference from the last applied
	// version, one that disappeared, a check that failed.
	EvDriftDetected = 1400
	EvDriftCleared  = 1401
	EvDriftFailed   = 1402
	EvSyncSummary   = 1600
	EvSyncAborted   = 1601
	EvHeartbeat     = 1700
	// Staged PSO changes (design R4 10): applied (severity 7 when it
	// weakens; the service sets it), not applied (drifted, paused,
	// write_failed or late), a weakening change staged, and adhibp-pso
	// not started by the sync for a due change.
	EvStagedApplied    = 1800
	EvStagedNotApplied = 1801
	EvWeakenStaged     = 1802
	EvPSONotStarted    = 1803
	EvAdminAction      = 1900
	EvEnforceMode      = 1910
	// Pause (design R3): an operator pause of the nightly pipeline, its
	// end (manual resume or expiry) and a pause still in force at a run.
	EvPaused      = 1920
	EvResumed     = 1921
	EvStillPaused = 1922
	// EvUpgraded and EvUpgradeRolledBack record `adhibp upgrade`.
	EvUpgraded          = 1930
	EvUpgradeRolledBack = 1931
)

type def struct {
	name string
	sev  int
}

var table = map[int]def{
	EvJobStart:          {"Job start", 1},
	EvJobEnd:            {"Job end", 1},
	EvFlagged:           {"Account flagged", 5},
	EvCleared:           {"Account cleared", 1},
	EvPrivilegedFlag:    {"Privileged account flagged", 9},
	EvReportNoExpire:    {"Breached, password never expires (report only)", 5},
	EvReportSPN:         {"Breached, has SPN (report only)", 5},
	EvReportException:   {"Breached, covered by exception (report only)", 5},
	EvRepeatOffence:     {"Repeat offence", 6},
	EvEnforceFailed:     {"Enforcement write failed", 7},
	EvCircuitBreaker:    {"Circuit breaker tripped", 8},
	EvStoreInvalid:      {"Store invalid or stale", 6},
	EvDownloadFailed:    {"Hash download failed", 6},
	EvRunMissedWindow:   {"Run missed its window", 6},
	EvPrivLookupFail:    {"Privileged lookup failed, enforcement suppressed", 7},
	EvPipeUnavailable:   {"Status pipe unavailable", 6},
	EvAlertsDropped:     {"Audit alert relay behind; remaining alerts follow", 7},
	EvStopTimeout:       {"Service stop timed out", 8},
	EvDriftDetected:     {"Drift detected", 7},
	EvDriftCleared:      {"Drift cleared", 1},
	EvDriftFailed:       {"Drift check failed", 6},
	EvSyncSummary:       {"Sync summary", 1},
	EvSyncAborted:       {"Sync aborted by safety limit", 7},
	EvHeartbeat:         {"Heartbeat", 0},
	EvStagedApplied:     {"Staged PSO change applied", 5},
	EvStagedNotApplied:  {"Staged PSO change not applied", 7},
	EvWeakenStaged:      {"Weakening PSO change staged", 7},
	EvPSONotStarted:     {"Staged PSO change service not started", 7},
	EvAdminAction:       {"Admin action", 3},
	EvEnforceMode:       {"Enforcement mode changed", 5},
	EvPaused:            {"Paused", 5},
	EvResumed:           {"Resumed", 3},
	EvStillPaused:       {"Still paused", 7},
	EvUpgraded:          {"Upgraded", 3},
	EvUpgradeRolledBack: {"Upgrade rolled back", 7},
}

// Event is one audit record. Account is the canonical user name; New moves a
// "user" field into it. Fields never hold hash material.
type Event struct {
	ID       int
	Time     time.Time
	Severity int
	Name     string
	Fields   map[string]string
	Account  string
}

// hexRun matches 32 or more consecutive hex characters (an NT hash is 32).
var hexRun = regexp.MustCompile(`[0-9a-fA-F]{32,}`)

// hexAllowed are the fields allowed to carry 32 or more hex characters:
// objectGUID holds an undashed GUID, user holds the account name as the
// directory returns it (a service account may be named after a GUID), and
// config_sha256 and sha256 hold the SHA-256 of a config or exe file. None is
// ever derived from a password hash.
var hexAllowed = map[string]bool{"objectGUID": true, "user": true, "config_sha256": true, "sha256": true}

// New builds an event with the name and severity from the table and the
// current UTC time. It returns an error (it does not panic) for an unknown
// ID or if any field key or value looks like hash material: 32 or more
// consecutive hex characters, except in the hexAllowed fields.
func New(id int, fields map[string]string) (Event, error) {
	d, ok := table[id]
	if !ok {
		return Event{}, fmt.Errorf("events: unknown event id %d", id)
	}
	e := Event{ID: id, Time: time.Now().UTC(), Severity: d.sev, Name: d.name, Fields: map[string]string{}}
	for k, v := range fields {
		if hexRun.MatchString(k) || (!hexAllowed[k] && hexRun.MatchString(v)) {
			return Event{}, fmt.Errorf("events: field %q looks like hash material", k)
		}
		if k == "user" {
			e.Account = v
			continue
		}
		e.Fields[k] = v
	}
	return e, nil
}

// ApplyNames returns a copy of e with the account name treated per mode:
// "plain" leaves it, "hashed" replaces Account (and any "user" field) with
// the first 16 hex chars of HMAC-SHA256(key, lowercase name), "none" removes
// it. In both non-plain modes objectGUID and caller get the same treatment,
// and only the safeFields allowlist survives (dn, upn, sam, msg and unknown
// fields are dropped; detail is kept because it carries short codes only).
// Unknown modes and a hashed request with an empty key fail closed to "none".
func ApplyNames(e Event, mode string, key []byte) Event {
	if mode == "plain" {
		out := e
		out.Fields = make(map[string]string, len(e.Fields))
		for k, v := range e.Fields {
			out.Fields[k] = v
		}
		return out
	}
	if mode == "hashed" && len(key) == 0 {
		mode = "none"
	}
	conv := func(string) string { return "" }
	if mode == "hashed" {
		conv = func(s string) string {
			if s == "" {
				return ""
			}
			m := hmac.New(sha256.New, key)
			m.Write([]byte(strings.ToLower(s)))
			return hex.EncodeToString(m.Sum(nil))[:16]
		}
	}
	out := e
	out.Account = conv(e.Account)
	out.Fields = map[string]string{}
	for k, v := range e.Fields {
		switch {
		case k == "user" || k == "objectGUID" || k == "caller":
			if c := conv(v); c != "" {
				out.Fields[k] = c
			}
		case safeFields[k]:
			out.Fields[k] = v
		}
		// everything else (dn, upn, sam, msg, unknown) is dropped
	}
	return out
}

// safeFields are kept verbatim when names are hashed or removed. Any field
// not listed here, nor hashed above, is dropped in those modes.
var safeFields = map[string]bool{
	"run_id": true, "expires_at": true, "store_version": true, "pwdLastSet_original": true,
	"reason": true, "counts": true, "job": true, "mode": true, "adopted": true, "offences": true,
	"limit": true, "new_flags": true, "held": true, "added": true, "removed": true, "gaps": true, "dry_run": true,
	"partial": true, "duration": true, "from": true, "to": true, "versions": true, "next_runs": true,
	"action": true, "domain": true, "outcome": true, "errors": true,
	// Numeric sync fields: counts and the rule index.
	"non_user_members": true, "rule": true,
	// detail carries short machine codes only (e.g. no_space, outside_window,
	// start_failed,restore_failed); never error text or paths.
	"detail": true,
	// dump is the file name of a stop-hang stack dump (1310), no path.
	"dump": true,
	// The change-control audit trail: build versions, config version ids
	// and SHA-256s of config and exe files. None names an account.
	"sha256": true, "version": true, "config_version": true, "config_sha256": true, "from_version": true,
	// Drift (1400-1402): objects are managed groups, PSOs, gMSAs, paths and
	// services; none names an account. rows lists the drift rows a check
	// could not read. change is "<expected> → <found>" for attributes whose
	// values are codes or numbers only. expected and found are NOT listed:
	// they can hold DNs, SIDs or account names (applies_to, owner, ACEs).
	// Pause (1920-1922): RFC 3339 times and the console or CLI origin.
	"until": true, "since": true, "via": true, "paused": true,
	"object": true, "attribute": true, "change": true, "kind": true, "rows": true,
	// Staged PSO changes (1800-1802): the entry id, the PSO's name, setting
	// values and names, whether it weakens, and its RFC 3339 due time. None
	// names an account (the 1802 caller is hashed above).
	"id": true, "pso": true, "before": true, "after": true, "weaken": true, "settings": true, "due": true,
}
