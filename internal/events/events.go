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
	EvSyncSummary     = 1600
	EvSyncAborted     = 1601
	EvHeartbeat       = 1700
	EvAdminAction     = 1900
	EvEnforceMode     = 1910
)

type def struct {
	name string
	sev  int
}

var table = map[int]def{
	EvJobStart:        {"Job start", 1},
	EvJobEnd:          {"Job end", 1},
	EvFlagged:         {"Account flagged", 5},
	EvCleared:         {"Account cleared", 1},
	EvPrivilegedFlag:  {"Privileged account flagged", 9},
	EvReportNoExpire:  {"Breached, password never expires (report only)", 5},
	EvReportSPN:       {"Breached, has SPN (report only)", 5},
	EvReportException: {"Breached, covered by exception (report only)", 5},
	EvRepeatOffence:   {"Repeat offence", 6},
	EvEnforceFailed:   {"Enforcement write failed", 7},
	EvCircuitBreaker:  {"Circuit breaker tripped", 8},
	EvStoreInvalid:    {"Store invalid or stale", 6},
	EvDownloadFailed:  {"Hash download failed", 6},
	EvRunMissedWindow: {"Run missed its window", 6},
	EvSyncSummary:     {"Sync summary", 1},
	EvSyncAborted:     {"Sync aborted by safety limit", 7},
	EvHeartbeat:       {"Heartbeat", 0},
	EvAdminAction:     {"Admin action", 3},
	EvEnforceMode:     {"Enforcement mode changed", 5},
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

// guidFields are allowed to carry an undashed 32-hex GUID.
var guidFields = map[string]bool{"objectGUID": true}

// New builds an event with the name and severity from the table and the
// current UTC time. It returns an error (it does not panic) for an unknown
// ID or if any field key or value (or the user) looks like hash material:
// 32 or more consecutive hex characters, except in allow-listed GUID fields.
func New(id int, fields map[string]string) (Event, error) {
	d, ok := table[id]
	if !ok {
		return Event{}, fmt.Errorf("events: unknown event id %d", id)
	}
	e := Event{ID: id, Time: time.Now().UTC(), Severity: d.sev, Name: d.name, Fields: map[string]string{}}
	for k, v := range fields {
		if hexRun.MatchString(k) || (!guidFields[k] && hexRun.MatchString(v)) {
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
// it. Unknown modes and a hashed request with an empty key fail closed to
// "none".
func ApplyNames(e Event, mode string, key []byte) Event {
	out := e
	out.Fields = make(map[string]string, len(e.Fields))
	for k, v := range e.Fields {
		out.Fields[k] = v
	}
	if mode == "hashed" && len(key) == 0 {
		mode = "none"
	}
	conv := func(s string) string { return s }
	switch mode {
	case "plain":
	case "hashed":
		conv = func(s string) string {
			if s == "" {
				return ""
			}
			m := hmac.New(sha256.New, key)
			m.Write([]byte(strings.ToLower(s)))
			return hex.EncodeToString(m.Sum(nil))[:16]
		}
	default:
		conv = func(string) string { return "" }
	}
	out.Account = conv(e.Account)
	if v, ok := out.Fields["user"]; ok {
		if c := conv(v); c == "" {
			delete(out.Fields, "user")
		} else {
			out.Fields["user"] = c
		}
	}
	return out
}
