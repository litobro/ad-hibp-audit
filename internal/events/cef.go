package events

import (
	"fmt"
	"sort"
	"strings"
)

var (
	headerEsc = strings.NewReplacer(`\`, `\\`, `|`, `\|`)
	extEsc    = strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\n", `\n`, "\r", `\r`)
)

// csSlots maps event field names to fixed custom-string slots (cs1..cs6) with
// their labels. Fields not listed here and not otherwise mapped go into msg.
var csSlots = []struct{ field, label string }{
	{"objectGUID", "objectGUID"},
	{"run_id", "runId"},
	{"pwdLastSet_original", "pwdLastSetOriginal"},
	{"expires_at", "expiresAt"},
	{"store_version", "storeVersion"},
	{"reason", "reason"},
}

// stdKeys maps field names to standard CEF extension keys.
var stdKeys = map[string]string{"domain": "dntdom", "action": "act", "outcome": "outcome", "msg": "msg"}

// CEF renders e as a single CEF:0 line:
// CEF:0|ad-hibp-audit|adhibp|<version>|<ID>|<Name>|<Severity>|<extensions>.
// Header fields escape \ and |; extension values escape \, = and newlines.
// Extension order is fixed: rt, duser, dntdom, act, outcome, cs1..cs6, msg.
// Fields with no slot are appended to msg as sorted "key=value" pairs.
func CEF(e Event, version string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "CEF:0|ad-hibp-audit|adhibp|%s|%d|%s|%d|", headerEsc.Replace(version), e.ID, headerEsc.Replace(e.Name), e.Severity)
	var parts []string
	add := func(k, v string) { parts = append(parts, k+"="+extEsc.Replace(v)) }
	add("rt", fmt.Sprint(e.Time.UnixMilli()))
	if e.Account != "" {
		add("duser", e.Account)
	}
	used := map[string]bool{}
	for _, k := range []string{"domain", "action", "outcome"} {
		if v, ok := e.Fields[k]; ok {
			add(stdKeys[k], v)
			used[k] = true
		}
	}
	for i, s := range csSlots {
		if v, ok := e.Fields[s.field]; ok {
			add(fmt.Sprintf("cs%d", i+1), v)
			add(fmt.Sprintf("cs%dLabel", i+1), s.label)
			used[s.field] = true
		}
	}
	var msg []string
	if v, ok := e.Fields["msg"]; ok {
		msg = append(msg, v)
		used["msg"] = true
	}
	var rest []string
	for k := range e.Fields {
		if !used[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		msg = append(msg, k+"="+e.Fields[k])
	}
	if len(msg) > 0 {
		add("msg", strings.Join(msg, " "))
	}
	b.WriteString(strings.Join(parts, " "))
	return b.String()
}
