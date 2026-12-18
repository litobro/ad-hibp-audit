// Package stage holds the staged PSO change files, the weakening rules and
// the effective-settings computation. It is pure: file writes go through an
// injected function.
package stage

import (
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// accessor reads and writes one stageable attribute of a PSOSettings as an
// int64 (bool as 0/1, durations as nanoseconds).
type accessor struct {
	get func(ad.PSOSettings) int64
	set func(*ad.PSOSettings, int64)
}

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

var accessors = map[string]accessor{
	"msDS-MinimumPasswordLength": {
		func(s ad.PSOSettings) int64 { return int64(s.MinLength) },
		func(s *ad.PSOSettings, v int64) { s.MinLength = int(v) }},
	"msDS-PasswordHistoryLength": {
		func(s ad.PSOSettings) int64 { return int64(s.History) },
		func(s *ad.PSOSettings, v int64) { s.History = int(v) }},
	"msDS-PasswordComplexityEnabled": {
		func(s ad.PSOSettings) int64 { return b2i(s.Complexity) },
		func(s *ad.PSOSettings, v int64) { s.Complexity = v != 0 }},
	"msDS-MaximumPasswordAge": {
		func(s ad.PSOSettings) int64 { return int64(s.MaxAge) },
		func(s *ad.PSOSettings, v int64) { s.MaxAge = time.Duration(v) }},
	"msDS-MinimumPasswordAge": {
		func(s ad.PSOSettings) int64 { return int64(s.MinAge) },
		func(s *ad.PSOSettings, v int64) { s.MinAge = time.Duration(v) }},
	"msDS-LockoutThreshold": {
		func(s ad.PSOSettings) int64 { return int64(s.LockoutThreshold) },
		func(s *ad.PSOSettings, v int64) { s.LockoutThreshold = int(v) }},
	"msDS-LockoutDuration": {
		func(s ad.PSOSettings) int64 { return int64(s.LockoutDuration) },
		func(s *ad.PSOSettings, v int64) { s.LockoutDuration = time.Duration(v) }},
	"msDS-LockoutObservationWindow": {
		func(s ad.PSOSettings) int64 { return int64(s.LockoutWindow) },
		func(s *ad.PSOSettings, v int64) { s.LockoutWindow = time.Duration(v) }},
}

// Weakens reports whether changing attr from old to new weakens the policy.
// An attribute outside ad.StageableAttributes never weakens.
func Weakens(attr string, old, new ad.PSOSettings) bool {
	a, ok := accessors[attr]
	if !ok {
		return false
	}
	o, n := a.get(old), a.get(new)
	switch attr {
	case "msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength",
		"msDS-PasswordComplexityEnabled", "msDS-MinimumPasswordAge",
		"msDS-LockoutObservationWindow":
		return n < o
	case "msDS-MaximumPasswordAge":
		// 0 means never expires: longer, or 0 from non-zero.
		return (n == 0 && o != 0) || (n != 0 && o != 0 && n > o)
	case "msDS-LockoutThreshold":
		// 0 means no lockout: 0 from non-zero, or a higher non-zero value.
		return (n == 0 && o != 0) || (n != 0 && o != 0 && n > o)
	case "msDS-LockoutDuration":
		// 0 means locked until an admin unlocks: shorter non-zero, or
		// non-zero from 0.
		return (o == 0 && n != 0) || (o != 0 && n != 0 && n < o)
	}
	return false
}

// ChangedAttrs lists the stageable attributes whose value differs between old
// and new, in ad.StageableAttributes order.
func ChangedAttrs(old, new ad.PSOSettings) []string {
	var out []string
	for _, attr := range ad.StageableAttributes {
		a := accessors[attr]
		if a.get(old) != a.get(new) {
			out = append(out, attr)
		}
	}
	return out
}

// fields are the config names of the stageable attributes, as
// drift.PSOFields spells them.
var fields = map[string]string{
	"msDS-MinimumPasswordLength": "min_length", "msDS-PasswordHistoryLength": "history",
	"msDS-PasswordComplexityEnabled": "complexity", "msDS-MaximumPasswordAge": "max_age",
	"msDS-MinimumPasswordAge": "min_age", "msDS-LockoutThreshold": "lockout.threshold",
	"msDS-LockoutDuration": "lockout.duration", "msDS-LockoutObservationWindow": "lockout.window",
}

// Field returns the config name of attr (a drift.PSOFields name), or "" for
// an attribute outside ad.StageableAttributes.
func Field(attr string) string { return fields[attr] }

// SameValue reports whether a and b hold the same value of attr. An
// attribute outside ad.StageableAttributes is never the same.
func SameValue(attr string, a, b ad.PSOSettings) bool {
	acc, ok := accessors[attr]
	return ok && acc.get(a) == acc.get(b)
}
