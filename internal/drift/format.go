package drift

import (
	"fmt"
	"strconv"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// PSOFields are the PSO setting names used in PSOWant.Fields and as
// Finding.Attribute, in display order.
var PSOFields = []string{"min_length", "history", "complexity", "max_age", "min_age",
	"lockout.threshold", "lockout.duration", "lockout.window", "precedence"}

// FormatDuration renders d the way plan and drift display PSO durations:
// zero for 0, else whole days, hours or minutes ("14d", "36h", "30m"), else
// time.Duration's own form.
func FormatDuration(d time.Duration, zero string) string {
	switch {
	case d == 0:
		return zero
	case d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

// psoZero is the display of a zero duration for each duration field.
var psoZero = map[string]string{"max_age": "never", "min_age": "0", "lockout.duration": "until unlocked", "lockout.window": "0"}

// psoValue returns the comparable value of a PSO setting; ok is false for an
// unknown field name.
func psoValue(field string, s ad.PSOSettings) (v any, ok bool) {
	switch field {
	case "min_length":
		return s.MinLength, true
	case "history":
		return s.History, true
	case "complexity":
		return s.Complexity, true
	case "max_age":
		return s.MaxAge, true
	case "min_age":
		return s.MinAge, true
	case "lockout.threshold":
		return s.LockoutThreshold, true
	case "lockout.duration":
		return s.LockoutDuration, true
	case "lockout.window":
		return s.LockoutWindow, true
	case "precedence":
		return s.Precedence, true
	case "reversible":
		return s.Reversible, true
	}
	return nil, false
}

// FormatPSOValue renders one PSO setting (a PSOFields name, or
// "reversible") for display.
// It returns "" for an unknown field.
func FormatPSOValue(field string, s ad.PSOSettings) string {
	v, ok := psoValue(field, s)
	if !ok {
		return ""
	}
	switch x := v.(type) {
	case int:
		return strconv.Itoa(x)
	case bool:
		return strconv.FormatBool(x)
	case time.Duration:
		return FormatDuration(x, psoZero[field])
	}
	return fmt.Sprint(v)
}
