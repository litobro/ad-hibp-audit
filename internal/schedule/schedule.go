// Package schedule computes run times for the daily and hourly jobs and
// evaluates the audit window, following the DST rules in spec section 6.6:
// a wall time that does not exist runs at the next valid minute, and a wall
// time that repeats runs once (at its first occurrence).
package schedule

import (
	"time"
)

// Spec is a recurring schedule.
type Spec struct {
	hourly bool
	h, m   int
	loc    *time.Location
	valid  bool
}

// Daily returns a schedule that fires once a day at hhmm ("HH:MM") local time
// in loc. An invalid hhmm yields a Spec whose Next returns the zero time.
func Daily(hhmm string, loc *time.Location) Spec {
	h, m, ok := parseHHMM(hhmm)
	if loc == nil {
		loc = time.UTC
	}
	return Spec{h: h, m: m, loc: loc, valid: ok}
}

// Hourly returns a schedule that fires at the top of every hour, in the
// location of the time passed to Next.
func Hourly() Spec { return Spec{hourly: true, valid: true} }

// Next returns the first run strictly after the given time.
func (s Spec) Next(after time.Time) time.Time {
	if !s.valid {
		return time.Time{}
	}
	if s.hourly {
		// Round(0) drops the monotonic reading time.Now() carries: a run time
		// is a wall-clock time, and comparing it on the monotonic clock fired
		// hourly jobs early and twice when time sync moved the wall clock.
		after = after.Round(0)
		secs := time.Duration(after.Minute()*60+after.Second())*time.Second + time.Duration(after.Nanosecond())
		return after.Add(-secs).Add(time.Hour)
	}
	local := after.In(s.loc)
	y, mo, d := local.Date()
	// A resolved time can land in the next day's gap handling, so look a few
	// days ahead; the first candidate after `after` wins.
	for i := 0; i < 4; i++ {
		c := resolve(y, mo, d+i, s.h, s.m, s.loc)
		if c.After(after) {
			return c
		}
	}
	return time.Time{}
}

// Window is a daily time window "HH:MM" to "HH:MM" in Loc. It may cross
// midnight. Start equal to End, or an unparsable bound, gives an empty window.
type Window struct {
	Start, End string
	Loc        *time.Location
}

func (w Window) bounds() (s, e int, ok bool) {
	sh, sm, ok1 := parseHHMM(w.Start)
	eh, em, ok2 := parseHHMM(w.End)
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	s, e = sh*60+sm, eh*60+em
	return s, e, s != e
}

func (w Window) loc() *time.Location {
	if w.Loc == nil {
		return time.UTC
	}
	return w.Loc
}

// Contains reports whether t falls inside the window (start inclusive, end exclusive).
func (w Window) Contains(t time.Time) bool {
	s, e, ok := w.bounds()
	if !ok {
		return false
	}
	l := t.In(w.loc())
	m := l.Hour()*60 + l.Minute()
	if s < e {
		return m >= s && m < e
	}
	return m >= s || m < e
}

// Remaining returns how long the window stays open after t, or 0 if t is outside it.
func (w Window) Remaining(t time.Time) time.Duration {
	if !w.Contains(t) {
		return 0
	}
	s, e, _ := w.bounds()
	l := t.In(w.loc())
	m := l.Hour()*60 + l.Minute()
	y, mo, d := l.Date()
	if s > e && m >= s {
		d++ // window ends tomorrow
	}
	end := resolve(y, mo, d, e/60, e%60, w.loc())
	return end.Sub(t)
}

func parseHHMM(s string) (h, m int, ok bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, 0, false
	}
	for _, i := range []int{0, 1, 3, 4} {
		if s[i] < '0' || s[i] > '9' {
			return 0, 0, false
		}
	}
	h = int(s[0]-'0')*10 + int(s[1]-'0')
	m = int(s[3]-'0')*10 + int(s[4]-'0')
	if h > 23 || m > 59 {
		return 0, 0, false
	}
	return h, m, true
}

// Resolve maps a local wall time to an instant with the DST rules of the
// package: the first valid instant after a gap, the earlier of a repeat.
func Resolve(y int, mo time.Month, d, h, m int, loc *time.Location) time.Time {
	return resolve(y, mo, d, h, m, loc)
}

// resolve maps a local wall time to an instant. If the wall time repeats it
// returns the earlier instant; if it does not exist it steps forward a minute
// at a time to the first wall time that does. Day overflow is normalised.
func resolve(y int, mo time.Month, d, h, m int, loc *time.Location) time.Time {
	for step := 0; step < 24*60; step++ {
		// Wall clock as if it were UTC, then try the offsets in force a day
		// either side to find every instant that shows this wall time.
		naive := time.Date(y, mo, d, h, m+step, 0, 0, time.UTC)
		var best time.Time
		for _, probe := range []time.Duration{-48 * time.Hour, -24 * time.Hour, 0, 24 * time.Hour, 48 * time.Hour} {
			_, off := naive.Add(probe).In(loc).Zone()
			cand := naive.Add(-time.Duration(off) * time.Second)
			c := cand.In(loc)
			if c.Year() == naive.Year() && c.Month() == naive.Month() && c.Day() == naive.Day() &&
				c.Hour() == naive.Hour() && c.Minute() == naive.Minute() {
				if best.IsZero() || cand.Before(best) {
					best = cand
				}
			}
		}
		if !best.IsZero() {
			return best.In(loc)
		}
	}
	return time.Date(y, mo, d, h, m, 0, 0, loc)
}
