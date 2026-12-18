package schedule

import (
	"strings"
	"testing"
	"time"
)

// pacific loads a zone with US DST rules (2027-03-14 and 2027-11-07). America/Vancouver
// is not used: current tzdata gives it a permanent UTC-7 offset, so it has no DST.
func pacific(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func TestNextRunDSTSpringForward(t *testing.T) {
	loc := pacific(t)
	got := Daily("02:30", loc).Next(time.Date(2027, 3, 13, 12, 0, 0, 0, loc))
	want := time.Date(2027, 3, 14, 3, 0, 0, 0, loc)
	if !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// And the day after is back to 02:30.
	got = Daily("02:30", loc).Next(got)
	if want := time.Date(2027, 3, 15, 2, 30, 0, 0, loc); !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestNextRunDSTFallBack(t *testing.T) {
	loc := pacific(t)
	s := Daily("01:30", loc)
	first := s.Next(time.Date(2027, 11, 6, 12, 0, 0, 0, loc))
	if want := time.Date(2027, 11, 7, 8, 30, 0, 0, time.UTC); !first.Equal(want) { // 01:30 PDT
		t.Fatalf("first got %v want %v", first.UTC(), want)
	}
	second := s.Next(first)
	if want := time.Date(2027, 11, 8, 1, 30, 0, 0, loc); !second.Equal(want) {
		t.Fatalf("second got %v want %v", second, want)
	}
}

func TestWindowCrossMidnight(t *testing.T) {
	loc := pacific(t)
	w := Window{Start: "22:00", End: "02:00", Loc: loc}
	at := func(h, m int) time.Time { return time.Date(2027, 6, 1, h, m, 0, 0, loc) }
	for _, c := range []struct {
		t    time.Time
		want bool
	}{{at(1, 0), true}, {at(3, 0), false}, {at(22, 0), true}, {at(23, 59), true}, {at(2, 0), false}, {at(12, 0), false}} {
		if got := w.Contains(c.t); got != c.want {
			t.Errorf("Contains(%v)=%v want %v", c.t, got, c.want)
		}
	}
	if got := w.Remaining(at(23, 0)); got != 3*time.Hour {
		t.Errorf("Remaining 23:00 = %v", got)
	}
	if got := w.Remaining(at(1, 0)); got != time.Hour {
		t.Errorf("Remaining 01:00 = %v", got)
	}
	if got := w.Remaining(at(3, 0)); got != 0 {
		t.Errorf("Remaining outside = %v", got)
	}
}

func TestWindowSameDay(t *testing.T) {
	loc := pacific(t)
	w := Window{Start: "01:00", End: "05:00", Loc: loc}
	if !w.Contains(time.Date(2027, 6, 1, 4, 59, 0, 0, loc)) || w.Contains(time.Date(2027, 6, 1, 5, 0, 0, 0, loc)) {
		t.Error("bounds wrong")
	}
	if got := w.Remaining(time.Date(2027, 6, 1, 2, 0, 0, 0, loc)); got != 3*time.Hour {
		t.Errorf("got %v", got)
	}
}

func TestWindowInstantInOtherZone(t *testing.T) {
	loc := pacific(t)
	w := Window{Start: "01:00", End: "05:00", Loc: loc}
	if !w.Contains(time.Date(2027, 6, 1, 9, 0, 0, 0, time.UTC)) { // 02:00 PDT
		t.Error("should convert to window zone")
	}
}

func TestWindowInvalid(t *testing.T) {
	loc := pacific(t)
	now := time.Date(2027, 6, 1, 3, 0, 0, 0, loc)
	for _, w := range []Window{{"1:00", "05:00", loc}, {"01:00", "25:00", loc}, {"01:00", "01:00", loc}, {"", "", loc}} {
		if w.Contains(now) || w.Remaining(now) != 0 {
			t.Errorf("%+v should be empty", w)
		}
	}
}

func TestDailyInvalid(t *testing.T) {
	if !Daily("2:30", time.UTC).Next(time.Unix(0, 0)).IsZero() {
		t.Error("invalid spec should return zero time")
	}
}

func TestHourlyAlignsToTopOfHour(t *testing.T) {
	loc := pacific(t)
	got := Hourly().Next(time.Date(2027, 6, 1, 10, 17, 42, 5, loc))
	if want := time.Date(2027, 6, 1, 11, 0, 0, 0, loc); !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// Exactly on the hour moves to the next hour.
	got = Hourly().Next(time.Date(2027, 6, 1, 11, 0, 0, 0, loc))
	if want := time.Date(2027, 6, 1, 12, 0, 0, 0, loc); !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// Half-hour zone aligns to local top of hour.
	ist := time.FixedZone("IST", 5*3600+1800)
	got = Hourly().Next(time.Date(2027, 6, 1, 10, 17, 0, 0, ist))
	if want := time.Date(2027, 6, 1, 11, 0, 0, 0, ist); !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

// Hourly().Next(time.Now()) kept Go's monotonic clock reading, so the loop
// compared run times on the monotonic clock: when Windows time sync moved
// the wall clock, hourly jobs fired a few ms before the hour, were scheduled
// again for the same hour and fired twice ("previous run still going;
// skipped", two heartbeats; prod, every hour, 2026-12-17/18).
func TestNextHasNoMonotonicReading(t *testing.T) {
	now := time.Now()
	for name, s := range map[string]Spec{"hourly": Hourly(), "daily": Daily("01:30", time.UTC)} {
		if got := s.Next(now); strings.Contains(got.String(), "m=") {
			t.Errorf("%s: Next carries a monotonic reading: %s", name, got)
		}
	}
}
