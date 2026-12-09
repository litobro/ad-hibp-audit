package plan

import (
	"errors"
	"testing"
	"time"
)

var errBusy = errors.New("busy")

func busy(err error) bool { return errors.Is(err, errBusy) }

// A rename refused while another process holds the file briefly is retried
// up to 10 times, 200 ms apart; other errors fail at once.
func TestRetryMove(t *testing.T) {
	var slept []time.Duration
	sleep := func(d time.Duration) { slept = append(slept, d) }

	calls := 0
	err := retryMove(func() error {
		calls++
		if calls < 4 {
			return errBusy
		}
		return nil
	}, busy, sleep)
	if err != nil || calls != 4 || len(slept) != 3 || slept[0] != 200*time.Millisecond {
		t.Fatalf("transient: err %v calls %d slept %v", err, calls, slept)
	}

	calls, slept = 0, nil
	err = retryMove(func() error { calls++; return errBusy }, busy, sleep)
	if !errors.Is(err, errBusy) || calls != 11 || len(slept) != 10 {
		t.Fatalf("always busy: err %v calls %d slept %d", err, calls, len(slept))
	}

	calls, slept = 0, nil
	other := errors.New("disk full")
	err = retryMove(func() error { calls++; return other }, busy, sleep)
	if !errors.Is(err, other) || calls != 1 || len(slept) != 0 {
		t.Fatalf("other error: err %v calls %d slept %d", err, calls, len(slept))
	}
}
