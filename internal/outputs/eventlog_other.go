//go:build !windows

package outputs

import (
	"errors"

	"github.com/litobro/ad-hibp-audit/internal/events"
)

// newEventLogSink is a no-op off Windows.
func newEventLogSink(bool, func(string)) (sink, error) { return nil, nil }

// WriteEventLogNow is unavailable off Windows.
func WriteEventLogNow(events.Event) error { return errNoEventLog }

var errNoEventLog = errors.New("outputs: the Event Log exists on Windows only")
