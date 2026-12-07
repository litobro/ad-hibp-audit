//go:build !windows

package outputs

import (
	"errors"

	"github.com/litobro/ad-hibp-audit/internal/events"
)

// newEventLogSink is a no-op off Windows.
func newEventLogSink() (sink, error) { return nil, nil }

// eventLogLevel maps a CEF severity to an Event Log level name (used by tests
// on every platform): >=7 error, 5-6 warning, otherwise info.
func eventLogLevel(sev int) string { return levelFor(sev) }

// WriteEventLogNow is unavailable off Windows.
func WriteEventLogNow(events.Event) error { return errNoEventLog }

var errNoEventLog = errors.New("outputs: the Event Log exists on Windows only")
