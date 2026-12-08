//go:build windows

package outputs

import (
	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/litobro/ad-hibp-audit/internal/events"
)

// eventLogSource is registered by the installer (a later task).
const eventLogSource = "adhibp"

type eventLogSink struct{ l *eventlog.Log }

func newEventLogSink() (sink, error) {
	l, err := eventlog.Open(eventLogSource)
	if err != nil {
		return nil, err
	}
	return &eventLogSink{l: l}, nil
}

func (s *eventLogSink) Write(e events.Event) {
	msg := string(events.JSON(e))
	id := uint32(e.ID)
	switch levelFor(e.Severity) {
	case "error":
		_ = s.l.Error(id, msg)
	case "warning":
		_ = s.l.Warning(id, msg)
	default:
		_ = s.l.Info(id, msg)
	}
}

func (s *eventLogSink) Close() error { return s.l.Close() }

func eventLogLevel(sev int) string { return levelFor(sev) }

// WriteEventLogNow writes e to the Application log synchronously through
// its own handle, bypassing any bus and queue. The stop guard uses it for
// 1310, which must be on record before the process exits even when the bus
// itself is what hangs.
func WriteEventLogNow(e events.Event) error {
	l, err := eventlog.Open(eventLogSource)
	if err != nil {
		return err
	}
	s := &eventLogSink{l: l}
	defer s.Close()
	msg := string(events.JSON(e))
	id := uint32(e.ID)
	switch levelFor(e.Severity) {
	case "error":
		return l.Error(id, msg)
	case "warning":
		return l.Warning(id, msg)
	default:
		return l.Info(id, msg)
	}
}
