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
