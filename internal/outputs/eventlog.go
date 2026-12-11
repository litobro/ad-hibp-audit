package outputs

import (
	"sync/atomic"

	"github.com/litobro/ad-hibp-audit/internal/events"
)

// The Event Log channels. They are classic custom logs (registered under
// HKLM\SYSTEM\CurrentControlSet\Services\EventLog), so the names use a hyphen:
// a slash only works for manifest channels, and events written to a classic
// log with a slash in its name silently land in the Application log.
const (
	// LogOperational receives every event.
	LogOperational = "adhibp-Operational"
	// LogAdmin receives the events of severity 7 and above.
	LogAdmin = "adhibp-Admin"
	// SourceOperational and SourceAdmin are the event sources registered
	// in LogOperational and LogAdmin. A write resolves its log from the
	// source, so writing to a log means opening its source.
	SourceOperational = "adhibp-op"
	SourceAdmin       = "adhibp-admin"
	// SourceLegacy is the Application log source earlier releases used.
	SourceLegacy = "adhibp"
	// LogLegacy is the log SourceLegacy writes to.
	LogLegacy = "Application"
)

// legacyNow is the LegacyApplicationLog setting of the newest Event Log sink,
// for WriteEventLogNow, which has no config. It starts true, the default.
var legacyNow = func() *atomic.Bool { b := new(atomic.Bool); b.Store(true); return b }()

// adminSeverity is the lowest severity also written to LogAdmin.
const adminSeverity = 7

// SourceOf returns the event source registered in one of the adhibp logs, or
// "" for any other name.
func SourceOf(log string) string {
	switch log {
	case LogOperational:
		return SourceOperational
	case LogAdmin:
		return SourceAdmin
	}
	return ""
}

// eventWriter writes one event to a log. The Windows implementation resolves
// the log to its registered source; tests substitute a recorder.
type eventWriter interface {
	Write(log string, id uint32, level string, msg string) error
}

// routeEvent writes e to LogOperational, to LogAdmin when its severity is
// 7 or more, and to the Application log when legacy is true. It tries every
// destination and returns the first error.
func routeEvent(w eventWriter, legacy bool, e events.Event) error {
	msg := string(events.JSON(e))
	id := uint32(e.ID)
	level := levelFor(e.Severity)
	logs := []string{LogOperational}
	if e.Severity >= adminSeverity {
		logs = append(logs, LogAdmin)
	}
	if legacy {
		logs = append(logs, LogLegacy)
	}
	var first error
	for _, l := range logs {
		if err := w.Write(l, id, level, msg); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// eventLogSink is the Event Log sink: it routes each event through w.
type eventLogSink struct {
	w      eventWriter
	legacy bool
	close  func() error
}

func (s *eventLogSink) Write(e events.Event) { _ = routeEvent(s.w, s.legacy, e) }

func (s *eventLogSink) Close() error {
	if s.close == nil {
		return nil
	}
	return s.close()
}

func eventLogLevel(sev int) string { return levelFor(sev) }

// sinkLogs decides which logs an Event Log sink may write to, from what the
// registry says. A channel that is not registered (an upgraded host before
// apply, or a registry error) is skipped: a write to its source would land
// in the Application log under another source. If any channel is skipped
// while legacy is off, legacy is forced on so no event is lost; forced
// reports that.
func sinkLogs(opReg, adminReg, legacy bool) (skip map[string]bool, useLegacy, forced bool) {
	skip = map[string]bool{LogOperational: !opReg, LogAdmin: !adminReg}
	if (!opReg || !adminReg) && !legacy {
		return skip, true, true
	}
	return skip, legacy, false
}

// nowLogs is where WriteEventLogNow (event 1310) writes: LogAdmin, plus the
// Application log while legacy is on. Without a registered LogAdmin it
// writes the Application log only, whatever legacy says, so the event is
// never lost and never written twice.
func nowLogs(adminReg, legacy bool) []string {
	if !adminReg {
		return []string{LogLegacy}
	}
	if legacy {
		return []string{LogAdmin, LogLegacy}
	}
	return []string{LogAdmin}
}
