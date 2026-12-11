//go:build windows

package outputs

import (
	"fmt"
	"sync"

	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/litobro/ad-hibp-audit/internal/events"
)

// winWriter writes through one handle per registered source.
type winWriter struct {
	mu   sync.Mutex
	logs map[string]*eventlog.Log
	skip map[string]bool // logs not registered: writes to them are dropped
}

func newWinWriter() *winWriter {
	return &winWriter{logs: map[string]*eventlog.Log{}, skip: map[string]bool{}}
}

// sourceForLog is the source whose registration routes to log.
func sourceForLog(log string) (string, error) {
	switch log {
	case LogLegacy:
		return SourceLegacy, nil
	}
	if s := SourceOf(log); s != "" {
		return s, nil
	}
	return "", fmt.Errorf("outputs: no event source for log %q", log)
}

func (w *winWriter) Write(log string, id uint32, level, msg string) error {
	if w.skip[log] {
		return nil
	}
	src, err := sourceForLog(log)
	if err != nil {
		return err
	}
	w.mu.Lock()
	l, ok := w.logs[src]
	if !ok {
		if l, err = eventlog.Open(src); err != nil {
			w.mu.Unlock()
			return err
		}
		w.logs[src] = l
	}
	w.mu.Unlock()
	switch level {
	case "error":
		return l.Error(id, msg)
	case "warning":
		return l.Warning(id, msg)
	default:
		return l.Info(id, msg)
	}
}

func (w *winWriter) close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var first error
	for _, l := range w.logs {
		if err := l.Close(); err != nil && first == nil {
			first = err
		}
	}
	w.logs = map[string]*eventlog.Log{}
	return first
}

// newEventLogSink opens the operational source up front, so a host without
// the channels registered fails at start (the caller carries on without the
// Event Log) rather than writing into the Application log.
func newEventLogSink(legacy bool) (sink, error) {
	w := newWinWriter()
	l, err := eventlog.Open(SourceOperational)
	if err != nil {
		return nil, err
	}
	w.logs[SourceOperational] = l
	legacyNow.Store(legacy)
	// Until apply registers the channels (after an upgrade), a write to
	// them would land in the Application log under another source: leave
	// them out and keep the legacy log, which has the events.
	for _, log := range []string{LogOperational, LogAdmin} {
		if ok, err := ChannelRegistered(log); err == nil && !ok {
			w.skip[log] = true
		}
	}
	return &eventLogSink{w: w, legacy: legacy, close: w.close}, nil
}

// WriteEventLogNow writes e synchronously through its own handles, bypassing
// any bus and queue: to LogAdmin and, while the bus last built had
// LegacyApplicationLog on (the default), to the Application log. The stop guard uses it for 1310, which must be on record
// before the process exits even when the bus itself is what hangs.
func WriteEventLogNow(e events.Event) error {
	legacy := legacyNow.Load()
	w := newWinWriter()
	defer w.close()
	msg := string(events.JSON(e))
	id := uint32(e.ID)
	level := levelFor(e.Severity)
	logs := []string{LogAdmin}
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
