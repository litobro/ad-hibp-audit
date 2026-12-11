//go:build windows

package outputs

import (
	"fmt"
	"os"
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

// registered reports whether log is registered; an error counts as not
// registered, so nothing is written blind.
func registered(log string) bool {
	ok, err := ChannelRegistered(log)
	return err == nil && ok
}

// newEventLogSink routes to the channels the registry says exist. A write to
// an unregistered source succeeds silently and lands in the Application log
// (eventlog.Open does not fail), so registration is checked here. If a
// channel is missing and legacy is off, legacy is forced on for this sink.
func newEventLogSink(legacy bool) (sink, error) {
	w := newWinWriter()
	skip, useLegacy, forced := sinkLogs(registered(LogOperational), registered(LogAdmin), legacy)
	w.skip = skip
	if forced {
		fmt.Fprintln(os.Stderr, "adhibp: the Event Log channels are not registered (run adhibp apply): writing events to the Application log until they are")
	}
	legacyNow.Store(useLegacy)
	return &eventLogSink{w: w, legacy: useLegacy, close: w.close}, nil
}

// WriteEventLogNow writes e synchronously through its own handles, bypassing
// any bus and queue: to LogAdmin and, while the bus last built had
// LegacyApplicationLog on (the default), to the Application log. The stop guard uses it for 1310, which must be on record
// before the process exits even when the bus itself is what hangs.
func WriteEventLogNow(e events.Event) error {
	logs := nowLogs(registered(LogAdmin), legacyNow.Load())
	w := newWinWriter()
	defer w.close()
	msg := string(events.JSON(e))
	id := uint32(e.ID)
	level := levelFor(e.Severity)
	var first error
	for _, l := range logs {
		if err := w.Write(l, id, level, msg); err != nil && first == nil {
			first = err
		}
	}
	return first
}
