//go:build !windows

package outputs

// newEventLogSink is a no-op off Windows.
func newEventLogSink() (sink, error) { return nil, nil }

// eventLogLevel maps a CEF severity to an Event Log level name (used by tests
// on every platform): >=7 error, 5-6 warning, otherwise info.
func eventLogLevel(sev int) string { return levelFor(sev) }
