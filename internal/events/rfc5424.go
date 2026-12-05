package events

import (
	"fmt"
	"strconv"
	"strings"
)

// ts5424 is RFC3339 with exactly 6 fractional digits (RFC 5424 TIME-SECFRAC allows 1-6).
const ts5424 = "2006-01-02T15:04:05.000000Z07:00"

// Facility is syslog facility auth (4), used for all adhibp messages.
const Facility = 4

// SyslogSeverity maps a CEF severity to a syslog severity:
// >=8 crit(2), 7 err(3), 5-6 warning(4), 1-4 info(6), 0 debug(7).
func SyslogSeverity(cef int) int {
	switch {
	case cef >= 8:
		return 2
	case cef == 7:
		return 3
	case cef >= 5:
		return 4
	case cef >= 1:
		return 6
	default:
		return 7
	}
}

func token(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 33 || r > 126 {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return "-"
	}
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// Message5424 builds an unframed RFC 5424 message (suitable for UDP):
// <PRI>1 TIMESTAMP HOST APP PROCID MSGID - MSG. PROCID is "-", MSGID is the
// event ID, structured data is "-".
func Message5424(e Event, host, app string, payload []byte) []byte {
	pri := Facility*8 + SyslogSeverity(e.Severity)
	hdr := fmt.Sprintf("<%d>1 %s %s %s - %d - ", pri, e.Time.UTC().Format(ts5424), token(host, 255), token(app, 48), e.ID)
	return append([]byte(hdr), payload...)
}

// Frame5424 is Message5424 prefixed with the RFC 6587 octet count
// ("<len> ") for TCP and TLS transports.
func Frame5424(e Event, host, app string, payload []byte) []byte {
	m := Message5424(e, host, app, payload)
	return append([]byte(strconv.Itoa(len(m))+" "), m...)
}
