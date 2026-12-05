package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/events"
)

// The audit service never sends email: its SMTP secret is DPAPI-protected
// under the sync identity. It writes every event to a JSON lines file
// instead, and the sync service relays the ones at alert severity.

// relaySeverity is the minimum severity relayed as an immediate alert. The
// email output applies its own outputs.email.alerts threshold as well.
const relaySeverity = 7

// relayMaxAge skips events older than this, so a lost cursor does not
// replay a backlog of stale alerts.
const relayMaxAge = 48 * time.Hour

// relayCursor is the relay's position in each audit event file plus the keys
// of alerts already sent, persisted between runs.
type relayCursor struct {
	Offsets map[string]int64 `json:"offsets"`
	Sent    map[string]int64 `json:"sent"` // dedupe key -> event time (unix s)
}

// auditEventLine is the JSON form written by the JSON lines output.
type auditEventLine struct {
	ID       int               `json:"id"`
	Name     string            `json:"name"`
	Severity int               `json:"severity"`
	Time     string            `json:"time"`
	Account  string            `json:"account"`
	Fields   map[string]string `json:"fields"`
}

// relayKey dedupes one alert: run_id and event ID, plus the account so each
// flagged account in a run still alerts once.
func relayKey(e auditEventLine) string {
	return e.Fields["run_id"] + "|" + strconv.Itoa(e.ID) + "|" + e.Account + "|" + e.Time
}

func loadCursor(path string) relayCursor {
	c := relayCursor{Offsets: map[string]int64{}, Sent: map[string]int64{}}
	b, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(b, &c)
	}
	if c.Offsets == nil {
		c.Offsets = map[string]int64{}
	}
	if c.Sent == nil {
		c.Sent = map[string]int64{}
	}
	return c
}

func saveCursor(path string, c relayCursor) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// relayAuditAlerts reads the complete lines appended to dir/events-*.jsonl
// since the cursor, sends each event of relaySeverity or more to out once,
// and advances the cursor.
func relayAuditAlerts(dir, cursorPath string, now time.Time, out Emitter) (int, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	c := loadCursor(cursorPath)
	var names []string
	for _, de := range ents {
		if !de.IsDir() && strings.HasPrefix(de.Name(), "events-") && strings.HasSuffix(de.Name(), ".jsonl") {
			names = append(names, de.Name())
		}
	}
	sort.Strings(names)
	present := map[string]bool{}
	sent := 0
	var errs []error
	for _, name := range names {
		present[name] = true
		n, err := relayFile(filepath.Join(dir, name), name, &c, now, out)
		sent += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	for name := range c.Offsets {
		if !present[name] {
			delete(c.Offsets, name)
		}
	}
	for k, t := range c.Sent {
		if now.Sub(time.Unix(t, 0)) > relayMaxAge {
			delete(c.Sent, k)
		}
	}
	if err := saveCursor(cursorPath, c); err != nil {
		errs = append(errs, err)
	}
	return sent, errors.Join(errs...)
}

func relayFile(path, name string, c *relayCursor, now time.Time, out Emitter) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	off := c.Offsets[name]
	if st, err := f.Stat(); err == nil && st.Size() < off {
		off = 0 // truncated or replaced
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return 0, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err != nil {
		return 0, err
	}
	end := bytes.LastIndexByte(b, '\n')
	if end < 0 {
		return 0, nil // no complete line yet
	}
	sent := 0
	for _, line := range bytes.Split(b[:end], []byte("\n")) {
		var l auditEventLine
		if json.Unmarshal(line, &l) != nil || l.Severity < relaySeverity {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, l.Time)
		if err != nil || now.Sub(t) > relayMaxAge {
			continue
		}
		key := relayKey(l)
		if _, dup := c.Sent[key]; dup {
			continue
		}
		// Rebuilt as-is: the audit's bus already applied account_names.
		out.Emit(events.Event{ID: l.ID, Time: t, Severity: l.Severity, Name: l.Name, Fields: l.Fields, Account: l.Account})
		c.Sent[key] = t.Unix()
		sent++
	}
	c.Offsets[name] = off + int64(end) + 1
	return sent, nil
}
