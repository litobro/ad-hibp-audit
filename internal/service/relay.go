package service

import (
	"bytes"
	"context"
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

const (
	// relaySeverity is the minimum severity relayed as an immediate alert.
	// The email output applies its own outputs.email.alerts threshold too.
	relaySeverity = 7
	// relayMaxEventSeverity is the top of the CEF range used by the table.
	relayMaxEventSeverity = 9
	// relayMaxAge skips older events, so a lost cursor cannot replay a
	// backlog of stale alerts.
	relayMaxAge = 48 * time.Hour
	// relayMaxSkew rejects events stamped this far in the future.
	relayMaxSkew = 5 * time.Minute
	// relayMaxPerPass caps alerts per pass. A pass that reaches it stops
	// with the cursor on the next unsent line (so later alerts are delayed,
	// never dropped) and emits one 1305 cap_reached notice.
	relayMaxPerPass = 50
	// relayMaxSent caps the dedupe set; the oldest keys go first.
	relayMaxSent = 10000
	// relayReadChunk bounds one read of a file.
	relayReadChunk = 64 << 20
	// relayAcceptBudget: Bus.Emit blocks up to one second when a queue is
	// full and then drops the event for that sink; an Emit that takes this
	// long is treated as not accepted.
	relayAcceptBudget = 900 * time.Millisecond
)

// AlertSink accepts relayed alerts. TryEmit reports whether the event was
// accepted for delivery.
type AlertSink interface {
	TryEmit(events.Event) bool
}

// busSink adapts an Emitter whose Emit blocks for a bounded time when it
// cannot queue (outputs.Bus): an Emit that returns within
// relayAcceptBudget was queued.
type busSink struct{ Emitter }

func (b busSink) TryEmit(e events.Event) bool {
	start := time.Now()
	b.Emit(e)
	return time.Since(start) < relayAcceptBudget
}

// relayCursor is the relay's position in each audit event file plus the keys
// of alerts already sent, persisted between runs.
type relayCursor struct {
	Offsets map[string]int64 `json:"offsets"`
	Sent    map[string]int64 `json:"sent"` // dedupe key -> event time (unix s)
}

// auditEventLine is the JSON form written by the JSON lines output. The name
// always comes from the table; the severity is the table's unless the audit
// recorded a higher one (see relayedSeverity).
type auditEventLine struct {
	ID       int               `json:"id"`
	Severity int               `json:"severity"`
	Time     string            `json:"time"`
	Account  string            `json:"account"`
	Fields   map[string]string `json:"fields"`
}

// relayKey dedupes one alert: run_id and event ID, plus the account and time
// so each flagged account in a run alerts once, and events without a run_id
// (1303) still dedupe.
func relayKey(e auditEventLine) string {
	return e.Fields["run_id"] + "|" + strconv.Itoa(e.ID) + "|" + e.Account + "|" + e.Time
}

func loadCursor(path string) relayCursor {
	c := relayCursor{}
	if b, err := os.ReadFile(path); err == nil {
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

// prune drops keys older than relayMaxAge, then the oldest until at most
// relayMaxSent remain.
func (c *relayCursor) prune(now time.Time) {
	type kv struct {
		k string
		t int64
	}
	var all []kv
	for k, t := range c.Sent {
		if now.Sub(time.Unix(t, 0)) > relayMaxAge {
			delete(c.Sent, k)
			continue
		}
		all = append(all, kv{k, t})
	}
	if len(all) <= relayMaxSent {
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t < all[j].t || (all[i].t == all[j].t && all[i].k < all[j].k) })
	for _, x := range all[:len(all)-relayMaxSent] {
		delete(c.Sent, x.k)
	}
}

// relayFilter selects the events a relay passes: those of ids (every id
// when nil) at minSev or more.
type relayFilter struct {
	ids    map[int]bool
	minSev int
}

// auditRelay passes the audit service's alerts (email only).
var auditRelay = relayFilter{minSev: relaySeverity}

// psoRelay passes exactly the events adhibp-pso emits, at any severity
// (to syslog; the email output applies outputs.email.alerts itself). The
// PSO gMSA writes events\pso, so it cannot forge another event this way.
var psoRelay = relayFilter{ids: map[int]bool{events.EvStagedApplied: true, events.EvStagedNotApplied: true, events.EvStopTimeout: true}}

// relayPass is one relay run over the audit event files.
type relayPass struct {
	ctx     context.Context
	filter  relayFilter
	now     time.Time
	out     AlertSink
	c       *relayCursor
	sent    int
	capped  bool // relayMaxPerPass reached: the rest wait for the next pass
	stalled bool // stop this pass (cap reached or the sink refused an event)
}

// relayAuditAlerts reads the complete lines appended to dir/events-*.jsonl
// since the cursor and sends each event of relaySeverity or more once, at
// most relayMaxPerPass per pass. It stops early, keeping its place on the
// first unsent line, when ctx is done, the cap is reached or the sink
// refuses an event; nothing is skipped.
func relayAuditAlerts(ctx context.Context, dir, cursorPath string, now time.Time, out AlertSink) (int, error) {
	return relayAlerts(ctx, dir, cursorPath, now, out, auditRelay)
}

// relayAlerts is relayAuditAlerts for the events f selects.
func relayAlerts(ctx context.Context, dir, cursorPath string, now time.Time, out AlertSink, f relayFilter) (int, error) {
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
	p := &relayPass{ctx: ctx, filter: f, now: now, out: out, c: &c}
	present := map[string]bool{}
	var errs []error
	for _, name := range names {
		present[name] = true
		if ctx.Err() != nil || p.stalled {
			continue
		}
		if err := p.file(filepath.Join(dir, name), name); err != nil {
			errs = append(errs, err)
		}
	}
	for name := range c.Offsets {
		if !present[name] {
			delete(c.Offsets, name)
		}
	}
	if p.capped && ctx.Err() == nil {
		// Best effort: if refused, nothing is lost (the cursor has not
		// moved past the pending alerts).
		p.notice("cap_reached", 0)
	}
	c.prune(now)
	if err := saveCursor(cursorPath, c); err != nil {
		errs = append(errs, err)
	}
	if ctx.Err() != nil {
		errs = append(errs, ctx.Err())
	}
	return p.sent, errors.Join(errs...)
}

// notice sends a 1305 notice; it is best effort. n > 0 is reported as a
// count of affected lines.
func (p *relayPass) notice(detail string, n int) {
	f := map[string]string{"detail": detail}
	if n > 0 {
		f["counts"] = "lines=" + strconv.Itoa(n)
	}
	if e, err := events.New(events.EvAlertsDropped, f); err == nil {
		p.out.TryEmit(e)
	}
}

func (p *relayPass) file(path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	off := p.c.Offsets[name]
	if st.Size() < off {
		off = 0 // truncated or replaced
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, relayReadChunk))
	if err != nil {
		return err
	}
	end := bytes.LastIndexByte(b, '\n')
	if end < 0 {
		if len(b) == relayReadChunk {
			// One line longer than a whole chunk: no audit event is that
			// big. Skip to the end of the file rather than stall forever.
			p.c.Offsets[name] = st.Size()
			p.notice("oversized_line", 1)
		}
		return nil
	}
	pos := off
	for _, line := range bytes.Split(b[:end], []byte("\n")) {
		if p.ctx.Err() != nil || p.stalled {
			break
		}
		next := pos + int64(len(line)) + 1
		if !p.line(line) {
			break // keep pos: this line is retried next pass
		}
		pos = next
	}
	p.c.Offsets[name] = pos
	return nil
}

// line handles one JSON line and reports whether it is done with (sent or
// not an alert); false means it must be retried next pass (cap reached or
// the sink refused it).
func (p *relayPass) line(raw []byte) bool {
	var l auditEventLine
	if json.Unmarshal(raw, &l) != nil {
		return true
	}
	t, err := time.Parse(time.RFC3339Nano, l.Time)
	if err != nil || p.now.Sub(t) > relayMaxAge || t.After(p.now.Add(relayMaxSkew)) {
		return true
	}
	// Rebuild from the table: the name is never taken from the file, and
	// unknown IDs are dropped. Fields were already treated for
	// account_names by the audit's bus.
	fields := make(map[string]string, len(l.Fields)+1)
	for k, v := range l.Fields {
		fields[k] = v
	}
	if l.Account != "" {
		fields["user"] = l.Account
	}
	e, err := events.New(l.ID, fields)
	if err != nil {
		return true
	}
	// The audit raises some events at run time (1102 group-only, 1300
	// secrets_missing, ...). Only the audit identity can write this folder,
	// so a higher recorded severity is trusted; a lower one never applies.
	if l.Severity > e.Severity {
		e.Severity = min(l.Severity, relayMaxEventSeverity)
	}
	if p.filter.ids != nil && !p.filter.ids[e.ID] || e.Severity < p.filter.minSev {
		return true
	}
	e.Time = t
	key := relayKey(l)
	if _, dup := p.c.Sent[key]; dup {
		return true
	}
	if p.sent >= relayMaxPerPass {
		p.capped, p.stalled = true, true
		return false
	}
	if !p.out.TryEmit(e) {
		p.stalled = true
		return false
	}
	p.c.Sent[key] = t.Unix()
	p.sent++
	return true
}
