package tui

import (
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
)

var (
	selStyle = lipgloss.NewStyle().Reverse(true)
	tabNames = [numTabs]string{"[D]ashboard", "[F]lagged", "[H]istory", "[V]drift", "[E]vents"}
)

// View implements tea.Model. Every line fits the window: a cell too long for
// its column ends with "…".
func (m Model) View() string {
	if m.quitting {
		return ""
	}
	w, h := max(m.width, 1), max(m.height, 1)
	var body []string
	bh := max(h-2, 0)
	switch {
	case m.act != nil:
		body = m.actionView(w, bh)
	case m.help:
		body = m.helpView(w)
	case m.tab == TabFlagged:
		body = m.flaggedView(w, bh)
	case m.tab == TabHistory:
		body = m.historyView(w, bh)
	case m.tab == TabDrift:
		body = m.driftView(w, bh)
	case m.tab == TabEvents:
		body = m.eventsView(w, bh)
	default:
		body = m.dashboardView(w, bh)
	}
	lines := []string{m.header(w)}
	lines = append(lines, fill(body, bh)...)
	lines = append(lines, m.footer())
	if len(lines) > h {
		// Too short a window: keep the header, then the body.
		lines = lines[:h]
	}
	for i, l := range lines {
		if lipgloss.Width(l) > w {
			lines[i] = lipgloss.NewStyle().MaxWidth(w).Render(l)
		}
	}
	return strings.Join(lines, "\n")
}

func (m Model) header(w int) string {
	parts := []string{"adhibp"}
	if m.statusErr != nil && m.status != nil {
		// The pipe stopped answering: what follows is the last answer.
		parts = append(parts, "STALE")
	}
	if st := m.status; st != nil {
		mode := st.Mode
		if mode == "" {
			mode = "mode unknown"
		}
		parts = append(parts, mode)
		if st.Pause != nil {
			parts = append(parts, "PAUSED")
		}
		if s := st.Store; s != nil {
			parts = append(parts, fmt.Sprintf("store %s (%s)", count(s.Count), age(s.AgeSeconds)))
		} else {
			parts = append(parts, "no store")
		}
		parts = append(parts, "build "+oneLine(st.Version))
	} else {
		parts = append(parts, "status unavailable")
	}
	const right = "? help"
	left := " " + strings.Join(parts, " · ")
	room := w - lipgloss.Width(right) - 2
	if room < 10 {
		return trunc(left, w)
	}
	left = trunc(left, room)
	return left + strings.Repeat(" ", w-lipgloss.Width(left)-lipgloss.Width(right)-1) + right
}

func (m Model) footer() string {
	var b strings.Builder
	b.WriteString(" ")
	for i, n := range tabNames {
		if Tab(i) == m.tab && !m.help {
			b.WriteString(selStyle.Render("»" + n + "«"))
		} else {
			b.WriteString(" " + n + " ")
		}
	}
	b.WriteString("  [q] quit")
	return b.String()
}

func (m Model) dashboardView(w, h int) []string {
	var info []string
	st := m.status
	if m.statusErr != nil {
		l := "status pipe: " + oneLine(m.statusErr.Error())
		if st != nil {
			l += " (showing the last answer)"
		}
		info = append(info, " "+l)
		if errors.Is(m.statusErr, fs.ErrPermission) {
			info = append(info, " access denied: run elevated, or join status_group")
		}
	}
	if st != nil {
		if p := st.Pause; p != nil {
			info = append(info, " "+oneLine(fmt.Sprintf("PAUSED until %s by %s: %s", stamp(p.Until), p.By, p.Reason)))
		}
		var c []string
		if st.Flagged != nil {
			c = append(c, fmt.Sprintf("flagged %d", *st.Flagged))
		}
		if st.CoverageGaps != nil {
			c = append(c, fmt.Sprintf("coverage gaps %d", *st.CoverageGaps))
		}
		if st.CleanRuns != nil {
			c = append(c, fmt.Sprintf("clean runs %d", *st.CleanRuns))
		}
		if !st.LastNightly.IsZero() {
			c = append(c, "last nightly "+stamp(st.LastNightly))
		}
		if len(c) > 0 {
			info = append(info, " "+strings.Join(c, " · "))
		}
		if len(st.Errors) > 0 {
			info = append(info, " "+oneLine("could not read: "+strings.Join(st.Errors, "; ")))
		}
	}
	for i := range info {
		info[i] = trunc(info[i], w)
	}
	r := h - len(info)
	out := info
	if r < 3 {
		return out
	}
	top := r
	if r >= 6 {
		top = (r + 1) / 2
	}
	lw := max((w-1)/2-2, 4)
	rw := max(w-1-lw, 4)
	out = append(out, beside(box("Jobs", m.jobLines(lw-4), lw, top, -1), box(m.flagTitle(), m.flagLines(rw-4), rw, top, -1), lw)...)
	if bottom := r - top; bottom >= 3 {
		dw := min(22, max(w/3, 4))
		ew := max(w-1-dw, 4)
		title, dl := m.driftSummary()
		out = append(out, beside(box(title, dl, dw, bottom, -1), box("Recent events", m.recentEvents(ew-4), ew, bottom, -1), dw)...)
	}
	return out
}

func (m Model) jobLines(inner int) []string {
	if m.status == nil {
		return []string{"no status"}
	}
	var out []string
	res := max(inner-25, 2)
	for _, j := range m.status.Jobs {
		r := oneLine(j.LastResult)
		if j.Running {
			r = "running"
		} else if r == "" {
			r = "-"
		}
		out = append(out, pad(oneLine(j.Name), 7)+" "+pad(m.short(j.LastStart), 5)+" "+pad(r, res)+" next "+m.short(j.Next))
	}
	if len(out) == 0 {
		out = []string{"no jobs"}
	}
	return out
}

func (m Model) flagTitle() string {
	if m.flagsErr != nil && len(m.flags) == 0 && m.flagsPart == nil && (m.status == nil || m.status.Flagged == nil) {
		return "Flagged (?) · f to open"
	}
	n := len(m.flags)
	if m.flagsPart != nil {
		n += m.flagsPart.More
	}
	if m.status != nil && m.status.Flagged != nil {
		n = *m.status.Flagged
	}
	return fmt.Sprintf("Flagged (%d) · f to open", n)
}

func (m Model) deadline(t time.Time) string {
	if !t.IsZero() && t.Before(m.now()) {
		return "expired"
	}
	return day(t)
}

func (m Model) flagLines(inner int) []string {
	var out []string
	if m.flagsErr != nil {
		out = append(out, "flags: "+oneLine(m.flagsErr.Error()))
	}
	for _, f := range m.flags {
		dl := "-"
		switch {
		case f.Deadline.IsZero():
		case f.Deadline.Before(m.now()):
			dl = "expired"
		default:
			dl = "exp " + m.short(f.Deadline)
		}
		out = append(out, cols([]int{max(inner-23, 4), 11, 9}, oneLine(f.User), oneLine(f.Status), dl))
	}
	if len(m.flags) == 0 && m.flagsErr == nil {
		out = append(out, "none")
	}
	return out
}

func (m Model) driftSummary() (string, []string) {
	if m.status == nil || m.status.Drift == nil {
		return "Drift: unknown", []string{"v to open"}
	}
	d := m.status.Drift
	title := "Drift: none"
	if d.Open > 0 {
		title = fmt.Sprintf("Drift: %d open", d.Open)
	}
	lines := []string{"checked " + m.short(d.CheckedAt)}
	if d.Problem != "" {
		lines = append(lines, oneLine(d.Problem))
	}
	return title, lines
}

func (m Model) recentEvents(inner int) []string {
	var out []string
	if m.eventsErr != nil {
		out = append(out, "events: "+oneLine(m.eventsErr.Error()))
	}
	for _, e := range m.events {
		out = append(out, fmt.Sprintf("%s %d %s  %s", m.short(e.Time), e.ID, oneLine(e.Name), oneLine(e.Summary)))
	}
	if len(m.events) == 0 && m.eventsErr == nil {
		out = append(out, "none")
	}
	return out
}

func (m Model) flaggedView(w, h int) []string {
	if m.userOpen {
		return m.userView(w)
	}
	var out []string
	switch {
	case m.searching:
		out = append(out, " / "+oneLine(m.query)+"_")
	case m.query != "":
		out = append(out, " filter: "+oneLine(m.query)+"   / change · esc clear · enter details")
	default:
		out = append(out, " / search · ↑↓ move · enter details")
	}
	if m.flagsErr != nil {
		out = append(out, " flags: "+oneLine(m.flagsErr.Error()))
	}
	inner := w - 2
	widths := []int{max(inner-(14+10+10+8+4), 4), 14, 10, 10, 8}
	out = append(out, " "+cols(widths, "user", "status", "flagged", "deadline", "offences"))
	rows := m.filtered()
	notes := moreLines(m.flagsPart)
	room := max(h-len(out)-len(notes), 0)
	from, to := window(len(rows), m.flagSel, room)
	for i := from; i < to; i++ {
		f := rows[i]
		l := cols(widths, oneLine(f.User), oneLine(f.Status), day(f.FlaggedAt), m.deadline(f.Deadline), strconv.Itoa(f.Offences))
		if i == m.flagSel {
			out = append(out, ">"+selStyle.Render(pad(l, inner)))
		} else {
			out = append(out, " "+l)
		}
	}
	if len(rows) == 0 {
		out = append(out, " no flagged accounts"+map[bool]string{true: " match", false: ""}[m.query != ""])
	}
	for _, n := range notes {
		out = append(out, " "+trunc(oneLine(n), w-1))
	}
	return out
}

func (m Model) userView(w int) []string {
	out := []string{" " + trunc("Account "+oneLine(m.userName), w-1), ""}
	switch {
	case m.userErr != nil:
		out = append(out, " "+trunc("user "+oneLine(m.userName)+": "+oneLine(m.userErr.Error()), w-1))
	case m.user == nil:
		out = append(out, " loading…")
	default:
		u := m.user
		status := u.Status
		if status == "" {
			status = "never flagged"
		}
		kv := [][2]string{{"Status", status}, {"Flagged", yesNo(u.Flagged)}}
		if !u.FlaggedAt.IsZero() {
			kv = append(kv, [2]string{"Flagged at", stamp(u.FlaggedAt)})
		}
		if !u.Deadline.IsZero() {
			d := stamp(u.Deadline)
			if u.Deadline.Before(m.now()) {
				d += " (passed)"
			}
			kv = append(kv, [2]string{"Deadline", d})
		}
		kv = append(kv, [2]string{"Offences", strconv.Itoa(u.Offences)})
		if u.PasswordChanged {
			kv = append(kv, [2]string{"Password", "changed since the flag, not yet re-checked"})
		}
		if u.MustChange {
			kv = append(kv, [2]string{"Sign-in", "must change the password at next sign-in"})
		}
		if u.Cleared {
			kv = append(kv, [2]string{"Cleared", oneLine(u.CloseReason)})
		}
		for _, p := range kv {
			out = append(out, " "+pad(p[0], 11)+" "+trunc(oneLine(p[1]), max(w-13, 1)))
		}
	}
	return append(out, "", " esc back")
}

func (m Model) historyView(w, h int) []string {
	inner := w - 2
	if m.historyErr != nil {
		return []string{" " + trunc(oneLine(m.historyErr.Error()), inner)}
	}
	if !m.historyRead {
		return []string{" loading…"}
	}
	if len(m.history) == 0 {
		return []string{" no config history yet (run adhibp apply)"}
	}
	widths := []int{16, 16, 13, max(inner-(16+16+13+10+4), 4), 10}
	out := []string{" " + cols(widths, "time", "caller", "kind", "reason", "build")}
	notes := moreLines(m.historyPart)
	room := max(h-1-len(notes), 0)
	from, to := m.histOff, min(m.histOff+room, len(m.history))
	for _, r := range m.history[min(from, to):to] {
		out = append(out, " "+cols(widths, stamp(r.Time), oneLine(r.Caller), oneLine(r.Kind), oneLine(r.Reason), oneLine(r.Build)))
	}
	for _, n := range notes {
		out = append(out, " "+trunc(oneLine(n), inner))
	}
	return out
}

// driftValue shows an expected or found value: "(admin only)" when the
// service redacted it for a caller who is not an administrator, "(empty)"
// for a value that is really empty.
func (m Model) driftValue(s string) string {
	if m.drift.Redacted {
		return "(admin only)"
	}
	if s != "" {
		return oneLine(s)
	}
	return "(empty)"
}

func (m Model) driftView(w, h int) []string {
	inner := w - 2
	var out []string
	if m.driftErr != nil {
		out = append(out, " "+trunc("drift: "+oneLine(m.driftErr.Error()), inner))
	}
	d := m.drift
	if d == nil {
		if m.driftErr == nil {
			out = append(out, " loading…")
		}
		return out
	}
	out = append(out, " "+trunc(fmt.Sprintf("checked %s · config version %d", stamp(d.CheckedAt), d.Version), inner))
	if d.Problem != "" {
		out = append(out, " "+trunc("problem: "+oneLine(d.Problem), inner))
	}
	if len(d.Open) == 0 && d.Truncated == 0 {
		return append(out, " no drift: AD and this host match the applied config")
	}
	widths := []int{max(inner-(28+16+2), 4), 28, 16}
	out = append(out, " "+cols(widths, "object", "attribute", "first seen"))
	var tail []string
	if d.Truncated > 0 {
		tail = append(tail, fmt.Sprintf(" (+%d more not shown)", d.Truncated))
	}
	var detail []string
	if m.driftSel < len(d.Open) {
		f := d.Open[m.driftSel]
		detail = []string{
			"",
			" " + trunc("Expected: "+m.driftValue(f.Expected), inner),
			" " + trunc("Found:    "+m.driftValue(f.Found), inner),
			"",
			" Run in an elevated prompt:",
			"   adhibp drift revert -m <reason>",
			"   " + trunc("adhibp drift adopt "+shellArg(oneLine(f.Object))+" "+shellArg(oneLine(f.Attribute))+" -m <reason>", inner-2),
		}
	}
	room := max(h-len(out)-len(tail)-len(detail), 1)
	from, to := window(len(d.Open), m.driftSel, room)
	for i := from; i < to; i++ {
		f := d.Open[i]
		l := cols(widths, oneLine(f.Object), oneLine(f.Attribute), stamp(f.FirstSeen))
		if i == m.driftSel {
			out = append(out, ">"+selStyle.Render(pad(l, inner)))
		} else {
			out = append(out, " "+l)
		}
	}
	out = append(out, tail...)
	return append(out, detail...)
}

func (m Model) eventsView(w, h int) []string {
	inner := w - 2
	var f []string
	if m.idInput {
		f = append(f, "id: "+oneLine(m.idText)+"_ (enter apply · esc clear)")
	} else if m.idFilter != "" {
		f = append(f, "id "+oneLine(m.idFilter))
	}
	if m.minSev > 0 {
		f = append(f, "severity ≥ "+strconv.Itoa(m.minSev))
	}
	head := " filter: none"
	if len(f) > 0 {
		head = " filter: " + strings.Join(f, " · ")
	}
	out := []string{trunc(head+"   i id · + - severity", w)}
	if m.eventsErr != nil {
		out = append(out, " "+trunc("events: "+oneLine(m.eventsErr.Error()), inner))
	}
	widths := []int{14, 5, 3, 18, max(inner-(14+5+3+18+4), 4)}
	out = append(out, " "+cols(widths, "time", "id", "sev", "name", "details"))
	rows := m.filteredEvents()
	notes := moreLines(m.eventsPart)
	room := max(h-len(out)-len(notes), 0)
	from := min(m.evOff, len(rows))
	to := min(from+room, len(rows))
	for _, e := range rows[from:to] {
		out = append(out, " "+cols(widths, e.Time.Local().Format("01-02 15:04:05"), strconv.Itoa(e.ID), strconv.Itoa(e.Severity), oneLine(e.Name), oneLine(e.Summary)))
	}
	if len(rows) == 0 {
		out = append(out, " no events")
	}
	for _, n := range notes {
		out = append(out, " "+trunc(oneLine(n), inner))
	}
	return out
}

func (m Model) helpView(w int) []string {
	lines := []string{
		"Keys",
		"  d f h v e    Dashboard, Flagged, History, Drift, Events",
		"  tab          next tab",
		"  ↑ ↓ PgUp PgDn move in a list",
		"  /            search flagged accounts",
		"  enter        open the selected account",
		"  esc          back, or clear a search or filter",
		"  i  + -       events: filter by ID, raise or lower the minimum severity",
		"  ?            close this help",
		"  q  ctrl+c    quit",
		"",
		"The screens refresh every 5 seconds.",
	}
	if m.actionsOn() {
		lines = append(lines, actionHelp()...)
	} else {
		lines = append(lines, "This view is read-only: make changes with adhibp commands in an elevated prompt.")
	}
	for i, l := range lines {
		lines[i] = " " + trunc(l, w-1)
	}
	return lines
}
