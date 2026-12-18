package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/charmbracelet/lipgloss"
)

// fill pads or cuts lines to exactly n.
func fill(lines []string, n int) []string {
	if len(lines) > n {
		return lines[:n]
	}
	for len(lines) < n {
		lines = append(lines, "")
	}
	return lines
}

// count renders a store size: 2.07B, 950.1M, 12.3k.
func count(n uint64) string {
	switch {
	case n >= 1e9:
		return strconv.FormatFloat(float64(n)/1e9, 'f', 2, 64) + "B"
	case n >= 1e6:
		return strconv.FormatFloat(float64(n)/1e6, 'f', 1, 64) + "M"
	case n >= 1e3:
		return strconv.FormatFloat(float64(n)/1e3, 'f', 1, 64) + "k"
	}
	return strconv.FormatUint(n, 10)
}

// age renders seconds as 45s, 31m, 5h or 3d.
func age(s int64) string {
	switch {
	case s < 60:
		return strconv.FormatInt(max(s, 0), 10) + "s"
	case s < 3600:
		return strconv.FormatInt(s/60, 10) + "m"
	case s < 48*3600:
		return strconv.FormatInt(s/3600, 10) + "h"
	}
	return strconv.FormatInt(s/86400, 10) + "d"
}

// short renders a time near now as 15:04 and others as 01-02.
func (m Model) short(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := t.Sub(m.now())
	if d < 0 {
		d = -d
	}
	if d < 24*time.Hour {
		return t.Local().Format("15:04")
	}
	return t.Local().Format("01-02")
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func day(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02")
}

// clean drops control characters (C0, DEL, C1: ESC and CSI included) and
// format characters (Unicode Cf: zero-width spaces and joiners, the
// bidirectional overrides and isolates, the byte order mark), and turns
// tabs, line breaks and the line and paragraph separators into spaces, so
// no text from the service, an event file or the history can move the
// cursor, reorder or hide text, or restyle the screen. Unlike oneLine it
// keeps leading and repeated spaces (layout padding).
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r' || r == 0x2028 || r == 0x2029:
			return ' '
		case r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
}

// trunc cleans s (see clean) and cuts it to w cells, ending a cut string
// with "…". Every cell and line of the screen goes through it.
func trunc(s string, w int) string {
	if w <= 0 {
		return ""
	}
	s = clean(s)
	if lipgloss.Width(s) <= w {
		return s
	}
	var b strings.Builder
	used := 0
	for _, r := range s {
		rw := lipgloss.Width(string(r))
		if used+rw > w-1 {
			break
		}
		b.WriteRune(r)
		used += rw
	}
	return b.String() + "…"
}

// pad cuts or pads s to exactly w cells.
func pad(s string, w int) string {
	s = trunc(s, w)
	if n := w - lipgloss.Width(s); n > 0 {
		s += strings.Repeat(" ", n)
	}
	return s
}

// cols lays cells out in columns of the given widths. The last cell is cut,
// not padded.
func cols(widths []int, cells ...string) string {
	var b strings.Builder
	for i, c := range cells {
		if i > 0 {
			b.WriteString(" ")
		}
		if i == len(cells)-1 {
			b.WriteString(trunc(c, widths[i]))
		} else {
			b.WriteString(pad(c, widths[i]))
		}
	}
	return b.String()
}

// box draws a titled frame w wide and h high around lines; sel (or -1) is
// shown reversed.
func box(title string, lines []string, w, h, sel int) []string {
	if w < 4 || h < 2 {
		return nil
	}
	inner := w - 4
	t := trunc(title, max(w-6, 0))
	top := "┌ " + t + " " + strings.Repeat("─", max(w-4-lipgloss.Width(t), 0)) + "┐"
	if w < 6 {
		top = "┌" + strings.Repeat("─", w-2) + "┐"
	}
	out := []string{top}
	for i := 0; i < h-2; i++ {
		l := ""
		if i < len(lines) {
			l = lines[i]
		}
		l = pad(l, inner)
		if i == sel {
			l = selStyle.Render(l)
		}
		out = append(out, "│ "+l+" │")
	}
	return append(out, "└"+strings.Repeat("─", w-2)+"┘")
}

// beside joins two blocks of lines side by side with one space between.
func beside(a, b []string, aw int) []string {
	n := max(len(a), len(b))
	out := make([]string, n)
	for i := range n {
		l := strings.Repeat(" ", aw)
		if i < len(a) {
			l = a[i]
		}
		if i < len(b) {
			l += " " + b[i]
		}
		out[i] = l
	}
	return out
}

// window returns the rows to show so that sel is visible.
func window(n, sel, rows int) (from, to int) {
	if rows <= 0 || n == 0 {
		return 0, 0
	}
	if n <= rows {
		return 0, n
	}
	from = clamp(sel-rows+1, 0, n-rows)
	return from, from + rows
}

// moreLines renders a *Partial: "(+N more not shown)", then its notes.
func moreLines(p *Partial) []string {
	var out []string
	if p == nil {
		return nil
	}
	if p.More > 0 {
		out = append(out, fmt.Sprintf("(+%d more not shown)", p.More))
	}
	return append(out, p.Notes...)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// shellArg quotes an argument for a Windows command line when it needs it.
func shellArg(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}
