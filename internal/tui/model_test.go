package tui

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/litobro/ad-hibp-audit/internal/service"
)

var testNow = time.Date(2026, 12, 10, 12, 30, 0, 0, time.Local)

func at(day, hour, min int) time.Time {
	return time.Date(2026, 12, day, hour, min, 0, 0, time.Local)
}

// fakeSource answers from fields and counts calls.
type fakeSource struct {
	mu          sync.Mutex
	status      service.Status
	statusErr   error
	flags       []service.FlagRow
	flagsErr    error
	users       map[string]service.UserStatus
	drift       service.DriftView
	driftErr    error
	history     []HistoryRow
	historyErr  error
	events      []EventRow
	eventsErr   error
	statusCalls int
	userCalls   []string
}

func (f *fakeSource) Status(context.Context) (service.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusCalls++
	return f.status, f.statusErr
}

func (f *fakeSource) Flags(context.Context) ([]service.FlagRow, error) { return f.flags, f.flagsErr }

func (f *fakeSource) User(_ context.Context, sam string) (service.UserStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.userCalls = append(f.userCalls, sam)
	u, ok := f.users[sam]
	if !ok {
		return service.UserStatus{}, errors.New("no such user")
	}
	return u, nil
}

func (f *fakeSource) Drift(context.Context) (service.DriftView, error) { return f.drift, f.driftErr }

func (f *fakeSource) History(context.Context) ([]HistoryRow, error) { return f.history, f.historyErr }

func (f *fakeSource) Events(context.Context, int) ([]EventRow, error) { return f.events, f.eventsErr }

func intp(n int) *int { return &n }

func sampleSource() *fakeSource {
	return &fakeSource{
		status: service.Status{
			Version: "1.4.0 (e41cdaa)",
			Now:     testNow,
			Mode:    "enforced",
			Jobs: []service.JobStatus{
				{Name: "sync", LastStart: at(10, 12, 21), LastEnd: at(10, 12, 21), LastResult: "ok", Next: at(10, 13, 0)},
				{Name: "audit", LastStart: at(10, 12, 22), LastEnd: at(10, 12, 22), LastResult: "ok", Next: at(11, 1, 30)},
				{Name: "hashes", LastStart: at(10, 11, 53), LastEnd: at(10, 11, 53), LastResult: "ok", Next: at(11, 0, 15)},
			},
			Store:     &service.StoreStatus{Version: "2026-12-10", Count: 2_070_000_000, AgeSeconds: 31 * 60},
			Flagged:   intp(2),
			CleanRuns: intp(3),
			Pause:     &service.PauseInfo{Since: at(10, 9, 0), Until: at(12, 18, 0), By: `CORP\bob`, Reason: "maintenance"},
			Drift:     &service.DriftSummary{Open: 1, CheckedAt: at(10, 12, 0)},
		},
		flags: []service.FlagRow{
			{User: "alice", Status: "flagged", FlaggedAt: at(8, 10, 0), Deadline: at(22, 10, 0), Offences: 2},
			{User: "bob", Status: "privileged", FlaggedAt: at(1, 10, 0), Deadline: at(5, 10, 0), Offences: 1},
		},
		users: map[string]service.UserStatus{
			"alice": {User: "alice", Flagged: true, Status: "flagged", FlaggedAt: at(8, 10, 0), Deadline: at(22, 10, 0), Offences: 2},
		},
		drift: service.DriftView{CheckedAt: at(10, 12, 0), Version: 4, Open: []service.DriftRow{
			{Object: "adhibp-pso", Attribute: "msDS-MinimumPasswordLength", Expected: "15", Found: "8", FirstSeen: at(10, 11, 0)},
		}},
		history: []HistoryRow{
			{Time: at(9, 14, 0), Caller: `CORP\alice`, Kind: "apply", Reason: "raise min length", Build: "1.4.0"},
		},
		events: []EventRow{
			{Time: at(10, 12, 22), ID: 1001, Severity: 3, Name: "audit end", Summary: "errors=0 scanned=6655"},
			{Time: at(10, 12, 25), ID: 1900, Severity: 5, Name: "admin action", Summary: "action=pause"},
			{Time: at(10, 12, 28), ID: 2001, Severity: 8, Name: "sync failed", Summary: "error=timeout"},
		},
	}
}

// run executes cmd and everything it leads to synchronously, feeding each
// message back into the model. Ticks are disabled by newTestModel.
func run(t *testing.T, m Model, cmd tea.Cmd) Model {
	t.Helper()
	queue := []tea.Cmd{cmd}
	for n := 0; len(queue) > 0; n++ {
		if n > 1000 {
			t.Fatal("command loop does not settle")
		}
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		msg := c()
		switch msg := msg.(type) {
		case nil:
		case tea.BatchMsg:
			queue = append(queue, msg...)
		case tea.QuitMsg:
			t.Fatalf("model quit unexpectedly")
		default:
			nm, next := m.Update(msg)
			m = nm.(Model)
			queue = append(queue, next)
		}
	}
	return m
}

func newTestModel(t *testing.T, src *fakeSource, admin bool) Model {
	t.Helper()
	m := New(src, nil, admin, func() time.Time { return testNow })
	m.tick = func() tea.Cmd { return nil }
	return run(t, m, m.Init())
}

func key(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "backspace":
		return tea.KeyMsg{Type: tea.KeyBackspace}
	case "ctrl+c":
		return tea.KeyMsg{Type: tea.KeyCtrlC}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func press(t *testing.T, m Model, keys ...string) Model {
	t.Helper()
	for _, k := range keys {
		nm, cmd := m.Update(key(k))
		m = run(t, nm.(Model), cmd)
	}
	return m
}

func typeText(t *testing.T, m Model, s string) Model {
	t.Helper()
	for _, r := range s {
		m = press(t, m, string(r))
	}
	return m
}

func wantIn(t *testing.T, view string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(view, s) {
			t.Errorf("view lacks %q:\n%s", s, view)
		}
	}
}

func wantNotIn(t *testing.T, view string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if strings.Contains(view, s) {
			t.Errorf("view has %q:\n%s", s, view)
		}
	}
}

func TestDashboardShowsModePauseBuildStore(t *testing.T) {
	m := newTestModel(t, sampleSource(), false)
	v := m.View()
	wantIn(t, v, "enforced", "PAUSED until 2026-12-12 18:00", `CORP\bob`, "maintenance",
		"build 1.4.0 (e41cdaa)", "store 2.07B (31m)",
		"sync", "12:21", "next 13:00", "audit", "12:22", "next 01:30", "hashes", "11:53", "next 00:15",
		"Drift: 1 open", "Flagged (2)", "alice", "1001", "audit end")
}

func TestTabsSwitch(t *testing.T) {
	m := newTestModel(t, sampleSource(), false)
	wantIn(t, m.View(), "»[D]ashboard«")
	for _, c := range []struct {
		key, marker string
		tab         Tab
	}{
		{"f", "»[F]lagged«", TabFlagged},
		{"h", "»[H]istory«", TabHistory},
		{"v", "»[V]drift«", TabDrift},
		{"e", "»[E]vents«", TabEvents},
		{"d", "»[D]ashboard«", TabDashboard},
	} {
		m = press(t, m, c.key)
		if m.tab != c.tab {
			t.Fatalf("key %s: tab %v, want %v", c.key, m.tab, c.tab)
		}
		v := m.View()
		wantIn(t, v, c.marker)
		if strings.Count(v, "»") != 1 {
			t.Fatalf("key %s: more than one tab highlighted:\n%s", c.key, v)
		}
	}
}

func TestFlaggedSearchAndEnter(t *testing.T) {
	src := sampleSource()
	m := newTestModel(t, src, false)
	m = press(t, m, "f")
	wantIn(t, m.View(), "alice", "bob")
	m = press(t, m, "/")
	m = typeText(t, m, "ali")
	v := m.View()
	wantIn(t, v, "alice", "/ ali")
	wantNotIn(t, v, "bob")
	m = press(t, m, "enter")
	if len(src.userCalls) != 1 || src.userCalls[0] != "alice" {
		t.Fatalf("User calls = %v", src.userCalls)
	}
	v = m.View()
	wantIn(t, v, "alice", "Deadline", "2026-12-22 10:00", "Offences", "2")
	// Esc goes back to the filtered list.
	m = press(t, m, "esc")
	wantIn(t, m.View(), "alice")
	wantNotIn(t, m.View(), "Deadline")
}

func TestFlaggedTruncatedAndExpired(t *testing.T) {
	src := sampleSource()
	src.flagsErr = &Partial{More: 7}
	m := newTestModel(t, src, false)
	m = press(t, m, "f")
	wantIn(t, m.View(), "(+7 more not shown)", "expired")
}

func TestHistoryTabNonAdmin(t *testing.T) {
	src := sampleSource()
	src.history, src.historyErr = nil, ErrHistoryNeedsAdmin
	m := newTestModel(t, src, false)
	m = press(t, m, "h")
	wantIn(t, m.View(), "history needs an elevated administrator")
}

func TestHistoryTabRows(t *testing.T) {
	m := newTestModel(t, sampleSource(), true)
	m = press(t, m, "h")
	wantIn(t, m.View(), "2026-12-09 14:00", `CORP\alice`, "apply", "raise min length", "1.4.0")
}

func TestDriftTabShowsCommands(t *testing.T) {
	m := newTestModel(t, sampleSource(), false)
	m = press(t, m, "v")
	wantIn(t, m.View(), "adhibp-pso", "msDS-MinimumPasswordLength", "15", "8",
		"adhibp drift revert -m <reason>",
		"adhibp drift adopt adhibp-pso msDS-MinimumPasswordLength -m <reason>")
}

func TestDriftTabAdminOnlyAndTruncated(t *testing.T) {
	src := sampleSource()
	src.drift.Open = []service.DriftRow{{Object: `C:\Program Data\adhibp`, Attribute: "reparse point", FirstSeen: at(10, 11, 0)}}
	src.drift.Truncated = 4
	src.drift.Redacted = true
	m := newTestModel(t, src, false)
	m = press(t, m, "v")
	wantIn(t, m.View(), "(admin only)", "(+4 more not shown)",
		`adhibp drift adopt "C:\Program Data\adhibp" "reparse point" -m <reason>`)
	// Not redacted (an administrator's view): an empty value is empty,
	// whoever runs the dashboard.
	src.drift.Redacted = false
	for _, admin := range []bool{true, false} {
		m = newTestModel(t, src, admin)
		m = press(t, m, "v")
		wantIn(t, m.View(), "Expected: (empty)", "Found:    (empty)")
		wantNotIn(t, m.View(), "(admin only)")
	}
}

func TestEventsFilter(t *testing.T) {
	m := newTestModel(t, sampleSource(), false)
	m = press(t, m, "e")
	wantIn(t, m.View(), "1001", "1900", "2001")
	m = press(t, m, "i")
	m = typeText(t, m, "1900")
	m = press(t, m, "enter")
	v := m.View()
	wantIn(t, v, "admin action", "id 1900")
	wantNotIn(t, v, "audit end", "sync failed")
	// Clear the ID filter, then raise the minimum severity to 6.
	m = press(t, m, "i", "esc")
	wantIn(t, m.View(), "audit end", "sync failed")
	for range 6 {
		m = press(t, m, "+")
	}
	v = m.View()
	wantIn(t, v, "sync failed", "severity ≥ 6")
	wantNotIn(t, v, "audit end", "admin action")
	m = press(t, m, "-")
	if m.minSev != 5 {
		t.Fatalf("minSev = %d", m.minSev)
	}
}

func TestEventsSkippedFolderNamed(t *testing.T) {
	src := sampleSource()
	src.eventsErr = &Partial{Notes: []string{`could not read C:\ProgramData\adhibp\events\cli: access denied`}}
	m := newTestModel(t, src, false)
	m = press(t, m, "e")
	wantIn(t, m.View(), "1001", `could not read C:\ProgramData\adhibp\events\cli`)
}

func TestRefreshTick(t *testing.T) {
	src := sampleSource()
	m := newTestModel(t, src, false)
	before := src.statusCalls
	nm, cmd := m.Update(tickMsg(testNow))
	m = run(t, nm.(Model), cmd)
	if src.statusCalls != before+1 {
		t.Fatalf("status calls %d, want %d", src.statusCalls, before+1)
	}
	src.status.Mode = "audit-only"
	nm, cmd = m.Update(tickMsg(testNow))
	m = run(t, nm.(Model), cmd)
	wantIn(t, m.View(), "audit-only")
}

func TestRefreshSkipsWhileInFlight(t *testing.T) {
	src := sampleSource()
	m := newTestModel(t, src, false)
	nm, _ := m.Update(tickMsg(testNow)) // the fetch is never run
	m = nm.(Model)
	_, cmd := m.Update(tickMsg(testNow))
	before := src.statusCalls
	run(t, m, cmd)
	if src.statusCalls != before {
		t.Fatalf("a second status fetch started while the first was in flight")
	}
}

func TestSourceErrorStaysUp(t *testing.T) {
	src := sampleSource()
	src.statusErr = errors.New("pipe busy")
	m := newTestModel(t, src, false)
	wantIn(t, m.View(), "status pipe: pipe busy")
	if m.quitting {
		t.Fatal("model quit on a source error")
	}
	nm, cmd := m.Update(key("q"))
	if m = nm.(Model); !m.quitting || cmd == nil {
		t.Fatal("q did not quit")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("q did not quit")
	}
}

func TestQuitKeys(t *testing.T) {
	m := newTestModel(t, sampleSource(), false)
	_, cmd := m.Update(key("ctrl+c"))
	if cmd == nil {
		t.Fatal("ctrl+c returned no command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("ctrl+c did not quit")
	}
	// q while typing a search is text, not quit.
	m = press(t, m, "f", "/", "q")
	if m.quitting {
		t.Fatal("q in search quit")
	}
}

func checkFits(t *testing.T, name, v string, w, h int) {
	t.Helper()
	lines := strings.Split(v, "\n")
	if len(lines) > h {
		t.Errorf("%s: %d lines, max %d:\n%s", name, len(lines), h, v)
	}
	for i, l := range lines {
		if lipgloss.Width(l) > w {
			t.Errorf("%s: line %d is %d wide: %q", name, i, lipgloss.Width(l), l)
		}
	}
}

func TestViewFits80x24(t *testing.T) {
	long := strings.Repeat("n", 60)
	reason := strings.Repeat("why ", 50)
	src := sampleSource()
	src.status.Version = "1.4.0-" + strings.Repeat("b", 60)
	src.status.Pause.Reason = reason
	src.status.Pause.By = `CORP\` + long
	src.status.Jobs[0].LastResult = "failed: " + reason
	src.status.Errors = []string{reason}
	src.flags = nil
	for i := range 40 {
		src.flags = append(src.flags, service.FlagRow{User: long + string(rune('a'+i%26)), Status: "flagged", FlaggedAt: at(8, 1, 0), Deadline: at(22, 1, 0), Offences: i})
	}
	src.users = map[string]service.UserStatus{src.flags[0].User: {User: src.flags[0].User, Status: "closed", CloseReason: reason}}
	src.drift.Open = []service.DriftRow{{Object: long, Attribute: long, Expected: reason, Found: reason, FirstSeen: at(10, 1, 0)}}
	src.drift.Problem = reason
	for i := range 40 {
		src.history = append(src.history, HistoryRow{Time: at(9, 1, i), Caller: `CORP\` + long, Kind: "apply", Reason: reason, Build: "1.4.0"})
		src.events = append(src.events, EventRow{Time: at(10, 1, i), ID: 1001, Severity: 3, Name: long, Summary: reason})
	}
	src.eventsErr = &Partial{Notes: []string{"could not read " + long + ": " + reason, "could not read " + long}}
	m := newTestModel(t, src, false)
	for _, size := range []tea.WindowSizeMsg{{Width: 80, Height: 24}, {Width: 100, Height: 30}, {Width: 40, Height: 10}} {
		nm, _ := m.Update(size)
		m = nm.(Model)
		for _, k := range []string{"d", "f", "h", "v", "e"} {
			m = press(t, m, k)
			v := m.View()
			checkFits(t, k, v, size.Width, size.Height)
			if size.Width == 80 && !strings.Contains(v, "…") {
				t.Errorf("%s: no overlong cell ends with …:\n%s", k, v)
			}
		}
		m = press(t, m, "f", "enter")
		checkFits(t, "user view", m.View(), size.Width, size.Height)
		m = press(t, m, "esc", "?")
		checkFits(t, "help", m.View(), size.Width, size.Height)
		m = press(t, m, "?")
	}
}

func TestNoActionsWithoutRunner(t *testing.T) {
	src := sampleSource()
	m := newTestModel(t, src, false)
	for _, tab := range []string{"d", "f", "v"} {
		m = press(t, m, tab)
		before := m.View()
		for _, k := range []string{"u", "x", "p", "r", "n", "a", "o", "s"} {
			nm, cmd := m.Update(key(k))
			if cmd != nil {
				if msg := cmd(); msg != nil {
					t.Fatalf("tab %s key %s: command returned %T", tab, k, msg)
				}
			}
			m = nm.(Model)
		}
		if after := m.View(); after != before {
			t.Fatalf("tab %s: action keys changed the view:\n%s\n---\n%s", tab, before, after)
		}
	}
	if len(src.userCalls) != 0 {
		t.Fatalf("user calls %v", src.userCalls)
	}
	m = press(t, m, "?")
	// The header shows the enforcement mode; the help below it lists no actions.
	v := strings.SplitN(m.View(), "\n", 2)[1]
	wantIn(t, v, "read-only")
	wantNotIn(t, v, "unflag", "exception", "pause", "resume", "enforce", "run ")
}

// TestNoControlCharactersReachTheScreen: text from the pipe, event files and
// history cannot inject terminal escapes or other control characters.
func TestNoControlCharactersReachTheScreen(t *testing.T) {
	const evil = "x\x1b[2J\x1b]0;owned\x07\x9b31m\u009b32m\r\n\x00\x7f\u2028\u2029\u200b\u200f\u202e\u2066\u2069\ufeffy"
	src := sampleSource()
	src.status.Version += evil
	src.status.Mode += evil
	src.status.Pause.By += evil
	src.status.Pause.Reason += evil
	src.status.Jobs[0].Name += evil
	src.status.Jobs[0].LastResult += evil
	src.status.Errors = []string{evil}
	src.status.Drift.Problem = evil
	evilUser := "alice" + evil
	src.flags[0].User = evilUser
	src.flags[0].Status += evil
	src.users = map[string]service.UserStatus{evilUser: {User: evilUser, Status: evil, Cleared: true, CloseReason: evil}}
	src.drift.Problem = evil
	src.drift.Open[0].Object += evil
	src.drift.Open[0].Attribute += evil
	src.drift.Open[0].Expected += evil
	src.drift.Open[0].Found += evil
	src.history[0].Caller += evil
	src.history[0].Kind += evil
	src.history[0].Reason += evil
	src.history[0].Build += evil
	src.events[0].Name += evil
	src.events[0].Summary += evil
	src.eventsErr = &Partial{Notes: []string{evil}}
	src.flagsErr = &Partial{More: 1, Notes: []string{evil}}
	check := func(name, v string) {
		t.Helper()
		// A raw 0x9b byte (8-bit CSI) must not survive either.
		if i := strings.IndexAny(v, "\x1b\x07"); i >= 0 || strings.IndexByte(v, 0x9b) >= 0 {
			t.Fatalf("%s: escape byte on screen:\n%q", name, v)
		}
		for _, r := range v {
			if r != '\n' && (r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r)) {
				t.Fatalf("%s: control character %U on screen:\n%q", name, r, v)
			}
		}
	}
	m := newTestModel(t, src, false)
	for _, k := range []string{"d", "f", "h", "v", "e"} {
		m = press(t, m, k)
		check(k, m.View())
	}
	// The user view, its error, and a search typed with control characters.
	m = press(t, m, "f", "enter")
	check("user view", m.View())
	delete(src.users, evilUser)
	m = press(t, m, "esc", "enter")
	check("user error", m.View())
	m = press(t, m, "esc", "/")
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("\x1b[2J")})
	check("search", nm.(Model).View())
	// Errors that are not Partial.
	src.statusErr, src.flagsErr, src.driftErr, src.eventsErr = errors.New(evil), errors.New(evil), errors.New(evil), errors.New(evil)
	src.historyErr = errors.New(evil)
	nm, cmd := m.Update(tickMsg(testNow))
	m = run(t, nm.(Model), cmd)
	for _, k := range []string{"d", "f", "h", "v", "e"} {
		m = press(t, m, "esc", k)
		check(k+" error", m.View())
	}
}

// hangSource never answers Status and ignores its context.
type hangSource struct {
	*fakeSource
	release chan struct{}
}

func (h *hangSource) Status(context.Context) (service.Status, error) {
	<-h.release
	return service.Status{}, errors.New("released")
}

// TestHungSourceTimesOut: a Source call that never returns (and ignores its
// context) ends in an error the tab shows after the fetch timeout; the
// last good status is marked stale and other tabs keep loading.
func TestHungSourceTimesOut(t *testing.T) {
	fs := sampleSource()
	m := newTestModel(t, fs, true) // a good status first
	hs := &hangSource{fakeSource: fs, release: make(chan struct{})}
	t.Cleanup(func() { close(hs.release) })
	m.src = hs
	m.timeout = 50 * time.Millisecond
	start := time.Now()
	nm, cmd := m.Update(tickMsg(testNow))
	m = run(t, nm.(Model), cmd)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("tick took %v", d)
	}
	v := m.View()
	wantIn(t, v, "status pipe: no answer after 50ms", "STALE", "enforced")
	if m.pending[fetchStatus] {
		t.Fatal("status still marked in flight")
	}
	m = press(t, m, "h")
	wantIn(t, m.View(), "raise min length")
	// The next tick asks again.
	nm, cmd = m.Update(tickMsg(testNow))
	m = press(t, run(t, nm.(Model), cmd), "d")
	wantIn(t, m.View(), "no answer after 50ms")
}
