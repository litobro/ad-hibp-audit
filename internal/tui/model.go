package tui

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/litobro/ad-hibp-audit/internal/service"
)

// Tab is one screen of the dashboard.
type Tab int

// The tabs, in footer order.
const (
	TabDashboard Tab = iota
	TabFlagged
	TabHistory
	TabDrift
	TabEvents
	numTabs
)

// RefreshEvery is how often the dashboard asks its Source again.
const RefreshEvery = 5 * time.Second

// maxEvents is how many recent events the Events tab asks for.
const maxEvents = 200

// fetchTimeout bounds one Source call.
const fetchTimeout = 30 * time.Second

// fetchKind names one Source call that refreshes on the tick.
type fetchKind int

const (
	fetchStatus fetchKind = iota
	fetchFlags
	fetchDrift
	fetchHistory
	fetchEvents
	numFetch
)

type (
	tickMsg   time.Time
	statusMsg struct {
		st  service.Status
		err error
	}
	flagsMsg struct {
		rows []service.FlagRow
		err  error
	}
	driftMsg struct {
		v   service.DriftView
		err error
	}
	historyMsg struct {
		rows []HistoryRow
		err  error
	}
	eventsMsg struct {
		rows []EventRow
		err  error
	}
	userMsg struct {
		sam string
		u   service.UserStatus
		err error
	}
)

// Model is the dashboard's state. It is a value: Update returns the next one.
type Model struct {
	src   Source
	run   Runner // runs actions; nil: none
	admin bool
	now   func() time.Time
	tick  func() tea.Cmd
	// timeout bounds one Source call (fetchTimeout).
	timeout time.Duration

	width, height int
	tab           Tab
	help          bool
	quitting      bool
	pending       [numFetch]bool

	status    *service.Status
	statusErr error

	flags     []service.FlagRow
	flagsPart *Partial
	flagsErr  error

	drift    *service.DriftView
	driftErr error

	history     []HistoryRow
	historyPart *Partial
	historyErr  error
	historyRead bool

	events     []EventRow
	eventsPart *Partial
	eventsErr  error

	// Flagged tab.
	query     string
	searching bool
	flagSel   int
	userOpen  bool
	userName  string
	user      *service.UserStatus
	userErr   error

	// History tab.
	histOff int

	// Drift tab.
	driftSel int

	// Events tab.
	idFilter string
	idInput  bool
	idText   string
	minSev   int
	evOff    int

	// Actions (actions.go).
	act      *actState
	actSeq   int
	baseArgs []string
}

// New returns the dashboard model. run is nil when the caller may take no
// actions; admin says the caller is an elevated administrator.
func New(src Source, run Runner, admin bool, now func() time.Time) Model {
	if now == nil {
		now = time.Now
	}
	return Model{
		src: src, run: run, admin: admin, now: now,
		width: 80, height: 24, timeout: fetchTimeout,
		tick: func() tea.Cmd {
			return tea.Tick(RefreshEvery, func(t time.Time) tea.Msg { return tickMsg(t) })
		},
	}
}

// Init implements tea.Model: the first refresh starts at once.
func (m Model) Init() tea.Cmd {
	now := m.now
	return func() tea.Msg { return tickMsg(now()) }
}

// split separates a *Partial (rows usable) from a hard error.
func split(err error) (*Partial, error) {
	var p *Partial
	if errors.As(err, &p) {
		return p, nil
	}
	return nil, err
}

// within runs f with a context that ends after timeout and returns at the
// latest then, with a "no answer" error, even if f ignores its context: a
// hung Source call can never freeze a tab. (The call itself is abandoned;
// it finishes, or not, on its own goroutine.)
func within[T any](timeout time.Duration, f func(ctx context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	type result struct {
		v   T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := f(ctx)
		ch <- result{v, err}
	}()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-ctx.Done():
		var zero T
		return zero, fmt.Errorf("no answer after %v", timeout)
	}
}

func (m *Model) fetch(k fetchKind) tea.Cmd {
	if m.pending[k] || m.src == nil {
		return nil
	}
	m.pending[k] = true
	src, d := m.src, m.timeout
	switch k {
	case fetchStatus:
		return func() tea.Msg { st, err := within(d, src.Status); return statusMsg{st, err} }
	case fetchFlags:
		return func() tea.Msg { r, err := within(d, src.Flags); return flagsMsg{r, err} }
	case fetchDrift:
		return func() tea.Msg { v, err := within(d, src.Drift); return driftMsg{v, err} }
	case fetchHistory:
		return func() tea.Msg { r, err := within(d, src.History); return historyMsg{r, err} }
	case fetchEvents:
		return func() tea.Msg {
			r, err := within(d, func(ctx context.Context) ([]EventRow, error) { return src.Events(ctx, maxEvents) })
			return eventsMsg{r, err}
		}
	}
	return nil
}

// refresh asks again for everything the dashboard shows; History only while
// its tab is open (it reads two databases).
func (m *Model) refresh() tea.Cmd {
	cmds := []tea.Cmd{m.fetch(fetchStatus), m.fetch(fetchFlags), m.fetch(fetchDrift), m.fetch(fetchEvents)}
	if m.tab == TabHistory {
		cmds = append(cmds, m.fetch(fetchHistory))
	}
	return tea.Batch(cmds...)
}

func (m *Model) fetchUser(sam string) tea.Cmd {
	m.userOpen, m.userName, m.user, m.userErr = true, sam, nil, nil
	src, d := m.src, m.timeout
	return func() tea.Msg {
		u, err := within(d, func(ctx context.Context) (service.UserStatus, error) { return src.User(ctx, sam) })
		return userMsg{sam, u, err}
	}
}

// Update implements tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tickMsg:
		cmd := tea.Batch(m.refresh(), m.tick())
		return m, cmd
	case statusMsg:
		m.pending[fetchStatus] = false
		if msg.err != nil {
			m.statusErr = msg.err
		} else {
			st := msg.st
			m.status, m.statusErr = &st, nil
		}
	case flagsMsg:
		m.pending[fetchFlags] = false
		p, err := split(msg.err)
		if err != nil {
			m.flagsErr = err
		} else {
			m.flags, m.flagsPart, m.flagsErr = msg.rows, p, nil
		}
		m.flagSel = clamp(m.flagSel, 0, len(m.filtered())-1)
	case driftMsg:
		m.pending[fetchDrift] = false
		if msg.err != nil {
			m.driftErr = msg.err
		} else {
			v := msg.v
			m.drift, m.driftErr = &v, nil
		}
		if m.drift != nil {
			m.driftSel = clamp(m.driftSel, 0, len(m.drift.Open)-1)
		}
	case historyMsg:
		m.pending[fetchHistory] = false
		p, err := split(msg.err)
		m.historyRead = true
		if err != nil {
			m.history, m.historyPart, m.historyErr = nil, nil, err
		} else {
			m.history, m.historyPart, m.historyErr = msg.rows, p, nil
		}
	case eventsMsg:
		m.pending[fetchEvents] = false
		p, err := split(msg.err)
		if err != nil {
			m.eventsErr = err
		} else {
			m.events, m.eventsPart, m.eventsErr = msg.rows, p, nil
		}
	case userMsg:
		if m.userOpen && msg.sam == m.userName {
			if msg.err != nil {
				m.userErr = msg.err
			} else {
				u := msg.u
				m.user = &u
			}
		}
	case actionDoneMsg:
		return m.actionDone(msg)
	case tea.KeyMsg:
		return m.key(msg)
	}
	return m, nil
}

func (m Model) quit() (tea.Model, tea.Cmd) {
	m.quitting = true
	return m, tea.Quit
}

// key handles one key press: an open action first, then text entry, then
// help, then keys every tab shares, then action keys, then the tab's own
// keys (the user view included).
func (m Model) key(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.act != nil && m.act.stage == stageRunning {
		// A running command finishes as it started: quitting now could
		// stop it half-done (a pause with its ledger row written but the
		// snapshot not refreshed). ctrl+c and q only say so.
		if k.Type == tea.KeyCtrlC || k.String() == "q" {
			st := *m.act
			st.quitAsked = true
			m.act = &st
		}
		return m, nil
	}
	if k.Type == tea.KeyCtrlC {
		return m.quit()
	}
	if m.act != nil {
		return m.actionKey(k)
	}
	if m.searching {
		return m.searchKey(k)
	}
	if m.idInput {
		return m.idKey(k), nil
	}
	s := k.String()
	if m.help {
		switch s {
		case "?", "esc":
			m.help = false
		case "q":
			return m.quit()
		}
		return m, nil
	}
	switch s {
	case "q":
		return m.quit()
	case "?":
		m.help = true
		return m, nil
	case "d", "f", "h", "v", "e":
		return m.switchTab(map[string]Tab{"d": TabDashboard, "f": TabFlagged, "h": TabHistory, "v": TabDrift, "e": TabEvents}[s])
	case "tab":
		return m.switchTab((m.tab + 1) % numTabs)
	case "shift+tab":
		return m.switchTab((m.tab + numTabs - 1) % numTabs)
	}
	if nm, ok := m.openAction(s); ok {
		return nm, nil
	}
	switch m.tab {
	case TabFlagged:
		return m.flaggedKey(s)
	case TabHistory:
		m.histOff = clamp(m.histOff+move(s, m.pageRows()), 0, len(m.history)-1)
	case TabDrift:
		if m.drift != nil {
			m.driftSel = clamp(m.driftSel+move(s, m.pageRows()), 0, len(m.drift.Open)-1)
		}
	case TabEvents:
		switch s {
		case "i":
			m.idInput, m.idText = true, m.idFilter
		case "+", "=":
			m.minSev = min(m.minSev+1, 10)
		case "-":
			m.minSev = max(m.minSev-1, 0)
		default:
			m.evOff = clamp(m.evOff+move(s, m.pageRows()), 0, len(m.filteredEvents())-1)
		}
	}
	return m, nil
}

func (m Model) switchTab(t Tab) (tea.Model, tea.Cmd) {
	m.tab, m.userOpen = t, false
	if t == TabHistory {
		cmd := m.fetch(fetchHistory)
		return m, cmd
	}
	return m, nil
}

// move turns a navigation key into a row offset.
func move(s string, page int) int {
	switch s {
	case "up", "k":
		return -1
	case "down", "j":
		return 1
	case "pgup":
		return -max(page, 1)
	case "pgdown":
		return max(page, 1)
	case "home":
		return -1 << 30
	case "end":
		return 1 << 30
	}
	return 0
}

// pageRows is roughly how many table rows a tab shows.
func (m Model) pageRows() int { return max(m.height-6, 1) }

func clamp(v, lo, hi int) int {
	if hi < lo {
		return lo
	}
	return min(max(v, lo), hi)
}

func (m Model) flaggedKey(s string) (tea.Model, tea.Cmd) {
	if m.userOpen {
		if s == "esc" || s == "backspace" {
			m.userOpen = false
		}
		return m, nil
	}
	rows := m.filtered()
	switch s {
	case "/":
		m.searching = true
	case "esc":
		m.query, m.flagSel = "", 0
	case "enter":
		if m.flagSel < len(rows) {
			cmd := m.fetchUser(rows[m.flagSel].User)
			return m, cmd
		}
	default:
		m.flagSel = clamp(m.flagSel+move(s, m.pageRows()), 0, len(rows)-1)
	}
	return m, nil
}

// searchKey edits the Flagged search. Enter opens the selected match.
func (m Model) searchKey(k tea.KeyMsg) (Model, tea.Cmd) {
	switch k.Type {
	case tea.KeyEsc:
		m.searching, m.query = false, ""
	case tea.KeyEnter:
		m.searching = false
		if rows := m.filtered(); m.flagSel < len(rows) {
			cmd := m.fetchUser(rows[m.flagSel].User)
			return m, cmd
		}
		return m, nil
	case tea.KeyBackspace:
		if r := []rune(m.query); len(r) > 0 {
			m.query = string(r[:len(r)-1])
		}
	case tea.KeyUp, tea.KeyDown:
		m.flagSel = clamp(m.flagSel+move(k.String(), 1), 0, len(m.filtered())-1)
		return m, nil
	case tea.KeySpace:
		m.query += " "
	case tea.KeyRunes:
		m.query += string(k.Runes)
	}
	m.flagSel = 0
	return m, nil
}

// filtered is the Flagged list after the search.
func (m Model) filtered() []service.FlagRow {
	q := strings.ToLower(strings.TrimSpace(m.query))
	if q == "" {
		return m.flags
	}
	var out []service.FlagRow
	for _, f := range m.flags {
		if strings.Contains(strings.ToLower(f.User), q) {
			out = append(out, f)
		}
	}
	return out
}

// idKey edits the Events ID filter: digits and commas; Enter applies,
// Esc clears.
func (m Model) idKey(k tea.KeyMsg) tea.Model {
	switch k.Type {
	case tea.KeyEsc:
		m.idInput, m.idFilter, m.idText = false, "", ""
	case tea.KeyEnter:
		m.idInput, m.idFilter = false, strings.Trim(m.idText, ", ")
	case tea.KeyBackspace:
		if len(m.idText) > 0 {
			m.idText = m.idText[:len(m.idText)-1]
		}
	case tea.KeyRunes:
		for _, r := range k.Runes {
			if r >= '0' && r <= '9' || r == ',' {
				m.idText += string(r)
			}
		}
	}
	m.evOff = 0
	return m
}

// filteredEvents applies the ID and severity filters.
func (m Model) filteredEvents() []EventRow {
	ids := map[int]bool{}
	for _, s := range strings.Split(m.idFilter, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			ids[n] = true
		}
	}
	var out []EventRow
	for _, e := range m.events {
		if e.Severity < m.minSev || len(ids) > 0 && !ids[e.ID] {
			continue
		}
		out = append(out, e)
	}
	return out
}
