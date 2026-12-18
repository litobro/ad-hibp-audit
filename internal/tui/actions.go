package tui

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Field is one input of an action's form.
type Field struct {
	Name, Prompt string
	Required     bool
	// Check makes the field a checkbox (space toggles it); its value is
	// "yes" when ticked and "" otherwise.
	Check bool
}

// Action is an admin action: a form whose values become one adhibp command
// line. Args returns the argument vector, never a joined string.
type Action struct {
	Key    string
	Title  string
	Fields []Field
	Args   func(values map[string]string) []string
	// selected: the key works only on the Flagged tab with an account
	// selected (or open), which fills the user field.
	selected bool
}

var (
	userField   = Field{Name: "user", Prompt: "account (sAMAccountName)", Required: true}
	reasonField = Field{Name: "reason", Prompt: "reason", Required: true}
)

// Actions is the table of admin actions, in help order.
func Actions() []Action {
	runJob := func(key, job string) Action {
		a := Action{Key: key, Title: "Run " + job + " now", Fields: []Field{reasonField},
			Args: func(v map[string]string) []string { return []string{"run", job, "-m", v["reason"]} }}
		if job == "audit" {
			a.Fields = []Field{{Name: "outside", Prompt: "even outside audit.window", Check: true}, reasonField}
			a.Args = func(v map[string]string) []string {
				args := []string{"run", job, "-m", v["reason"]}
				if v["outside"] != "" {
					args = append(args, "--outside-window")
				}
				return args
			}
		}
		return a
	}
	return []Action{
		{Key: "u", Title: "Unflag an account", selected: true, Fields: []Field{userField, reasonField},
			Args: func(v map[string]string) []string { return []string{"unflag", v["user"], "-m", v["reason"]} }},
		{Key: "x", Title: "Add an exception", Fields: []Field{
			userField,
			{Name: "owner", Prompt: "owner (who owns the risk)", Required: true},
			{Name: "reason", Prompt: "reason (why the account is exempt)", Required: true},
			{Name: "expires", Prompt: "expires (YYYY-MM-DD or 90d)", Required: true},
		}, Args: func(v map[string]string) []string {
			return []string{"exception", "add", v["user"], "--owner", v["owner"], "--reason", v["reason"], "--expires", v["expires"]}
		}},
		{Key: "X", Title: "Extend an exception", Fields: []Field{
			userField, {Name: "expires", Prompt: "new expiry (YYYY-MM-DD or 90d)", Required: true}, reasonField,
		}, Args: func(v map[string]string) []string {
			return []string{"exception", "extend", v["user"], "--expires", v["expires"], "-m", v["reason"]}
		}},
		{Key: "R", Title: "Remove an exception", Fields: []Field{userField, reasonField},
			Args: func(v map[string]string) []string {
				return []string{"exception", "remove", v["user"], "-m", v["reason"]}
			}},
		{Key: "p", Title: "Pause enforcement", Fields: []Field{
			{Name: "duration", Prompt: "duration (90m, 36h, 2d; at most 7d)", Required: true}, reasonField,
		}, Args: func(v map[string]string) []string { return []string{"pause", v["duration"], "-m", v["reason"]} }},
		{Key: "P", Title: "Resume enforcement", Fields: []Field{reasonField},
			Args: func(v map[string]string) []string { return []string{"resume", "-m", v["reason"]} }},
		{Key: "o", Title: "Set the enforcement mode", Fields: []Field{
			{Name: "mode", Prompt: "mode (on, off or auto)", Required: true}, reasonField,
		}, Args: func(v map[string]string) []string { return []string{"enforce", v["mode"], "-m", v["reason"]} }},
		runJob("s", "sync"),
		runJob("a", "audit"),
		runJob("H", "hashes"),
	}
}

// positional fields are command arguments rather than option values: one
// starting with "-" would be read as an option.
var positional = map[string]bool{"user": true, "duration": true, "mode": true}

type actStage int

const (
	stageForm actStage = iota
	stageConfirm
	stageRunning
	stageResult
)

// actState is an open action: its form, confirmation or result.
type actState struct {
	action Action
	values map[string]string
	focus  int
	err    string
	stage  actStage
	args   []string
	output string
	code   int
	seq    int
	// quitAsked records ctrl+c or q pressed while the command ran.
	quitAsked bool
}

type actionDoneMsg struct {
	seq    int
	output string
	code   int
}

// WithBaseArgs returns m with args appended to every action's command line
// (the --root and --config the dashboard was started with), shown on the
// confirmation screen like the rest.
func (m Model) WithBaseArgs(args []string) Model {
	m.baseArgs = append([]string(nil), args...)
	return m
}

// actionsOn says whether action keys work: only for an elevated
// administrator with a runner.
func (m Model) actionsOn() bool { return m.admin && m.run != nil }

// selectedUser is the account the Flagged tab points at, or "".
func (m Model) selectedUser() string {
	if m.tab != TabFlagged {
		return ""
	}
	if m.userOpen {
		return m.userName
	}
	if rows := m.filtered(); m.flagSel < len(rows) {
		return rows[m.flagSel].User
	}
	return ""
}

// openAction opens the form of the action bound to s, if any.
func (m Model) openAction(s string) (Model, bool) {
	if !m.actionsOn() {
		return m, false
	}
	for _, a := range Actions() {
		if a.Key != s {
			continue
		}
		sel := m.selectedUser()
		if a.selected && sel == "" {
			return m, false
		}
		st := &actState{action: a, values: map[string]string{}, seq: m.actSeq + 1}
		m.actSeq++
		if sel != "" {
			st.values["user"] = sel
		}
		if a.selected {
			// The account is the selection: start at the next field.
			for i, f := range a.Fields {
				if f.Name != "user" {
					st.focus = i
					break
				}
			}
		}
		m.act = st
		return m, true
	}
	return m, false
}

// validate checks the form; it returns the first problem.
func validate(a Action, v map[string]string) string {
	for _, f := range a.Fields {
		if f.Check {
			continue
		}
		s := v[f.Name]
		label := f.Name
		switch {
		case f.Required && strings.TrimSpace(s) == "":
			return label + " is required"
		case strings.ContainsFunc(s, unicode.IsControl) || state.HasControl(s) || clean(s) != s:
			return label + " must not contain control characters"
		case positional[f.Name] && strings.HasPrefix(strings.TrimSpace(s), "-"):
			return label + " must not start with -"
		}
	}
	return ""
}

// actionArgs builds the command line from the form.
func (m Model) actionArgs(st *actState) []string {
	v := map[string]string{}
	for k, s := range st.values {
		v[k] = strings.TrimSpace(s)
	}
	return append(st.action.Args(v), m.baseArgs...)
}

// commandLine renders args for display only; the runner gets the vector.
func commandLine(args []string) string {
	parts := []string{"adhibp"}
	for _, a := range args {
		parts = append(parts, shellArg(a))
	}
	return strings.Join(parts, " ")
}

func (m Model) actionKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	st := *m.act
	m.act = &st
	switch st.stage {
	case stageForm:
		return m.formKey(k)
	case stageConfirm:
		switch k.String() {
		case "y", "Y":
			st.stage = stageRunning
			run, args, seq := m.run, st.args, st.seq
			return m, func() tea.Msg {
				out, code := run(args)
				return actionDoneMsg{seq: seq, output: out, code: code}
			}
		case "n", "N", "esc":
			m.act = nil
		}
	case stageRunning:
		// Wait for the command (key handles ctrl+c and q).
	case stageResult:
		switch k.String() {
		case "esc", "enter", "q", " ":
			m.act = nil
		}
	}
	return m, nil
}

func (m Model) formKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	st := m.act
	fields := st.action.Fields
	f := fields[st.focus]
	switch k.Type {
	case tea.KeyEsc:
		m.act = nil
		return m, nil
	case tea.KeyEnter, tea.KeyTab, tea.KeyDown:
		if st.focus < len(fields)-1 {
			st.focus++
			return m, nil
		}
		if k.Type != tea.KeyEnter {
			return m, nil
		}
		if e := validate(st.action, st.values); e != "" {
			st.err = e
			return m, nil
		}
		st.err, st.args, st.stage = "", m.actionArgs(st), stageConfirm
		return m, nil
	case tea.KeyShiftTab, tea.KeyUp:
		if st.focus > 0 {
			st.focus--
		}
		return m, nil
	}
	if f.Check {
		if s := k.String(); s == " " || s == "x" {
			if st.values[f.Name] == "" {
				st.values = with(st.values, f.Name, "yes")
			} else {
				st.values = with(st.values, f.Name, "")
			}
		}
		return m, nil
	}
	cur := st.values[f.Name]
	switch k.Type {
	case tea.KeyBackspace:
		if r := []rune(cur); len(r) > 0 {
			st.values = with(st.values, f.Name, string(r[:len(r)-1]))
		}
	case tea.KeySpace:
		st.values = with(st.values, f.Name, cur+" ")
	case tea.KeyRunes:
		st.values = with(st.values, f.Name, cur+string(k.Runes))
	}
	return m, nil
}

// with returns a copy of v with k set: Model is a value, so its maps are
// never changed in place.
func with(v map[string]string, k, s string) map[string]string {
	out := make(map[string]string, len(v)+1)
	for a, b := range v {
		out[a] = b
	}
	out[k] = s
	return out
}

// actionDone shows the result and refreshes what the action may have
// changed.
func (m Model) actionDone(msg actionDoneMsg) (tea.Model, tea.Cmd) {
	if m.act == nil || m.act.seq != msg.seq || m.act.stage != stageRunning {
		return m, nil
	}
	st := *m.act
	st.stage, st.output, st.code = stageResult, msg.output, msg.code
	m.act = &st
	cmds := []tea.Cmd{m.refresh()}
	if m.userOpen {
		cmds = append(cmds, m.fetchUser(m.userName))
	}
	return m, tea.Batch(cmds...)
}

// wrap cuts a cleaned s into lines of at most w cells.
func wrap(s string, w int) []string {
	s = clean(s)
	if w <= 0 {
		return nil
	}
	var out []string
	var b strings.Builder
	used := 0
	for _, r := range s {
		rw := lipgloss.Width(string(r))
		if used+rw > w {
			out = append(out, b.String())
			b.Reset()
			used = 0
		}
		b.WriteRune(r)
		used += rw
	}
	return append(out, b.String())
}

func (m Model) actionView(w, h int) []string {
	st := m.act
	inner := max(w-2, 1)
	line := func(s string) string { return " " + trunc(s, inner) }
	out := []string{line(st.action.Title), ""}
	switch st.stage {
	case stageForm:
		pw := 0
		for _, f := range st.action.Fields {
			pw = max(pw, lipgloss.Width(f.Prompt))
		}
		pw = min(pw, inner/2)
		for i, f := range st.action.Fields {
			mark := "  "
			if i == st.focus {
				mark = "> "
			}
			var val string
			if f.Check {
				val = "[ ]"
				if st.values[f.Name] != "" {
					val = "[x]"
				}
			} else {
				val = st.values[f.Name]
				vw := max(inner-pw-4, 1)
				if i == st.focus {
					val += "_"
					// Keep the end of a long value (where typing happens) in view.
					if r := []rune(clean(val)); lipgloss.Width(string(r)) > vw {
						val = "…" + tail(string(r), vw-1)
					}
				}
			}
			out = append(out, line(mark+pad(f.Prompt, pw)+"  "+trunc(val, max(inner-pw-4, 1))))
		}
		out = append(out, "")
		if st.err != "" {
			out = append(out, line("! "+st.err))
		}
		hint := "enter next · ↑ ↓ move · esc cancel"
		if st.focus == len(st.action.Fields)-1 {
			hint = "enter review the command · ↑ back · esc cancel"
		}
		if st.action.Fields[st.focus].Check {
			hint = "space tick or untick · " + hint
		}
		out = append(out, line(hint))
	case stageConfirm, stageRunning:
		out = append(out, line("This command will run:"), "")
		for _, l := range wrap(commandLine(st.args), max(inner-2, 1)) {
			out = append(out, line("  "+l))
		}
		out = append(out, "")
		if st.stage == stageRunning && st.quitAsked {
			out = append(out, line("running… waiting for the command to finish"))
		} else if st.stage == stageRunning {
			out = append(out, line("running…"))
		} else {
			out = append(out, line("y run it · n or esc cancel"))
		}
	case stageResult:
		cl := wrap(commandLine(st.args), max(inner-2, 1))
		if len(cl) > 3 {
			cl = append(cl[:2], "…")
		}
		for _, l := range cl {
			out = append(out, line("  "+l))
		}
		out = append(out, line("exit code "+strconv.Itoa(st.code)), "")
		var body []string
		for _, l := range strings.Split(strings.TrimRight(st.output, "\n"), "\n") {
			body = append(body, wrap(l, max(inner-2, 1))...)
		}
		room := max(h-len(out)-2, 1)
		if len(body) > room {
			skipped := len(body) - room + 1
			body = append([]string{fmt.Sprintf("(%d earlier lines not shown)", skipped)}, body[skipped:]...)
		}
		for _, l := range body {
			out = append(out, line("  "+l))
		}
		out = append(fill(out, max(h-1, len(out))), line("enter or esc close"))
	}
	return out
}

// tail returns the last w cells of s.
func tail(s string, w int) string {
	r := []rune(s)
	used := 0
	i := len(r)
	for i > 0 {
		rw := lipgloss.Width(string(r[i-1]))
		if used+rw > w {
			break
		}
		used += rw
		i--
	}
	return string(r[i:])
}

// actionHelp lists the action keys (only when actions are on).
func actionHelp() []string {
	return []string{
		"",
		"Actions (each shows its command before it runs)",
		"  u            unflag the selected account (Flagged tab)",
		"  x X R        exception add, extend, remove",
		"  p P          pause, resume enforcement",
		"  o            enforcement mode on, off or auto",
		"  s a H        run sync, audit, hashes now",
	}
}
