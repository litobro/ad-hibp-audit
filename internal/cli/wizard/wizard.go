// Package wizard is the Bubble Tea front end of `adhibp init`. It knows
// nothing about the config: it asks for a list of text fields and hands the
// answers back. The caller maps them to the same options the flags fill.
package wizard

import (
	"errors"
	"fmt"
	"io"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

// ErrCancelled is returned when the admin quits before finishing.
var ErrCancelled = errors.New("wizard: cancelled")

// Field is one question. Value holds the default on entry and the answer on exit.
type Field struct {
	Key      string
	Label    string
	Help     string
	Value    string
	Required bool
}

// model asks the fields one at a time.
type model struct {
	fields    []Field
	idx       int
	input     []rune
	err       string
	done      bool
	cancelled bool
	// validate, when set, checks each answer on enter; a failure is shown
	// and the same field is asked again.
	validate func(key, value string) error
}

func newModel(fields []Field) *model {
	m := &model{fields: fields}
	m.load()
	return m
}

func (m *model) load() {
	if m.idx < len(m.fields) {
		m.input = []rune(m.fields[m.idx].Value)
	}
}

// Init implements tea.Model.
func (m *model) Init() tea.Cmd { return nil }

// Update implements tea.Model.
func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	switch k.Type {
	case tea.KeyCtrlC, tea.KeyEsc:
		m.cancelled = true
		return m, tea.Quit
	case tea.KeyEnter:
		f := &m.fields[m.idx]
		v := strings.TrimSpace(string(m.input))
		if v == "" && f.Required {
			m.err = f.Label + " is required"
			return m, nil
		}
		if m.validate != nil {
			if err := m.validate(f.Key, v); err != nil {
				m.err = err.Error()
				return m, nil
			}
		}
		f.Value, m.err = v, ""
		m.idx++
		if m.idx >= len(m.fields) {
			m.done = true
			return m, tea.Quit
		}
		m.load()
	case tea.KeyBackspace:
		if len(m.input) > 0 {
			m.input = m.input[:len(m.input)-1]
		}
	case tea.KeyUp:
		if m.idx > 0 {
			m.idx--
			m.load()
		}
	case tea.KeySpace:
		m.input = append(m.input, ' ')
	case tea.KeyRunes:
		m.input = append(m.input, k.Runes...)
	}
	return m, nil
}

// View implements tea.Model.
func (m *model) View() string {
	if m.done || m.cancelled || m.idx >= len(m.fields) {
		return ""
	}
	f := m.fields[m.idx]
	var b strings.Builder
	fmt.Fprintf(&b, "adhibp init (%d of %d)   enter: next   up: back   esc: cancel\n\n", m.idx+1, len(m.fields))
	fmt.Fprintf(&b, "%s\n", f.Label)
	if f.Help != "" {
		fmt.Fprintf(&b, "  %s\n", f.Help)
	}
	fmt.Fprintf(&b, "\n> %s_\n", string(m.input))
	if m.err != "" {
		fmt.Fprintf(&b, "\n%s\n", m.err)
	}
	return b.String()
}

// Run asks every field and writes the answers back into fields.
func Run(fields []Field, in io.Reader, out io.Writer) error {
	return RunValidated(fields, nil, in, out)
}

// RunValidated is Run with a check of each answer as it is entered: when
// validate returns an error the wizard shows it and asks the field again.
func RunValidated(fields []Field, validate func(key, value string) error, in io.Reader, out io.Writer) error {
	m := newModel(fields)
	m.validate = validate
	final, err := tea.NewProgram(m, tea.WithInput(in), tea.WithOutput(out)).Run()
	if err != nil {
		return err
	}
	fm := final.(*model)
	if fm.cancelled || !fm.done {
		return ErrCancelled
	}
	copy(fields, fm.fields)
	return nil
}
