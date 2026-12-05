package wizard

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func typeText(m *model, s string) {
	for _, r := range s {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
}

func enter(m *model) { m.Update(tea.KeyMsg{Type: tea.KeyEnter}) }

func TestWizardCollectsAnswersAndKeepsDefaults(t *testing.T) {
	m := newModel([]Field{
		{Key: "domain", Label: "Domain", Required: true},
		{Key: "tz", Label: "Time zone", Value: "UTC"},
	})
	typeText(m, "corp.contoso.com")
	enter(m)
	enter(m) // keep the default
	if !m.done {
		t.Fatal("wizard did not finish")
	}
	if m.fields[0].Value != "corp.contoso.com" || m.fields[1].Value != "UTC" {
		t.Fatalf("answers = %+v", m.fields)
	}
}

func TestWizardRequiredFieldBlocks(t *testing.T) {
	m := newModel([]Field{{Key: "domain", Label: "Domain", Required: true}})
	enter(m)
	if m.done || m.err == "" {
		t.Fatalf("empty required answer accepted: done=%v err=%q", m.done, m.err)
	}
}

func TestWizardBackspaceBackAndCancel(t *testing.T) {
	m := newModel([]Field{{Key: "a", Label: "A", Value: "xy"}, {Key: "b", Label: "B"}})
	m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	enter(m)
	if m.fields[0].Value != "x" || m.idx != 1 {
		t.Fatalf("value=%q idx=%d", m.fields[0].Value, m.idx)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyUp})
	if m.idx != 0 || string(m.input) != "x" {
		t.Fatalf("idx=%d input=%q", m.idx, string(m.input))
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if !m.cancelled {
		t.Fatal("esc did not cancel")
	}
}
