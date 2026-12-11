package tui

import (
	"reflect"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// fakeRunner records the command lines it is given.
type fakeRunner struct {
	calls [][]string
	out   string
	code  int
}

func (f *fakeRunner) run(args []string) (string, int) {
	f.calls = append(f.calls, append([]string(nil), args...))
	return f.out, f.code
}

func newActionModel(t *testing.T, src *fakeSource, r *fakeRunner) Model {
	t.Helper()
	m := New(src, r.run, true, func() time.Time { return testNow })
	m.tick = func() tea.Cmd { return nil }
	return run(t, m, m.Init())
}

func TestActionsHiddenForNonAdmin(t *testing.T) {
	r := &fakeRunner{}
	for _, admin := range []bool{false, true} {
		src := sampleSource()
		var m Model
		if admin {
			// An administrator without a runner gets no actions either.
			m = New(src, nil, true, func() time.Time { return testNow })
		} else {
			m = New(src, r.run, false, func() time.Time { return testNow })
		}
		m.tick = func() tea.Cmd { return nil }
		m = run(t, m, m.Init())
		for _, tab := range []string{"d", "f"} {
			m = press(t, m, tab)
			before := m.View()
			m = press(t, m, "p", "u", "o", "x", "X", "R", "P", "s", "a", "H")
			if m.act != nil || m.View() != before {
				t.Fatalf("admin=%v tab %s: an action key opened something:\n%s", admin, tab, m.View())
			}
		}
		m = press(t, m, "?")
		v := strings.SplitN(m.View(), "\n", 2)[1]
		wantNotIn(t, v, "unflag", "exception", "pause", "resume", "enforce", "run sync")
	}
	if len(r.calls) != 0 {
		t.Fatalf("runner called: %v", r.calls)
	}
}

func TestActionsListedInHelpForAdmin(t *testing.T) {
	m := newActionModel(t, sampleSource(), &fakeRunner{})
	m = press(t, m, "?")
	v := strings.SplitN(m.View(), "\n", 2)[1]
	wantIn(t, v, "unflag", "exception", "pause", "resume", "enforce", "run sync")
	wantNotIn(t, v, "read-only")
}

func TestPauseActionFlow(t *testing.T) {
	src := sampleSource()
	r := &fakeRunner{out: "paused until 2026-12-10 16:30 UTC (4h0m0s)\n", code: 0}
	m := newActionModel(t, src, r)
	m = press(t, m, "p")
	wantIn(t, m.View(), "duration", "reason")
	m = typeText(t, m, "4h")
	m = press(t, m, "enter")
	m = typeText(t, m, "patch")
	m = press(t, m, "enter")
	wantIn(t, m.View(), "adhibp pause 4h -m patch")
	if len(r.calls) != 0 {
		t.Fatal("runner called before confirmation")
	}
	calls := src.statusCalls
	m = press(t, m, "y")
	if want := [][]string{{"pause", "4h", "-m", "patch"}}; !reflect.DeepEqual(r.calls, want) {
		t.Fatalf("calls = %q, want %q", r.calls, want)
	}
	wantIn(t, m.View(), "paused until", "exit code 0")
	if src.statusCalls <= calls {
		t.Fatal("no refresh after the action")
	}
	m = press(t, m, "esc")
	if m.act != nil {
		t.Fatal("result screen did not close")
	}
}

func TestActionResultShowsFailure(t *testing.T) {
	r := &fakeRunner{out: "pause: \"9d\" is not a duration\x1b[2J\n", code: 2}
	m := newActionModel(t, sampleSource(), r)
	m = press(t, m, "p")
	m = typeText(t, m, "9d")
	m = press(t, m, "enter")
	m = typeText(t, m, "x")
	m = press(t, m, "enter", "y")
	v := m.View()
	wantIn(t, v, "exit code 2", "is not a duration")
	wantNotIn(t, v, "\x1b[2J")
}

func TestActionNeedsReason(t *testing.T) {
	r := &fakeRunner{}
	m := newActionModel(t, sampleSource(), r)
	m = press(t, m, "p")
	m = typeText(t, m, "4h")
	m = press(t, m, "enter", "enter", "enter")
	if m.act == nil || m.act.stage != stageForm {
		t.Fatal("left the form without a reason")
	}
	wantIn(t, m.View(), "reason is required")
	wantNotIn(t, m.View(), "adhibp pause")
	// Blank is not a reason either.
	m = typeText(t, m, "   ")
	m = press(t, m, "enter")
	if m.act.stage != stageForm {
		t.Fatal("a blank reason was accepted")
	}
	if len(r.calls) != 0 {
		t.Fatalf("runner called: %v", r.calls)
	}
}

func TestActionCancel(t *testing.T) {
	r := &fakeRunner{}
	m := newActionModel(t, sampleSource(), r)
	for _, k := range []string{"n", "esc"} {
		m = press(t, m, "P")
		m = typeText(t, m, "done")
		m = press(t, m, "enter")
		wantIn(t, m.View(), "adhibp resume -m done")
		m = press(t, m, k)
		if m.act != nil {
			t.Fatalf("%s did not cancel", k)
		}
	}
	// esc in the form cancels as well.
	m = press(t, m, "p", "esc")
	if m.act != nil {
		t.Fatal("esc did not close the form")
	}
	if len(r.calls) != 0 {
		t.Fatalf("runner called: %v", r.calls)
	}
}

func TestActionArgsAreVector(t *testing.T) {
	r := &fakeRunner{}
	m := newActionModel(t, sampleSource(), r)
	m = press(t, m, "R")
	m = typeText(t, m, "alice")
	m = press(t, m, "enter")
	m = typeText(t, m, `two words "quoted"`)
	m = press(t, m, "enter")
	wantIn(t, m.View(), `adhibp exception remove alice -m "two words \"quoted\""`)
	m = press(t, m, "y")
	want := [][]string{{"exception", "remove", "alice", "-m", `two words "quoted"`}}
	if !reflect.DeepEqual(r.calls, want) {
		t.Fatalf("calls = %q, want %q", r.calls, want)
	}
	m = press(t, m, "esc")

	// A user name that is an option is refused in the form.
	for _, bad := range []string{"-m", "--root=x"} {
		m = press(t, m, "R")
		m = typeText(t, m, bad)
		m = press(t, m, "enter")
		m = typeText(t, m, "why")
		m = press(t, m, "enter")
		if m.act == nil || m.act.stage != stageForm {
			t.Fatalf("user %q accepted", bad)
		}
		wantIn(t, m.View(), "must not start with -")
		m = press(t, m, "esc")
	}
	// A pause duration is positional too.
	m = press(t, m, "p")
	m = typeText(t, m, "--root=x")
	m = press(t, m, "enter")
	m = typeText(t, m, "why")
	m = press(t, m, "enter")
	if m.act.stage != stageForm {
		t.Fatal("duration --root=x accepted")
	}
	m = press(t, m, "esc")
	// Pasted control characters in a reason are refused.
	m = press(t, m, "P")
	nm, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a\nb\x1b[2J")})
	m = nm.(Model)
	m = press(t, m, "enter")
	if m.act.stage != stageForm {
		t.Fatal("control characters accepted")
	}
	wantIn(t, m.View(), "control characters")
	wantNotIn(t, m.View(), "\x1b[2J")
	// So are the separators and invisible format characters the snapshot
	// validator or the screen would trip on.
	for _, bad := range []string{"a\u2028b", "a\u2029b", "a\u0085b", "a\u200bb", "a\u202eb", "a\ufeffb"} {
		m = press(t, m, "esc", "P")
		nm, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(bad)})
		m = nm.(Model)
		m = press(t, m, "enter")
		if m.act.stage != stageForm {
			t.Fatalf("%q accepted", bad)
		}
	}
	if len(r.calls) != 1 {
		t.Fatalf("calls = %q", r.calls)
	}
}

func TestEachActionArgs(t *testing.T) {
	vals := map[string]string{
		"user": "alice", "reason": "why not", "owner": "app team", "expires": "90d",
		"duration": "4h", "mode": "auto",
	}
	want := map[string][]string{
		"u": {"unflag", "alice", "-m", "why not"},
		"x": {"exception", "add", "alice", "--owner", "app team", "--reason", "why not", "--expires", "90d"},
		"X": {"exception", "extend", "alice", "--expires", "90d", "-m", "why not"},
		"R": {"exception", "remove", "alice", "-m", "why not"},
		"p": {"pause", "4h", "-m", "why not"},
		"P": {"resume", "-m", "why not"},
		"o": {"enforce", "auto", "-m", "why not"},
		"s": {"run", "sync", "-m", "why not"},
		"a": {"run", "audit", "-m", "why not"},
		"H": {"run", "hashes", "-m", "why not"},
	}
	acts := Actions()
	if len(acts) != len(want) {
		t.Fatalf("%d actions, want %d", len(acts), len(want))
	}
	for _, a := range acts {
		w, ok := want[a.Key]
		if !ok {
			t.Errorf("unexpected action %q", a.Key)
			continue
		}
		v := map[string]string{}
		for _, f := range a.Fields {
			if f.Check {
				continue
			}
			if _, ok := vals[f.Name]; !ok {
				t.Errorf("%s: unknown field %q", a.Key, f.Name)
			}
			v[f.Name] = vals[f.Name]
		}
		if got := a.Args(v); !reflect.DeepEqual(got, w) {
			t.Errorf("%s: args %q, want %q", a.Key, got, w)
		}
		hasReason := false
		for _, f := range a.Fields {
			hasReason = hasReason || f.Name == "reason" && f.Required
		}
		if !hasReason {
			t.Errorf("%s: no required reason", a.Key)
		}
	}
	for _, a := range acts {
		if a.Key == "a" {
			if got := a.Args(map[string]string{"reason": "late", "outside": "yes"}); !reflect.DeepEqual(got, []string{"run", "audit", "-m", "late", "--outside-window"}) {
				t.Errorf("audit outside window: %q", got)
			}
		}
	}
}

func TestAuditOutsideWindowCheckbox(t *testing.T) {
	r := &fakeRunner{}
	m := newActionModel(t, sampleSource(), r)
	m = press(t, m, "a")
	m = press(t, m, " ") // tick "outside the audit window"
	m = press(t, m, "enter")
	m = typeText(t, m, "late run")
	m = press(t, m, "enter")
	wantIn(t, m.View(), `adhibp run audit -m "late run" --outside-window`)
	m = press(t, m, "y")
	if want := [][]string{{"run", "audit", "-m", "late run", "--outside-window"}}; !reflect.DeepEqual(r.calls, want) {
		t.Fatalf("calls = %q", r.calls)
	}
}

func TestUnflagUsesSelectedAccount(t *testing.T) {
	r := &fakeRunner{}
	m := newActionModel(t, sampleSource(), r)
	// Not on the Flagged tab: u does nothing.
	m = press(t, m, "u")
	if m.act != nil {
		t.Fatal("u opened a form outside the Flagged tab")
	}
	m = press(t, m, "f", "down", "u")
	if m.act == nil {
		t.Fatal("u did not open a form")
	}
	wantIn(t, m.View(), "bob")
	m = typeText(t, m, "reset done")
	m = press(t, m, "enter")
	wantIn(t, m.View(), `adhibp unflag bob -m "reset done"`)
	m = press(t, m, "y")
	if want := [][]string{{"unflag", "bob", "-m", "reset done"}}; !reflect.DeepEqual(r.calls, want) {
		t.Fatalf("calls = %q", r.calls)
	}
}

func TestActionBaseArgs(t *testing.T) {
	r := &fakeRunner{}
	m := newActionModel(t, sampleSource(), r).WithBaseArgs([]string{"--root", `D:\adhibp state`})
	m = press(t, m, "P")
	m = typeText(t, m, "done")
	m = press(t, m, "enter")
	wantIn(t, m.View(), `adhibp resume -m done --root "D:\adhibp state"`)
	m = press(t, m, "y")
	if want := [][]string{{"resume", "-m", "done", "--root", `D:\adhibp state`}}; !reflect.DeepEqual(r.calls, want) {
		t.Fatalf("calls = %q", r.calls)
	}
}

func TestActionScreensFit80x24(t *testing.T) {
	r := &fakeRunner{out: strings.Repeat("line of output that goes on and on and on and on and on and on and on\n", 60), code: 1}
	m := newActionModel(t, sampleSource(), r)
	m = press(t, m, "x")
	m = typeText(t, m, strings.Repeat("n", 100))
	m = press(t, m, "enter")
	m = typeText(t, m, strings.Repeat("owner ", 30))
	checkFits(t, "form", m.View(), 80, 24)
	m = press(t, m, "enter")
	m = typeText(t, m, strings.Repeat("why ", 40))
	m = press(t, m, "enter")
	m = typeText(t, m, "90d")
	m = press(t, m, "enter")
	v := m.View()
	checkFits(t, "confirm", v, 80, 24)
	// The whole command is shown, wrapped, not cut.
	flat := strings.Join(strings.Fields(strings.ReplaceAll(v, "│", "")), "")
	wantIn(t, flat, strings.Repeat("n", 100), "--expires90d")
	m = press(t, m, "y")
	checkFits(t, "result", m.View(), 80, 24)
	wantIn(t, m.View(), "exit code 1")
}

// While an action runs, ctrl+c and q do not quit: the command finishes as
// it started (a pause killed between its ledger write and its snapshot
// refresh would leave the sync writing).
func TestQuitWaitsForRunningAction(t *testing.T) {
	r := &fakeRunner{out: "paused\n"}
	m := newActionModel(t, sampleSource(), r)
	m = press(t, m, "p")
	m = typeText(t, m, "4h")
	m = press(t, m, "enter")
	m = typeText(t, m, "patch")
	m = press(t, m, "enter")
	// Confirm, but hold the command: the action is running.
	nm, runCmd := m.Update(key("y"))
	m = nm.(Model)
	if runCmd == nil || m.act == nil || m.act.stage != stageRunning {
		t.Fatal("action not running")
	}
	for _, k := range []string{"ctrl+c", "q"} {
		nm, cmd := m.Update(key(k))
		m = nm.(Model)
		if cmd != nil {
			if _, ok := cmd().(tea.QuitMsg); ok {
				t.Fatalf("%s quit while the action was running", k)
			}
		}
		if m.quitting {
			t.Fatalf("%s set quitting while the action was running", k)
		}
		wantIn(t, m.View(), "waiting for the command to finish")
	}
	// Once it finishes, ctrl+c quits again.
	m = run(t, m, runCmd)
	if m.act == nil || m.act.stage != stageResult {
		t.Fatal("no result after the command finished")
	}
	_, cmd := m.Update(key("ctrl+c"))
	if cmd == nil {
		t.Fatal("ctrl+c after the action returned no command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("ctrl+c after the action did not quit")
	}
}
