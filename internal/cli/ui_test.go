package cli

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/tui"
)

func TestUIRefusesWithoutTerminal(t *testing.T) {
	h := newHarness(t)
	if code := runUI(h.args(), h.e); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if !strings.Contains(h.err.String(), "terminal") {
		t.Fatalf("stderr %q", h.err.String())
	}
}

func TestUIRejectsArguments(t *testing.T) {
	h := newHarness(t)
	h.e.isTTY = func() bool { return true }
	if code := runUI(h.args("extra"), h.e); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

func uiSourceFor(h *harness, admin bool) tui.Source {
	h.e.isAdmin = func() bool { return admin }
	return newUISource(h.e, &common{root: h.root})
}

func TestUISourcePipe(t *testing.T) {
	h := newHarness(t)
	flagged := 1
	h.pipe = &service.Handler{
		Status: func(context.Context) service.Status { return service.Status{Mode: "enforced", Flagged: &flagged} },
		Flags: func(context.Context) ([]service.FlagRow, error) {
			return []service.FlagRow{{User: "alice", Status: "flagged"}}, nil
		},
		User: func(_ context.Context, sam string) (service.UserStatus, error) {
			return service.UserStatus{User: sam, Flagged: true, Offences: 2}, nil
		},
		Drift: func(context.Context) (service.DriftView, error) {
			return service.DriftView{Version: 3, Open: []service.DriftRow{{Object: "adhibp-pso", Attribute: "a"}}}, nil
		},
	}
	src := uiSourceFor(h, false)
	ctx := context.Background()
	st, err := src.Status(ctx)
	if err != nil || st.Mode != "enforced" {
		t.Fatalf("status %+v %v", st, err)
	}
	fl, err := src.Flags(ctx)
	if err != nil || len(fl) != 1 || fl[0].User != "alice" {
		t.Fatalf("flags %+v %v", fl, err)
	}
	u, err := src.User(ctx, "alice")
	if err != nil || u.Offences != 2 {
		t.Fatalf("user %+v %v", u, err)
	}
	d, err := src.Drift(ctx)
	if err != nil || d.Version != 3 || len(d.Open) != 1 {
		t.Fatalf("drift %+v %v", d, err)
	}
	h.pipe = nil
	if _, err := src.Status(ctx); err == nil {
		t.Fatal("status with the pipe down: no error")
	}
}

func TestUISourceFlagsTruncated(t *testing.T) {
	h := newHarness(t)
	var rows []service.FlagRow
	for range 2000 {
		rows = append(rows, service.FlagRow{User: strings.Repeat("u", 60), Status: "flagged"})
	}
	h.pipe = &service.Handler{Flags: func(context.Context) ([]service.FlagRow, error) { return rows, nil }}
	got, err := uiSourceFor(h, true).Flags(context.Background())
	var p *tui.Partial
	if !errors.As(err, &p) || p.More == 0 || len(got)+p.More != 2000 {
		t.Fatalf("rows %d err %v", len(got), err)
	}
}

func TestUISourceHistoryNeedsAdmin(t *testing.T) {
	h := installed(t)
	_, err := uiSourceFor(h, false).History(context.Background())
	if !errors.Is(err, tui.ErrHistoryNeedsAdmin) {
		t.Fatalf("err %v", err)
	}
}

func TestUISourceHistoryRows(t *testing.T) {
	h := installed(t)
	rows, err := uiSourceFor(h, true).History(context.Background())
	if err != nil {
		var p *tui.Partial
		if !errors.As(err, &p) {
			t.Fatal(err)
		}
	}
	if len(rows) == 0 || rows[0].Reason != "first install" || rows[0].Caller != `CORP\tester` || rows[0].Time.IsZero() {
		t.Fatalf("rows %+v", rows)
	}
	if h.err.Len() != 0 {
		t.Fatalf("the UI source wrote to stderr: %q", h.err.String())
	}
}

func TestUISourceEvents(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	out := filepath.Join(t.TempDir(), "out")
	h.withOutputs("syslog.corp.contoso.com:514", out)
	write := func(dir, line string) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "events-2026-12-10.jsonl"), []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(h.paths().AuditEvents(), `{"id":1001,"name":"audit end","severity":3,"time":"2026-12-10T01:00:00Z"}`)
	write(h.paths().CLIEvents(), `{"id":1900,"name":"admin action","severity":5,"time":"2026-12-10T02:00:00Z"}`)
	write(out, `{"id":1600,"name":"paused","severity":5,"time":"2026-12-10T03:00:00Z"}`)
	rows, err := uiSourceFor(h, true).Events(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0].ID != 1600 || rows[2].ID != 1001 || !rows[0].Time.Equal(time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)) {
		t.Fatalf("rows %+v", rows)
	}
}

// TestUISourcePipeHangTimesOut: a pipe that accepts the connection but never
// reads or answers does not hang the source: each call returns a "no
// answer" error once its context ends, and History, which does not use the
// pipe, still loads meanwhile.
func TestUISourcePipeHangTimesOut(t *testing.T) {
	h := installed(t)
	var mu sync.Mutex
	var servers []net.Conn
	h.e.dialPipe = func() (io.ReadWriteCloser, error) {
		c, s := net.Pipe()
		mu.Lock()
		servers = append(servers, s)
		mu.Unlock()
		return c, nil
	}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range servers {
			s.Close()
		}
	})
	src := uiSourceFor(h, true)
	call := func(name string, f func(ctx context.Context) error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := f(ctx)
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("%s took %v", name, d)
		}
		if err == nil || !strings.Contains(err.Error(), "no answer from the sync service") {
			t.Fatalf("%s: err %v", name, err)
		}
	}
	// More calls than pipe slots: the later ones must not wait forever
	// behind the stuck ones either.
	for range 2 {
		call("status", func(ctx context.Context) error { _, err := src.Status(ctx); return err })
		call("flags", func(ctx context.Context) error { _, err := src.Flags(ctx); return err })
		call("drift", func(ctx context.Context) error { _, err := src.Drift(ctx); return err })
		call("user", func(ctx context.Context) error { _, err := src.User(ctx, "alice"); return err })
	}
	done := make(chan error, 1)
	go func() {
		_, err := src.History(context.Background())
		done <- err
	}()
	select {
	case err := <-done:
		var p *tui.Partial
		if err != nil && !errors.As(err, &p) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("History blocked behind the stuck pipe")
	}
}

// pauseRow reads the pause row of h's ledger.
func pauseRow(t *testing.T, h *harness) *state.PauseState {
	t.Helper()
	db := h.ledgerRO()
	defer db.Close()
	p, err := db.Pause(h.now)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUIRunnerSameAsCLI(t *testing.T) {
	cli, ui := installed(t), installed(t)
	cli.newLedger().Close()
	ui.newLedger().Close()
	cli.reset()
	ui.reset()
	if code := runPause(cli.args("2h", "-m", "x"), cli.e); code != 0 {
		t.Fatalf("cli: exit %d: %s", code, cli.err.String())
	}
	out, code := ui.e.uiRunner()([]string{"pause", "2h", "-m", "x", "--root", ui.root})
	if code != 0 {
		t.Fatalf("ui: exit %d: %s", code, out)
	}
	if !strings.Contains(out, "paused until") {
		t.Fatalf("ui output %q", out)
	}
	if ui.out.Len() != 0 || ui.err.Len() != 0 {
		t.Fatalf("the runner wrote to the terminal: %q %q", ui.out.String(), ui.err.String())
	}
	cp, up := pauseRow(t, cli), pauseRow(t, ui)
	if cp == nil || up == nil || !cp.Until.Equal(up.Until) || !cp.Since.Equal(up.Since) || cp.By != up.By || cp.Reason != up.Reason {
		t.Fatalf("pause rows differ: %+v vs %+v", cp, up)
	}
	cf, uf := cli.event(events.EvAdminAction), ui.event(events.EvAdminAction)
	if cf == nil || uf == nil {
		t.Fatalf("1900 missing: %v %v", cli.ids(), ui.ids())
	}
	if cf.Fields["via"] != "cli" || uf.Fields["via"] != "ui" {
		t.Fatalf("via = %q / %q", cf.Fields["via"], uf.Fields["via"])
	}
	for k, v := range cf.Fields {
		if k != "via" && uf.Fields[k] != v {
			t.Errorf("1900 %s: cli %q, ui %q", k, v, uf.Fields[k])
		}
	}
	if len(cf.Fields) != len(uf.Fields) {
		t.Errorf("1900 fields: cli %v, ui %v", cf.Fields, uf.Fields)
	}
	if ev := ui.event(events.EvPaused); ev == nil || ev.Fields["via"] != "ui" {
		t.Fatalf("1920 = %+v", ev)
	}
	ca, _ := cli.historyReg().AdminActions()
	ua, _ := ui.historyReg().AdminActions()
	if len(ca) == 0 || len(ua) == 0 {
		t.Fatalf("admin-action rows: %d / %d", len(ca), len(ua))
	}
	c, u := ca[len(ca)-1], ua[len(ua)-1]
	if c.Via != "cli" || u.Via != "ui" || c.Action != u.Action || c.Reason != u.Reason || c.Detail != u.Detail || c.Caller != u.Caller {
		t.Fatalf("admin-action rows differ: %+v vs %+v", c, u)
	}
	if ui.e.via != "cli" && ui.e.via != "" {
		t.Fatalf("the runner changed the caller's env: via %q", ui.e.via)
	}
}

func TestUIRunnerRefusesOtherCommands(t *testing.T) {
	h := installed(t)
	before := len(h.versions())
	for _, a := range [][]string{
		{"apply", "-m", "x"}, {"rollback", "1", "-m", "x"}, {"drift", "revert", "-m", "x"},
		{"upgrade", "new.exe", "-m", "x"}, {"secrets", "set", "-m", "x"}, {"uninstall", "-m", "x"},
		{"ui"}, {"init"}, {},
	} {
		h.reset()
		a = append(a, "--root", h.root)
		out, code := h.e.uiRunner()(a)
		if code != 2 || !strings.Contains(out, "not available in the TUI") {
			t.Errorf("%v: exit %d, output %q", a, code, out)
		}
		if len(h.events) != 0 || h.out.Len() != 0 || h.err.Len() != 0 {
			t.Errorf("%v: events %v, out %q, err %q", a, h.ids(), h.out.String(), h.err.String())
		}
	}
	if len(h.versions()) != before {
		t.Fatal("a refused command changed the config history")
	}
}

func TestUIRunnerNeverPrompts(t *testing.T) {
	h := installed(t)
	h.newLedger().Close()
	h.addUser("alice", 1)
	h.e.in = strings.NewReader("y\ny\ny\n")
	h.reset()
	out, code := h.e.uiRunner()([]string{"exception", "remove", "alice", "-m", "x", "--root", h.root})
	if code == 0 {
		t.Fatalf("removing a missing exception succeeded: %q", out)
	}
	if h.out.Len() != 0 || h.err.Len() != 0 {
		t.Fatalf("wrote to the terminal: %q %q", h.out.String(), h.err.String())
	}
}

// TestUIRunnerEventsStayOffTheTerminal: with the default event delivery
// (which falls back to stderr), the runner's copy delivers through its own
// buffer, never through the dashboard's terminal.
func TestUIRunnerEventsStayOffTheTerminal(t *testing.T) {
	h := installed(t)
	h.newLedger().Close()
	h.e.emit = nil
	h.reset()
	out, code := h.e.uiRunner()([]string{"pause", "2h", "-m", "x", "--root", h.root})
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if h.out.Len() != 0 || h.err.Len() != 0 {
		t.Fatalf("wrote to the terminal: %q %q", h.out.String(), h.err.String())
	}
}

// TestUIWaitsForRunningAction: when the dashboard's program returns (a
// signal, a closed console) while an action runs, runUI waits for the
// action to finish before it returns.
func TestUIWaitsForRunningAction(t *testing.T) {
	h := newHarness(t)
	h.e.isTTY = func() bool { return true }
	h.e.isAdmin = func() bool { return true }
	release, started := make(chan struct{}), make(chan struct{})
	finished := false
	saved := uiCommands["pause"]
	uiCommands["pause"] = func([]string, *env) int {
		close(started)
		<-release
		finished = true
		return 0
	}
	defer func() { uiCommands["pause"] = saved }()
	h.e.program = func(m tea.Model) error {
		for _, k := range []tea.KeyMsg{
			{Type: tea.KeyRunes, Runes: []rune("p")},
			{Type: tea.KeyRunes, Runes: []rune("4h")},
			{Type: tea.KeyEnter},
			{Type: tea.KeyRunes, Runes: []rune("patch")},
			{Type: tea.KeyEnter},
		} {
			m, _ = m.Update(k)
		}
		_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
		if cmd == nil {
			return errors.New("confirming the pause started nothing")
		}
		go cmd()
		<-started
		return nil // the program ends while the action runs
	}
	done := make(chan int)
	go func() { done <- runUI(h.args(), h.e) }()
	select {
	case code := <-done:
		t.Fatalf("runUI returned %d while the action was running", code)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case code := <-done:
		if code != 0 || !finished {
			t.Fatalf("exit %d, finished %v", code, finished)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runUI did not return after the action finished")
	}
}
