package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/tui"
)

const uiHelp = `usage: adhibp ui [--root DIR] [--config FILE]

A full-screen dashboard: live state from the sync service's status pipe,
flagged accounts, config history, drift and recent events. It refreshes
every 5 seconds and needs a console window of at least 80x24.

In an elevated prompt it also offers the day-to-day actions (unflag,
exception add/extend/remove, pause, resume, enforce, run): each opens a
form, shows the exact adhibp command line it will run and runs it only
after you confirm. They are recorded like the commands, with via=ui.
Elsewhere the dashboard makes no changes.`

// UI runs `adhibp ui`.
func UI(args []string, out, errOut io.Writer) int { return runUI(args, defaultEnv(out, errOut)) }

func runUI(args []string, e *env) int {
	var c common
	fs := e.newFlags("ui")
	c.add(fs, false)
	fs.Usage = func() { fmt.Fprintln(e.errOut, uiHelp) }
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) > 0 {
		return e.finish("ui", usagef("usage: adhibp ui"))
	}
	if e.isTTY == nil || !e.isTTY() {
		return e.finish("ui", usagef("adhibp ui needs an interactive terminal: run it in a console window, not with redirected input"))
	}
	admin := e.admin()
	// inflight counts the actions still running: when the program ends
	// (a signal, say) while one runs, runUI waits for it, so a command
	// such as pause is never cut off between its ledger write and its
	// snapshot refresh.
	var inflight sync.WaitGroup
	defer inflight.Wait()
	var run tui.Runner
	if admin {
		r := e.uiRunner()
		run = func(args []string) (string, int) {
			inflight.Add(1)
			defer inflight.Done()
			return r(args)
		}
	}
	m := tui.New(newUISource(e, &c), run, admin, e.now).WithBaseArgs(c.baseArgs())
	program := e.program
	if program == nil {
		program = func(m tea.Model) error {
			_, err := tea.NewProgram(m, tea.WithAltScreen(), tea.WithOutput(e.out)).Run()
			return err
		}
	}
	if err := program(m); err != nil {
		return e.finish("ui", err)
	}
	return 0
}

// baseArgs are the --root and --config the dashboard was started with,
// passed on to its actions when they are not the defaults.
func (c *common) baseArgs() []string {
	var a []string
	if c.root != service.DefaultRoot {
		a = append(a, "--root", c.root)
	}
	if c.config != "" {
		a = append(a, "--config", c.config)
	}
	return a
}

// uiCommands are the commands the dashboard's actions may run.
var uiCommands = map[string]func([]string, *env) int{
	"unflag":    runUnflag,
	"exception": runException,
	"pause":     runPause,
	"resume":    runResume,
	"enforce":   runEnforce,
	"run":       runRun,
}

// uiRunner runs the dashboard's actions through the same functions as the
// command line. Each call gets its own copy of e with via="ui", an empty
// stdin (nothing can prompt: a command that would ask fails instead of
// hanging) and one buffer for stdout and stderr, so nothing reaches the
// terminal the dashboard draws on. Any other command is refused.
func (e *env) uiRunner() tui.Runner {
	return func(args []string) (string, int) {
		if len(args) == 0 || uiCommands[args[0]] == nil {
			name := "(none)"
			if len(args) > 0 {
				name = args[0]
			}
			return fmt.Sprintf("adhibp %s: not available in the TUI\n", name), 2
		}
		var buf bytes.Buffer
		ce := *e
		ce.via = "ui"
		ce.in = strings.NewReader("")
		ce.out, ce.errOut = &buf, &buf
		ce.flags = nil
		ce.isTTY = func() bool { return false }
		ce.readSecret = func(string) (string, error) {
			return "", errors.New("no prompts in the dashboard: run this command in an elevated prompt")
		}
		ce.wizard, ce.modWizard = nil, nil
		code := uiCommands[args[0]](args[1:], &ce)
		return buf.String(), code
	}
}

// uiPipeSlots is how many pipe requests the dashboard has open at once. The
// service serves a few instances (other clients need some), and a request
// stuck on a pipe that never answers keeps its slot until it returns, so
// this also bounds how many such requests can pile up.
const uiPipeSlots = 2

// uiSource answers the dashboard from the status pipe, the config history
// and the JSON lines folders.
type uiSource struct {
	e *env
	c *common
	// pipe holds a token per open pipe request.
	pipe chan struct{}
	// history serialises History, which reads the registry and audit.db.
	history sync.Mutex
}

func newUISource(e *env, c *common) *uiSource {
	return &uiSource{e: e, c: c, pipe: make(chan struct{}, uiPipeSlots)}
}

// ask sends req on the pipe and waits for the answer until ctx ends. The
// pipe handle on Windows is opened for synchronous I/O and takes no
// deadline, so the request runs on its own goroutine: when ctx ends first,
// ask returns an error and the goroutine is left to finish (holding its
// slot) whenever the read returns.
func (s *uiSource) ask(ctx context.Context, req service.Request) (service.Response, error) {
	start := time.Now()
	noAnswer := func() error {
		return fmt.Errorf("no answer from the sync service after %v", time.Since(start).Round(time.Millisecond))
	}
	select {
	case s.pipe <- struct{}{}:
	case <-ctx.Done():
		return service.Response{}, noAnswer()
	}
	type result struct {
		resp service.Response
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		defer func() { <-s.pipe }()
		resp, err := s.e.ask(req)
		ch <- result{resp, err}
	}()
	select {
	case r := <-ch:
		return r.resp, r.err
	case <-ctx.Done():
		return service.Response{}, noAnswer()
	}
}

// Status implements tui.Source.
func (s *uiSource) Status(ctx context.Context) (service.Status, error) {
	resp, err := s.ask(ctx, service.Request{Op: service.OpStatus})
	if err != nil {
		return service.Status{}, err
	}
	if resp.Status == nil {
		return service.Status{}, errors.New("the service sent no status")
	}
	return *resp.Status, nil
}

// Flags implements tui.Source. Rows the service left out to fit one
// message come back as a *tui.Partial.
func (s *uiSource) Flags(ctx context.Context) ([]service.FlagRow, error) {
	resp, err := s.ask(ctx, service.Request{Op: service.OpFlags})
	if err != nil {
		return nil, err
	}
	if resp.FlagsTruncated > 0 {
		return resp.Flags, &tui.Partial{More: resp.FlagsTruncated}
	}
	return resp.Flags, nil
}

// User implements tui.Source.
func (s *uiSource) User(ctx context.Context, sam string) (service.UserStatus, error) {
	resp, err := s.ask(ctx, service.Request{Op: service.OpUser, User: sam})
	if err != nil {
		return service.UserStatus{}, err
	}
	if resp.User == nil {
		return service.UserStatus{}, errors.New("the service sent no account")
	}
	return *resp.User, nil
}

// Drift implements tui.Source.
func (s *uiSource) Drift(ctx context.Context) (service.DriftView, error) {
	resp, err := s.ask(ctx, service.Request{Op: service.OpDrift})
	if err != nil {
		return service.DriftView{}, err
	}
	if resp.Drift == nil {
		return service.DriftView{}, errors.New("the service sent no drift")
	}
	return *resp.Drift, nil
}

// History implements tui.Source: the rows of `history --all`, which only an
// elevated administrator can read. A note `history` would print on stderr
// comes back in a *tui.Partial instead.
func (s *uiSource) History(context.Context) ([]tui.HistoryRow, error) {
	if !s.e.admin() {
		return nil, tui.ErrHistoryNeedsAdmin
	}
	s.history.Lock()
	defer s.history.Unlock()
	var note bytes.Buffer
	ce := *s.e
	ce.errOut = &note
	rows, err := ce.historyRows(s.c, true)
	if err != nil {
		return nil, err
	}
	out := make([]tui.HistoryRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, tui.HistoryRow{Time: r.at, Caller: r.caller, Kind: r.kind, Reason: r.reason, Build: r.build})
	}
	if n := strings.TrimSpace(note.String()); n != "" {
		return out, &tui.Partial{Notes: strings.Split(n, "\n")}
	}
	return out, nil
}

// Events implements tui.Source: the newest events of the audit service's
// and the CLI's JSON lines folders and of outputs.jsonl.dir when set.
func (s *uiSource) Events(_ context.Context, max int) ([]tui.EventRow, error) {
	p := s.c.paths()
	dirs := []string{p.AuditEvents(), p.CLIEvents()}
	var notes []string
	if cfg, _, _, err := s.c.loadConfig(); err != nil {
		notes = append(notes, "outputs.jsonl.dir not known: "+err.Error())
	} else if j := cfg.Outputs.JSONL; j != nil && j.Dir != "" {
		dirs = append(dirs, j.Dir)
	}
	rows, err := tui.ReadEvents(dirs, max)
	var part *tui.Partial
	if errors.As(err, &part) {
		notes = append(notes, part.Notes...)
	} else if err != nil {
		return nil, err
	}
	if len(notes) > 0 {
		return rows, &tui.Partial{Notes: notes}
	}
	return rows, nil
}
