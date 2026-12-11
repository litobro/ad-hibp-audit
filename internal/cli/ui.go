package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/tui"
)

const uiHelp = `usage: adhibp ui [--root DIR] [--config FILE]

A full-screen dashboard: live state from the sync service's status pipe,
flagged accounts, config history, drift and recent events. It refreshes
every 5 seconds and needs a console window of at least 80x24. It makes no
changes.`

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
	m := tui.New(newUISource(e, &c), nil, e.admin(), e.now)
	if _, err := tea.NewProgram(m, tea.WithAltScreen(), tea.WithOutput(e.out)).Run(); err != nil {
		return e.finish("ui", err)
	}
	return 0
}

// uiSource answers the dashboard from the status pipe, the config history
// and the JSON lines folders, one question at a time.
type uiSource struct {
	e  *env
	c  *common
	mu sync.Mutex
}

func newUISource(e *env, c *common) *uiSource { return &uiSource{e: e, c: c} }

func (s *uiSource) ask(req service.Request) (service.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.e.ask(req)
}

// Status implements tui.Source.
func (s *uiSource) Status(context.Context) (service.Status, error) {
	resp, err := s.ask(service.Request{Op: service.OpStatus})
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
func (s *uiSource) Flags(context.Context) ([]service.FlagRow, error) {
	resp, err := s.ask(service.Request{Op: service.OpFlags})
	if err != nil {
		return nil, err
	}
	if resp.FlagsTruncated > 0 {
		return resp.Flags, &tui.Partial{More: resp.FlagsTruncated}
	}
	return resp.Flags, nil
}

// User implements tui.Source.
func (s *uiSource) User(_ context.Context, sam string) (service.UserStatus, error) {
	resp, err := s.ask(service.Request{Op: service.OpUser, User: sam})
	if err != nil {
		return service.UserStatus{}, err
	}
	if resp.User == nil {
		return service.UserStatus{}, errors.New("the service sent no account")
	}
	return *resp.User, nil
}

// Drift implements tui.Source.
func (s *uiSource) Drift(context.Context) (service.DriftView, error) {
	resp, err := s.ask(service.Request{Op: service.OpDrift})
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
	s.mu.Lock()
	defer s.mu.Unlock()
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
