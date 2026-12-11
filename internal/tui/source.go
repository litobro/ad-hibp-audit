// Package tui is the full-screen dashboard of `adhibp ui`. It knows nothing
// about pipes, files or the registry: a Source answers its questions and the
// cli package wires the real one.
package tui

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/service"
)

// Source answers the dashboard's questions. An error is shown in the tab
// that asked; a *Partial error comes with usable rows.
type Source interface {
	Status(ctx context.Context) (service.Status, error)
	Flags(ctx context.Context) ([]service.FlagRow, error)
	User(ctx context.Context, sam string) (service.UserStatus, error)
	Drift(ctx context.Context) (service.DriftView, error)
	History(ctx context.Context) ([]HistoryRow, error)
	Events(ctx context.Context, max int) ([]EventRow, error)
}

// HistoryRow is one row of `adhibp history --all`.
type HistoryRow struct {
	Time                        time.Time
	Caller, Kind, Reason, Build string
}

// EventRow is one event from a JSON lines file.
type EventRow struct {
	Time         time.Time
	ID, Severity int
	Name         string
	// Summary renders the event's fields on one line.
	Summary string
}

// Runner runs one adhibp command line and returns its output and exit code
// (the TUI's actions; nil means none).
type Runner func(args []string) (output string, exitCode int)

// ErrHistoryNeedsAdmin is what the History tab shows to a caller who is not
// an elevated administrator.
var ErrHistoryNeedsAdmin = errors.New("history needs an elevated administrator")

// Partial is returned with usable rows: More counts rows left out (to fit
// one pipe message) and Notes say what could not be read.
type Partial struct {
	More  int
	Notes []string
}

func (p *Partial) Error() string {
	var parts []string
	if p.More > 0 {
		parts = append(parts, fmt.Sprintf("+%d more not shown", p.More))
	}
	return strings.Join(append(parts, p.Notes...), "; ")
}

// maxTail is how much of the end of one events file is read: a busy day's
// file is not read whole every refresh.
const maxTail = 4 << 20

// ReadEvents returns the newest max events of the events-*.jsonl files in
// dirs, newest first. A folder that does not exist is empty; one that
// cannot be read is skipped and named in a *Partial error. An event that
// appears in two folders (the audit service's and the configured output
// folder) is shown once.
func ReadEvents(dirs []string, max int) ([]EventRow, error) {
	var all []EventRow
	var notes []string
	seenDir := map[string]bool{}
	seen := map[string]bool{}
	for _, d := range dirs {
		if d == "" || seenDir[d] {
			continue
		}
		seenDir[d] = true
		rows, err := readEventDir(d, max)
		if err != nil {
			notes = append(notes, fmt.Sprintf("could not read %s: %v", d, err))
			continue
		}
		for _, r := range rows {
			k := strconv.FormatInt(r.Time.UnixNano(), 10) + "|" + strconv.Itoa(r.ID) + "|" + r.Name + "|" + r.Summary
			if !seen[k] {
				seen[k] = true
				all = append(all, r)
			}
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Time.After(all[j].Time) })
	if max >= 0 && len(all) > max {
		all = all[:max]
	}
	if len(notes) > 0 {
		return all, &Partial{Notes: notes}
	}
	return all, nil
}

// readEventDir reads the newest files of dir until it has max events.
func readEventDir(dir string, max int) ([]EventRow, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if e.Type().IsRegular() && strings.HasPrefix(n, "events-") && strings.HasSuffix(n, ".jsonl") {
			names = append(names, n)
		}
	}
	// events-YYYY-MM-DD.jsonl: the newest day sorts last.
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	var rows []EventRow
	for _, n := range names {
		rs, err := readEventFile(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		rows = append(rows, rs...)
		if len(rows) >= max {
			break
		}
	}
	return rows, nil
}

type jsonEvent struct {
	ID       int               `json:"id"`
	Name     string            `json:"name"`
	Severity int               `json:"severity"`
	Time     string            `json:"time"`
	Account  string            `json:"account"`
	Fields   map[string]string `json:"fields"`
}

// readEventFile parses the last maxTail bytes of one file, skipping lines
// that are not events.
func readEventFile(path string) ([]EventRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	partial := false
	if fi.Size() > maxTail {
		if _, err := f.Seek(fi.Size()-maxTail, io.SeekStart); err != nil {
			return nil, err
		}
		partial = true
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var rows []EventRow
	for sc.Scan() {
		if partial { // the first line read is cut
			partial = false
			continue
		}
		var je jsonEvent
		if json.Unmarshal(sc.Bytes(), &je) != nil || je.ID == 0 {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, je.Time)
		if err != nil {
			continue
		}
		rows = append(rows, EventRow{Time: t, ID: je.ID, Severity: je.Severity, Name: oneLine(je.Name), Summary: summary(je)})
	}
	// A line too long to be an event ends the file early; what was read
	// is still shown.
	return rows, nil
}

// summary renders an event's account and fields as key=value pairs.
func summary(je jsonEvent) string {
	var parts []string
	if je.Account != "" {
		parts = append(parts, "account="+oneLine(je.Account))
	}
	keys := make([]string, 0, len(je.Fields))
	for k := range je.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, oneLine(k)+"="+oneLine(je.Fields[k]))
	}
	return strings.Join(parts, " ")
}

// oneLine folds whitespace, newlines included, to single spaces and drops
// other control characters, so a field cannot break the screen.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' || r == 0x7f || r >= 0x80 && r < 0xa0 {
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
