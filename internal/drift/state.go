package drift

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// StateFormat is the drift.json format this build reads and writes.
const StateFormat = 1

// AlertInterval is the minimum time between two 1402 events with the same
// detail code.
const AlertInterval = 24 * time.Hour

// Open is a finding the hourly job has reported and still sees.
type Open struct {
	Finding   Finding   `json:"finding"`
	FirstSeen time.Time `json:"first_seen"`
	// Hash is valueHash of the values last raised; a change raises the
	// finding again.
	Hash string `json:"hash,omitempty"`
}

// valueHash is a short hash of a finding's expected and found values.
func valueHash(f Finding) string {
	sum := sha256.Sum256([]byte(f.Expected + "\x00" + f.Found))
	return hex.EncodeToString(sum[:])[:16]
}

// State is the sync service's drift record (state\sync\drift.json): the
// open findings by Finding.Key, when each 1402 alert key last alerted (the
// detail code, or detail|row for not_readable and check_failed rows),
// the desired version of the last completed check, and the desired.json
// problem (desired_missing or desired_unreadable) of the last check, if any.
type State struct {
	Format         int                  `json:"format"`
	Open           map[string]Open      `json:"open"`
	Alerted        map[string]time.Time `json:"alerted"`
	Version        int64                `json:"version"`
	DesiredProblem string               `json:"desired_problem,omitempty"`
}

// NewState returns an empty state.
func NewState() State {
	return State{Format: StateFormat, Open: map[string]Open{}, Alerted: map[string]time.Time{}}
}

// LoadState reads drift.json. A missing file is an empty state and no
// error; a file that cannot be read or parsed, or has another format,
// returns an empty state and the error.
func LoadState(path string) (State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return NewState(), nil
	}
	if err != nil {
		return NewState(), err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return NewState(), fmt.Errorf("drift: %s: %w", path, err)
	}
	if s.Format != StateFormat {
		return NewState(), fmt.Errorf("drift: %s: format %d, this build reads format %d", path, s.Format, StateFormat)
	}
	if s.Open == nil {
		s.Open = map[string]Open{}
	}
	if s.Alerted == nil {
		s.Alerted = map[string]time.Time{}
	}
	return s, nil
}

// Save writes s to path atomically: a temporary file in the same folder
// (so it inherits the folder's ACL), then a rename over path.
func (s State) Save(path string) error {
	s.Format = StateFormat
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(append(b, '\n'))
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = renameRetry(tmp, path)
	}
	if werr != nil {
		_ = os.Remove(tmp)
		return werr
	}
	return nil
}

// Rename retries for Save: a reader (the digest, an administrator) may hold
// drift.json open for a moment. The portable code retries any rename error.
const (
	renameRetries    = 10
	renameRetryDelay = 200 * time.Millisecond
)

// Seams for tests.
var (
	stateRename = os.Rename
	stateSleep  = time.Sleep
)

func renameRetry(from, to string) error {
	err := stateRename(from, to)
	for i := 0; i < renameRetries && err != nil; i++ {
		stateSleep(renameRetryDelay)
		err = stateRename(from, to)
	}
	return err
}

// codeValued are the attributes whose expected and found values are codes
// or numbers (PSO settings, flags, types, presence), never a DN, SID or
// account name.
var codeValued = map[string]bool{
	"min_length": true, "history": true, "complexity": true, "max_age": true, "min_age": true,
	"lockout.threshold": true, "lockout.duration": true, "lockout.window": true, "precedence": true,
	"reversible": true, "enabled": true, "group_type": true, "start_type": true, "exists": true,
	"reparse point": true,
}

// CodeValued reports whether a finding's values are codes or numbers only,
// so they may be shown where names are hidden. Every other attribute's
// values (applies_to, owner, guard, ace, retrievers, spns, account,
// command, acl, sddl, name) can carry names and DNs.
func CodeValued(attribute string) bool { return codeValued[attribute] }

// AlertDue reports whether the 1402 alert key (a detail code, or
// detail|row for per-row codes) may alert at now: never before, or at
// least AlertInterval ago.
func (s State) AlertDue(detail string, now time.Time) bool {
	last, ok := s.Alerted[detail]
	return !ok || now.Sub(last) >= AlertInterval
}

// clone returns a copy of s whose maps are its own.
func (s State) clone() State {
	out := s
	out.Open = make(map[string]Open, len(s.Open))
	for k, v := range s.Open {
		out.Open[k] = v
	}
	out.Alerted = make(map[string]time.Time, len(s.Alerted))
	for k, v := range s.Alerted {
		out.Alerted[k] = v
	}
	return out
}

// Reconcile is ReconcileChecked with every row checked.
func Reconcile(prev State, now []Finding, at time.Time) (next State, raised, cleared []Finding) {
	return ReconcileChecked(prev, now, nil, at)
}

// ReconcileChecked merges this check's findings into prev, keyed by
// Finding.Key. A new key is raised (first seen at); a known key stays open
// and is not raised again while its values stay the same; a key no longer found is
// cleared, unless errs show its row could not be checked this time, in
// which case it stays open. A known key whose expected or found value
// changed is raised again (first seen kept). raised and cleared come back
// sorted by Key.
func ReconcileChecked(prev State, now []Finding, errs []CheckError, at time.Time) (next State, raised, cleared []Finding) {
	next = prev.clone()
	if next.Format == 0 {
		next.Format = StateFormat
	}
	next.Open = map[string]Open{}
	for _, f := range now {
		h := valueHash(f)
		if o, ok := prev.Open[f.Key]; ok {
			old := o.Hash
			if old == "" { // written before value hashes
				old = valueHash(o.Finding)
			}
			next.Open[f.Key] = Open{Finding: f, FirstSeen: o.FirstSeen, Hash: h}
			if old != h {
				raised = append(raised, f)
			}
			continue
		}
		next.Open[f.Key] = Open{Finding: f, FirstSeen: at, Hash: h}
		raised = append(raised, f)
	}
	for k, o := range prev.Open {
		if _, ok := next.Open[k]; ok {
			continue
		}
		if unchecked(o.Finding, errs) {
			next.Open[k] = o
			continue
		}
		cleared = append(cleared, o.Finding)
	}
	byKey := func(a, b Finding) int { return strings.Compare(a.Key, b.Key) }
	slices.SortFunc(raised, byKey)
	slices.SortFunc(cleared, byKey)
	return next, raised, cleared
}

// stoppedRow is the CheckError row of a check that stopped part-way.
const stoppedRow = "drift check"

// unchecked reports whether one of errs is a row that produces f, so f's
// absence from this check proves nothing.
func unchecked(f Finding, errs []CheckError) bool {
	if len(errs) == 0 {
		return false
	}
	rows := map[string]bool{}
	for _, a := range rowAttrs(f) {
		rows[f.Kind+" "+f.Object+" "+a] = true
	}
	for _, e := range errs {
		if e.Row == stoppedRow || rows[e.Row] {
			return true
		}
	}
	return false
}

// rowAttrs are the CheckError row attributes (Compare's read units) whose
// failure leaves f unchecked.
func rowAttrs(f Finding) []string {
	switch f.Kind {
	case "pso":
		return []string{"settings", f.Attribute}
	case "group":
		switch f.Attribute {
		case "owner", "guard":
			return []string{"security_descriptor"}
		}
		return []string{"attributes", "security_descriptor"}
	case "ace":
		return []string{"security_descriptor"}
	case "gmsa":
		return []string{"state"}
	case "service":
		return []string{"settings", f.Attribute}
	case "path":
		return []string{"acl"}
	}
	return []string{f.Attribute}
}
