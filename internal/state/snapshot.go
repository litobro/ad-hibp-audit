package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// snapshot.json is how the sync service learns the audit's state without
// opening audit.db (each database has one owning identity, so neither
// service can lock the other out). The audit service writes it atomically
// after every run; the sync service treats it as untrusted input.
const (
	SnapshotVersion = 1
	// MaxSnapshotBytes caps what ReadSnapshot reads.
	MaxSnapshotBytes = 32 << 20
	// snapshotSkew is how far in the future a timestamp may be.
	snapshotSkew = 5 * time.Minute
)

// ErrBadSnapshot is returned for a snapshot that fails validation.
var ErrBadSnapshot = errors.New("state: invalid snapshot")

// Snapshot is the audit state the sync service needs: the open flags (for
// the early re-check trigger and the status pipe), the mode and the last
// nightly run. It holds no hashes.
type Snapshot struct {
	Version     int       `json:"version"`
	WrittenAt   time.Time `json:"written_at"`
	Mode        Mode      `json:"mode"`
	CleanRuns   int       `json:"clean_runs"`
	BacklogDone bool      `json:"backlog_done"`
	LastNightly time.Time `json:"last_nightly"`
	// Pause is set only while a pause is active, so a snapshot without one
	// has no "pause" key and an older build still reads it.
	Pause     *SnapshotPause `json:"pause,omitempty"`
	Counts    map[string]int `json:"counts,omitempty"`
	OpenFlags []SnapshotFlag `json:"flags"`
}

// SnapshotPause is the active pause as the sync service sees it.
type SnapshotPause struct {
	Since  time.Time `json:"since"`
	Until  time.Time `json:"until"`
	By     string    `json:"by"`
	Reason string    `json:"reason"`
}

// Paused reports whether a pause is active at now.
func (s *Snapshot) Paused(now time.Time) bool {
	return s.Pause != nil && s.Pause.Until.After(now)
}

// SnapshotFlag is one open flag.
type SnapshotFlag struct {
	GUID           string    `json:"guid"` // 32 hex digits, wire byte order
	SAM            string    `json:"sam"`
	FlaggedAt      time.Time `json:"flagged_at"`
	OrigPwdLastSet int64     `json:"orig_pwd_last_set"`
	ExpiresAt      time.Time `json:"expires_at"`
	Offences       int       `json:"offences"`
	Status         string    `json:"status"`
}

// Snapshot reads the current audit state. counts are the last run's
// summary counts.
func (a *AuditDB) Snapshot(now time.Time, counts map[string]int) (Snapshot, error) {
	s := Snapshot{Version: SnapshotVersion, WrittenAt: now.UTC(), Counts: counts, OpenFlags: []SnapshotFlag{}}
	var err error
	if s.Mode, s.CleanRuns, err = a.Mode(); err != nil {
		return s, err
	}
	if s.BacklogDone, err = a.BacklogDone(); err != nil {
		return s, err
	}
	if s.LastNightly, err = a.LastNightly(); err != nil {
		return s, err
	}
	p, err := a.Pause(now)
	if err != nil {
		return s, err
	}
	if p != nil {
		s.Pause = &SnapshotPause{Since: p.Since.UTC(), Until: p.Until.UTC(), By: p.By, Reason: p.Reason}
	}
	flags, err := a.Flags()
	if err != nil {
		return s, err
	}
	for _, f := range flags {
		s.OpenFlags = append(s.OpenFlags, SnapshotFlag{GUID: hex.EncodeToString(f.GUID[:]), SAM: f.SAM, FlaggedAt: f.FlaggedAt.UTC(),
			OrigPwdLastSet: f.OrigPwdLastSet, ExpiresAt: f.ExpiresAt.UTC(), Offences: f.Offences, Status: f.Status})
	}
	return s, nil
}

// WriteSnapshot writes s to path atomically: a temporary file in the same
// folder, synced, passed to prepare (which may adjust its ACL), then
// renamed over path.
func WriteSnapshot(path string, s Snapshot, prepare func(tmp string) error) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".snapshot-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if prepare != nil {
		if err := prepare(tmp); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// ReadSnapshot reads and validates path. A missing file returns an error
// wrapping os.ErrNotExist.
func ReadSnapshot(path string, now time.Time) (*Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxSnapshotBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrBadSnapshot, MaxSnapshotBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var s Snapshot
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadSnapshot, err)
	}
	if rest := bytes.TrimLeft(b[dec.InputOffset():], " \t\r\n"); len(rest) > 0 {
		return nil, fmt.Errorf("%w: trailing data", ErrBadSnapshot)
	}
	if err := s.validate(now); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadSnapshot, err)
	}
	return &s, nil
}

func (s *Snapshot) validate(now time.Time) error {
	limit := now.Add(snapshotSkew)
	future := func(name string, t time.Time) error {
		if t.After(limit) {
			return fmt.Errorf("%s %s is in the future", name, t.Format(time.RFC3339))
		}
		return nil
	}
	if s.Version != SnapshotVersion {
		return fmt.Errorf("version %d, want %d", s.Version, SnapshotVersion)
	}
	switch s.Mode {
	case ModeReportOnly, ModeAuto, ModeEnforced:
	default:
		return fmt.Errorf("mode %q", s.Mode)
	}
	if s.CleanRuns < 0 {
		return errors.New("negative clean_runs")
	}
	if err := errors.Join(future("written_at", s.WrittenAt), future("last_nightly", s.LastNightly)); err != nil {
		return err
	}
	if p := s.Pause; p != nil {
		if !p.Until.After(p.Since) {
			return errors.New("pause until is not after since")
		}
		if p.Until.After(s.WrittenAt.Add(MaxPause + snapshotSkew)) {
			return fmt.Errorf("pause until %s is too far ahead", p.Until.Format(time.RFC3339))
		}
		if HasControl(p.By) || HasControl(p.Reason) {
			return errors.New("control character in pause by or reason")
		}
	}
	for k, v := range s.Counts {
		if v < 0 {
			return fmt.Errorf("negative count %s", k)
		}
	}
	seen := map[string]bool{}
	for i, f := range s.OpenFlags {
		g, err := hex.DecodeString(f.GUID)
		if err != nil || len(g) != 16 {
			return fmt.Errorf("flag %d: bad guid", i)
		}
		if seen[f.GUID] {
			return fmt.Errorf("flag %d: duplicate guid", i)
		}
		seen[f.GUID] = true
		if HasControl(f.SAM) || HasControl(f.Status) {
			return fmt.Errorf("flag %d: control character in sam or status", i)
		}
		if f.Status != StatusFlagged && f.Status != StatusEnforceFailed {
			return fmt.Errorf("flag %d: status %q", i, f.Status)
		}
		if f.Offences < 0 {
			return fmt.Errorf("flag %d: negative offences", i)
		}
		if err := future(fmt.Sprintf("flag %d flagged_at", i), f.FlaggedAt); err != nil {
			return err
		}
	}
	return nil
}

// Flags returns the open flags (it satisfies the syncer's FlagReader).
func (s *Snapshot) Flags() ([]Flag, error) {
	out := make([]Flag, 0, len(s.OpenFlags))
	for _, f := range s.OpenFlags {
		var g ad.GUID
		b, _ := hex.DecodeString(f.GUID) // validated by ReadSnapshot
		copy(g[:], b)
		out = append(out, Flag{GUID: g, SAM: f.SAM, FlaggedAt: f.FlaggedAt, OrigPwdLastSet: f.OrigPwdLastSet,
			ExpiresAt: f.ExpiresAt, Offences: f.Offences, Status: f.Status})
	}
	return out, nil
}

// FlagOf returns the open flag for g, or nil.
func (s *Snapshot) FlagOf(g ad.GUID) *Flag {
	flags, _ := s.Flags()
	for i := range flags {
		if flags[i].GUID == g {
			return &flags[i]
		}
	}
	return nil
}

// HasControl reports whether s holds a C0 or C1 control character, DEL, or
// a Unicode line or paragraph separator (U+2028, U+2029): the characters
// the snapshot validator refuses. Text published in snapshot.json (a pause
// reason, its author) is checked with it before it is written.
func HasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return true
		}
	}
	return false
}
