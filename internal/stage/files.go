package stage

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// PSOChange is one PSO's part of a staged entry.
type PSOChange struct {
	Role     string         `json:"role"` // "baseline" | "rotate"
	GUID     string         `json:"guid"` // 32 hex, wire order
	Name     string         `json:"name"`
	DN       string         `json:"dn"`
	Attrs    []string       `json:"attrs"`    // subset of ad.StageableAttributes
	Expected ad.PSOSettings `json:"expected"` // only Attrs are meaningful
	New      ad.PSOSettings `json:"new"`
}

// Entry is one staged change.
type Entry struct {
	ID           string      `json:"id"`  // "s" + UTC yyyymmddThhmmss + "-" + 4 hex
	Due          time.Time   `json:"due"` // UTC
	Created      time.Time   `json:"created"`
	Caller       string      `json:"caller"`
	Reason       string      `json:"reason"`
	ConfigSHA256 string      `json:"config_sha256"`
	Weaken       bool        `json:"weaken"`
	PSOs         []PSOChange `json:"psos"`
}

// Staged is the content of staged.json.
type Staged struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

// Due is the content of due.json: the due times of pending entries.
type Due struct {
	Version int         `json:"version"`
	Due     []time.Time `json:"due"`
}

// Result is one line of results.jsonl. Outcome is applied, drifted, paused,
// write_failed or late.
type Result struct {
	ID      string            `json:"id"`
	At      time.Time         `json:"at"`
	Outcome string            `json:"outcome"`
	Detail  string            `json:"detail,omitempty"`
	Before  map[string]string `json:"before,omitempty"`
	After   map[string]string `json:"after,omitempty"`
}

// PauseFile is the content of pause.json; a zero Until means not paused.
type PauseFile struct {
	Until time.Time `json:"until"`
}

func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// ReadStaged reads staged.json. A missing file is an empty Staged.
func ReadStaged(path string) (Staged, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Staged{Version: 1}, nil
	}
	if err != nil {
		return Staged{}, err
	}
	var s Staged
	if err := decodeStrict(b, &s); err != nil {
		return Staged{}, fmt.Errorf("stage: %s: %w", path, err)
	}
	if err := validate(s); err != nil {
		return Staged{}, fmt.Errorf("stage: %s: %w", path, err)
	}
	return s, nil
}

func validate(s Staged) error {
	if s.Version != 1 {
		return fmt.Errorf("stage: unsupported version %d", s.Version)
	}
	seen := map[string]bool{}
	for _, e := range s.Entries {
		if e.ID == "" {
			return errors.New("stage: entry without id")
		}
		if seen[e.ID] {
			return fmt.Errorf("stage: duplicate entry id %s", e.ID)
		}
		seen[e.ID] = true
		if e.Due.Location() != time.UTC || e.Created.Location() != time.UTC {
			return fmt.Errorf("stage: %s: times must be UTC", e.ID)
		}
		if len(e.PSOs) == 0 {
			return fmt.Errorf("stage: %s: no PSO changes", e.ID)
		}
		for _, c := range e.PSOs {
			if c.Role != "baseline" && c.Role != "rotate" {
				return fmt.Errorf("stage: %s: unknown role %q", e.ID, c.Role)
			}
			if len(c.Attrs) == 0 {
				return fmt.Errorf("stage: %s: change for %s has no attrs", e.ID, c.Role)
			}
			for _, a := range c.Attrs {
				if !slices.Contains(ad.StageableAttributes, a) {
					return fmt.Errorf("stage: %s: %s is not a stageable attribute", e.ID, a)
				}
			}
		}
	}
	return nil
}

// WriteStaged validates s and hands its JSON to write. It does not touch the
// file system itself.
func WriteStaged(write func(path string, b []byte) error, path string, s Staged) error {
	if err := validate(s); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return write(path, append(b, '\n'))
}

// DueOf returns the sorted, unique due times of s.
func DueOf(s Staged) Due {
	d := Due{Version: 1, Due: []time.Time{}}
	for _, e := range s.Entries {
		d.Due = append(d.Due, e.Due.UTC())
	}
	slices.SortFunc(d.Due, func(a, b time.Time) int { return a.Compare(b) })
	d.Due = slices.CompactFunc(d.Due, func(a, b time.Time) bool { return a.Equal(b) })
	return d
}

// ReadDue reads due.json. A missing file is an empty Due.
func ReadDue(path string) (Due, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Due{Version: 1}, nil
	}
	if err != nil {
		return Due{}, err
	}
	var d Due
	if err := decodeStrict(b, &d); err != nil {
		return Due{}, fmt.Errorf("stage: %s: %w", path, err)
	}
	if d.Version != 1 {
		return Due{}, fmt.Errorf("stage: %s: unsupported version %d", path, d.Version)
	}
	return d, nil
}

// Outcomes are the outcomes adhibp-pso records in results.jsonl.
var Outcomes = []string{"applied", "drifted", "paused", "write_failed", "late"}

// Bounds of the text of a result read back (see ReadResults).
const (
	maxResultDetail = 512
	maxResultValue  = 128
	maxResultLine   = 1 << 20
)

// ReadResults reads results.jsonl. A missing file is empty; every unparsable
// line (a torn append, corruption) is skipped. The file is written by the
// PSO gMSA and read by elevated administrators, so it is untrusted: a line
// whose outcome is not one of Outcomes is skipped, and the detail and the
// before and after values are cleaned (CleanText) and bounded.
func ReadResults(path string) ([]Result, error) {
	rs, _, err := ReadResultsCounted(path)
	return rs, err
}

// ReadResultsCounted is ReadResults that also counts the lines skipped for
// an unknown outcome, for a reader to warn about.
func ReadResultsCounted(path string) (rs []Result, unknown int, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	// Split rather than bufio.Scanner: a line over maxResultLine (no
	// result is that long) is skipped, and the lines after it still read.
	for _, l := range bytes.Split(b, []byte{'\n'}) {
		l = bytes.TrimSpace(l)
		if len(l) == 0 || len(l) > maxResultLine {
			continue
		}
		var r Result
		if json.Unmarshal(l, &r) != nil {
			continue
		}
		if !slices.Contains(Outcomes, r.Outcome) {
			unknown++
			continue
		}
		r.Detail = CleanText(r.Detail, maxResultDetail)
		r.Before, r.After = cleanValues(r.Before), cleanValues(r.After)
		rs = append(rs, r)
	}
	return rs, unknown, nil
}

func cleanValues(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[CleanText(k, maxResultValue)] = CleanText(v, maxResultValue)
	}
	return out
}

// CleanText makes untrusted text safe to print and store on one line: it
// drops control characters (C0, C1, DEL, ESC included) and Unicode format
// characters (bidirectional overrides, zero-width characters), folds all
// whitespace, line breaks included, to single spaces, and cuts the result
// to at most max bytes at a rune boundary, ending a cut string with "…".
func CleanText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r) || r == 0x2028 || r == 0x2029:
			return ' '
		case r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	n := max - len("…")
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// CheckAppend opens path for append (creating it if needed) and closes it:
// adhibp-pso writes AD only when it can then record the result.
func CheckAppend(path string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// AppendResult appends r as one line, creating the file if needed.
func AppendResult(path string, r Result) error {
	r.At = r.At.UTC()
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	// A crash mid-append can leave a line without its newline; start the new
	// record on a fresh line so it is not glued onto the fragment.
	if fr, err := os.Open(path); err == nil {
		var last [1]byte
		if st, err := fr.Stat(); err == nil && st.Size() > 0 {
			if _, err := fr.ReadAt(last[:], st.Size()-1); err == nil && last[0] != '\n' {
				b = append([]byte{'\n'}, b...)
			}
		}
		fr.Close()
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ReadPause reads pause.json against the real clock.
func ReadPause(path string) (until time.Time, paused bool, err error) {
	return ReadPauseAt(path, time.Now())
}

// ReadPauseAt reads pause.json. A missing file, a zero until or an until not
// after now means not paused. An unparsable file means paused, with the error.
func ReadPauseAt(path string, now time.Time) (until time.Time, paused bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, true, err
	}
	var p PauseFile
	if err := decodeStrict(b, &p); err != nil {
		return time.Time{}, true, fmt.Errorf("stage: %s: %w", path, err)
	}
	if p.Until.IsZero() || !p.Until.After(now) {
		return p.Until, false, nil
	}
	return p.Until, true, nil
}

// Final reports whether outcome ends an entry; only "paused" does not.
func Final(outcome string) bool { return outcome != "paused" }

// NewID returns "s" + UTC yyyymmddThhmmss + "-" + 4 hex from rnd (crypto/rand
// when rnd is nil).
func NewID(now time.Time, rnd io.Reader) string {
	if rnd == nil {
		rnd = rand.Reader
	}
	var b [2]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil {
		panic("stage: no randomness: " + err.Error())
	}
	return "s" + now.UTC().Format("20060102T150405") + "-" + hex.EncodeToString(b[:])
}
