package audit

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// newRunID is a UTC timestamp plus a 4-hex-digit random suffix, e.g.
// 20261203T020000Z-1a2b. It can never be mistaken for hash material.
func newRunID(t time.Time) string {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%02x%02x", t.UTC().Format("20060102T150405Z"), b[0], b[1])
}

// hashLike matches 32 or more consecutive hex characters (an NT hash is 32).
var hashLike = regexp.MustCompile(`[0-9a-fA-F]{32,}`)

// reportAccount is one account line. It carries the account name only: no
// objectGUID, DN or hash material.
type reportAccount struct {
	Type       string `json:"type"`
	User       string `json:"user"`
	Action     string `json:"action"`
	Event      int    `json:"event,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
	Breached   bool   `json:"breached"`
	Privileged bool   `json:"privileged,omitempty"`
	NoPassword bool   `json:"no_password,omitempty"`
	Error      string `json:"error,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

type reportSummary struct {
	Type           string `json:"type"`
	RunID          string `json:"run_id"`
	Kind           string `json:"kind"`
	Mode           string `json:"mode"`
	StoreVersion   string `json:"store_version,omitempty"`
	Started        string `json:"started"`
	Finished       string `json:"finished"`
	Scanned        int    `json:"scanned"`
	Breached       int    `json:"breached"`
	Flagged        int    `json:"flagged"`
	Cleared        int    `json:"cleared"`
	Queued         int    `json:"queued"`
	Errors         int    `json:"errors"`
	Partial        bool   `json:"partial"`
	Clean          bool   `json:"clean"`
	BreakerTripped bool   `json:"breaker_tripped"`
	Result         string `json:"result"`
	DroppedLines   int    `json:"dropped_lines,omitempty"`
}

// writeReport writes ReportDir/<run_id>.jsonl: one line per account reached
// by the scan, then a summary line. A line that would contain a 32-hex run
// outside the account name is dropped and counted. An empty ReportDir disables the report.
func (r *runner) writeReport(runErr error) {
	if r.d.ReportDir == "" {
		return
	}
	path := filepath.Join(r.d.ReportDir, r.runID+".jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		r.reportErr = err
		return
	}
	w := bufio.NewWriter(f)
	dropped := 0
	// line writes v, unless its JSON holds a 32-hex run. For an account line
	// the check leaves the account name out: the name is directory data, not
	// hash material, and a service account may be named after a GUID.
	line := func(v any, check any) {
		b, err := json.Marshal(v)
		c := b
		if err == nil && check != nil {
			c, err = json.Marshal(check)
		}
		if err != nil || hashLike.Match(c) {
			dropped++
			return
		}
		w.Write(b)
		w.WriteByte('\n')
	}
	for _, a := range r.accounts {
		if !a.scanned {
			continue
		}
		ra := reportAccount{
			Type: "account", User: a.user.SAM, Action: actionCode(a.dec.Action), Event: a.dec.Event,
			Reason: reasonIfAny(a), Outcome: a.outcome, Breached: a.breached,
			Privileged: a.privileged || a.user.AdminCount, NoPassword: a.noPassword, Error: a.errCode, Detail: a.detail,
		}
		check := ra
		check.User = ""
		line(ra, check)
	}
	result := "ok"
	switch {
	case errors.Is(runErr, ErrStoreInvalid):
		result = "store_invalid"
	case runErr != nil:
		result = "error"
	}
	s := r.sum
	line(reportSummary{
		Type: "summary", RunID: r.runID, Kind: r.kind.String(), Mode: string(r.mode), StoreVersion: r.storeVer,
		Started: r.start.UTC().Format(time.RFC3339), Finished: r.now().UTC().Format(time.RFC3339),
		Scanned: s.Scanned, Breached: s.Breached, Flagged: s.Flagged, Cleared: s.Cleared, Queued: s.Queued,
		Errors: s.Errors + r.dropped, Partial: r.partial, Clean: s.Clean, BreakerTripped: s.BreakerTripped,
		Result: result, DroppedLines: dropped,
	}, nil)
	if err := w.Flush(); err != nil {
		r.reportErr = err
	}
	if err := f.Close(); err != nil && r.reportErr == nil {
		r.reportErr = err
	}
	r.dropped += dropped
}

func reasonIfAny(a *account) string {
	if a.dec.Action == None {
		return ""
	}
	return reasonCode(a.dec)
}
