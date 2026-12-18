package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// PipeName is the sync service's status pipe.
const PipeName = `\\.\pipe\adhibp`

// Pipe operations.
const (
	OpStatus    = "status"
	OpUser      = "user"
	OpSecretSet = "secret-set"
	OpRunJob    = "run-job"
	// OpFlags and OpDrift are read-only, like OpStatus and OpUser: they go to
	// every caller the pipe admits and emit no event.
	OpFlags = "flags"
	OpDrift = "drift"
)

// SecretSMTP is the only secret name secret-set accepts.
const SecretSMTP = "smtp"

// MaxMessage bounds one request or response line.
const MaxMessage = 64 << 10

// ErrAccessDenied is returned for an operation the caller may not perform.
var ErrAccessDenied = errors.New("access denied")

// Request is one pipe request, sent as a single JSON line.
type Request struct {
	Op string `json:"op"`
	// User is the sAMAccountName for OpUser.
	User string `json:"user,omitempty"`
	// Name and Secret are for OpSecretSet; Name must be "smtp".
	Name   string `json:"name,omitempty"`
	Secret string `json:"secret,omitempty"`
	// Job is sync or hashes (run-job). AllowUnreadableCurrent lets a hashes
	// update proceed although the current store cannot be read.
	Job                    string `json:"job,omitempty"`
	AllowUnreadableCurrent bool   `json:"allow_unreadable_current,omitempty"`
	// Reason is recorded with state-changing operations (event 1900).
	Reason string `json:"reason,omitempty"`
}

// Caller is the pipe client as identified by the server, never by the request.
type Caller struct {
	// Name is the client's account (DOMAIN\user), for event 1900.
	Name string
	// Admin is true for an elevated member of Administrators.
	Admin bool
}

// Response is one pipe response, sent as a single JSON line.
type Response struct {
	OK     bool        `json:"ok"`
	Error  string      `json:"error,omitempty"`
	Status *Status     `json:"status,omitempty"`
	User   *UserStatus `json:"user,omitempty"`
	// Flags answers OpFlags, newest flag first. FlagsTruncated counts the
	// oldest rows left out so the response fits MaxMessage.
	Flags          []FlagRow  `json:"flags,omitempty"`
	FlagsTruncated int        `json:"flags_truncated,omitempty"`
	Drift          *DriftView `json:"drift,omitempty"`
}

// FlagRow is one open flag, from the audit snapshot.
type FlagRow struct {
	User      string    `json:"user"`
	Status    string    `json:"status"`
	FlaggedAt time.Time `json:"flagged_at"`
	Deadline  time.Time `json:"deadline"`
	Offences  int       `json:"offences"`
}

// DriftView is the answer to OpDrift. Truncated counts the open findings
// left out so the response fits MaxMessage.
type DriftView struct {
	CheckedAt time.Time  `json:"checked_at,omitzero"`
	Version   int64      `json:"version"`
	Problem   string     `json:"problem,omitempty"`
	Open      []DriftRow `json:"open"`
	Truncated int        `json:"truncated,omitempty"`
	// Redacted says Expected and Found were blanked on every row: the
	// caller is not an administrator (ruling R4).
	Redacted bool `json:"redacted,omitempty"`
}

// DriftRow is one open drift finding.
type DriftRow struct {
	Object    string    `json:"object"`
	Attribute string    `json:"attribute"`
	Expected  string    `json:"expected"`
	Found     string    `json:"found"`
	FirstSeen time.Time `json:"first_seen"`
}

// DriftSummary is the drift line of Status.
type DriftSummary struct {
	Open      int       `json:"open"`
	CheckedAt time.Time `json:"checked_at,omitzero"`
	Problem   string    `json:"problem,omitempty"`
}

// JobStatus is the live state of one scheduled job.
type JobStatus struct {
	Name       string    `json:"name"`
	Next       time.Time `json:"next,omitzero"`
	LastStart  time.Time `json:"last_start,omitzero"`
	LastEnd    time.Time `json:"last_end,omitzero"`
	LastResult string    `json:"last_result,omitempty"`
	Running    bool      `json:"running,omitempty"`
}

// StoreStatus describes the current hash store.
type StoreStatus struct {
	Version  string    `json:"version"`
	Count    uint64    `json:"count"`
	Finished time.Time `json:"finished"`
	// AgeSeconds is the store age when the status was taken.
	AgeSeconds int64 `json:"age_seconds"`
}

// Status is the answer to OpStatus. Pointer fields are nil when unknown;
// Errors lists what could not be read.
type Status struct {
	Version      string       `json:"version"`
	Now          time.Time    `json:"now"`
	Jobs         []JobStatus  `json:"jobs"`
	Store        *StoreStatus `json:"store,omitempty"`
	CoverageGaps *int         `json:"coverage_gaps,omitempty"`
	Flagged      *int         `json:"flagged,omitempty"`
	Mode         string       `json:"mode,omitempty"`
	CleanRuns    *int         `json:"clean_runs,omitempty"`
	LastNightly  time.Time    `json:"last_nightly,omitzero"`
	Errors       []string     `json:"errors,omitempty"`
	// Pause is the active pause of the nightly pipeline, from the snapshot.
	Pause *PauseInfo `json:"pause,omitempty"`
	// Drift summarises drift.json; nil if it could not be read.
	Drift *DriftSummary `json:"drift,omitempty"`
}

// PauseInfo describes an active pause.
type PauseInfo struct {
	Since  time.Time `json:"since"`
	Until  time.Time `json:"until"`
	By     string    `json:"by"`
	Reason string    `json:"reason"`
}

// UserStatus is the answer to OpUser.
type UserStatus struct {
	User    string `json:"user"`
	Flagged bool   `json:"flagged"`
	// Status is the ledger status (flagged, enforce_failed, closed), or
	// empty if the account has never been flagged.
	Status    string    `json:"status,omitempty"`
	FlaggedAt time.Time `json:"flagged_at,omitzero"`
	Deadline  time.Time `json:"deadline,omitzero"`
	Offences  int       `json:"offences,omitempty"`
	// PasswordChanged reports a password set after the flag, not yet re-checked.
	PasswordChanged bool `json:"password_changed,omitempty"`
	// Cleared reports a closed flag; CloseReason says why (a later password
	// passed, an admin unflag, ...).
	Cleared     bool   `json:"cleared,omitempty"`
	CloseReason string `json:"close_reason,omitempty"`
	// MustChange reports pwdLastSet = 0: the password is expired and must
	// be changed at next sign-in. The audit leaves an account so when the
	// second write of a flag's clock restart fails (unexpire_failed) or on
	// a privileged forced expiry; an unflag does not undo it.
	MustChange bool `json:"must_change,omitempty"`
}

// WriteMessage writes v as one JSON line.
func WriteMessage(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b)+1 > MaxMessage {
		return fmt.Errorf("message of %d bytes exceeds %d", len(b), MaxMessage)
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// ReadMessage reads one JSON line (at most MaxMessage bytes) into v. Unknown
// fields are rejected: the service reads requests with it.
func ReadMessage(r io.Reader, v any) error {
	line, err := readLine(r)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// ReadResponse reads one reply line like ReadMessage but ignores fields it
// does not know: a newer service may add them, and an older client (the
// installed build running `upgrade`) must still read its answer.
func ReadResponse(r io.Reader, resp *Response) error {
	line, err := readLine(r)
	if err != nil {
		return err
	}
	return json.Unmarshal(line, resp)
}

// readLine reads one newline-terminated line of at most MaxMessage bytes.
func readLine(r io.Reader) ([]byte, error) {
	br := bufio.NewReaderSize(io.LimitReader(r, MaxMessage), 4096)
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		line = append(line, chunk...)
		if err == nil {
			return line, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(line) >= MaxMessage {
			return nil, fmt.Errorf("message exceeds %d bytes", MaxMessage)
		}
		return nil, fmt.Errorf("read message: %w", err)
	}
}

// Handler answers pipe requests. Its functions may be nil, in which case the
// operation reports that it is unavailable.
type Handler struct {
	Status    func(ctx context.Context) Status
	User      func(ctx context.Context, sam string) (UserStatus, error)
	Flags     func(ctx context.Context) ([]FlagRow, error)
	Drift     func(ctx context.Context) (DriftView, error)
	SetSecret func(caller Caller, name, value, reason string) error
	// RunJob starts a job under the service's own identity and returns once it
	// has started. The server, not the client, records the caller.
	RunJob func(caller Caller, job string, allowUnreadableCurrent bool, reason string) error
}

// Handle serves one request. Only an admin caller may set secrets.
func (h *Handler) Handle(ctx context.Context, req Request, caller Caller) Response {
	fail := func(err error) Response { return Response{Error: err.Error()} }
	switch req.Op {
	case OpStatus:
		if h.Status == nil {
			return fail(errors.New("status unavailable"))
		}
		st := h.Status(ctx)
		return Response{OK: true, Status: &st}
	case OpUser:
		if req.User == "" {
			return fail(errors.New("user: missing account name"))
		}
		if h.User == nil {
			return fail(errors.New("user lookup unavailable"))
		}
		us, err := h.User(ctx, req.User)
		if err != nil {
			return fail(err)
		}
		return Response{OK: true, User: &us}
	case OpFlags:
		if h.Flags == nil {
			return fail(errors.New("flags unavailable"))
		}
		rows, err := h.Flags(ctx)
		if err != nil {
			return fail(err)
		}
		resp := Response{OK: true}
		resp.Flags, resp.FlagsTruncated = fitRows(rows, func(rs []FlagRow, n int) Response {
			return Response{OK: true, Flags: rs, FlagsTruncated: n}
		})
		return resp
	case OpDrift:
		if h.Drift == nil {
			return fail(errors.New("drift unavailable"))
		}
		v, err := h.Drift(ctx)
		if err != nil {
			return fail(err)
		}
		if v.Open == nil {
			v.Open = []DriftRow{}
		}
		if !caller.Admin {
			// Ruling R4: the values can be ACLs or settings a status-group
			// member has no business reading. The rows and counts stay.
			rows := make([]DriftRow, len(v.Open))
			for i, r := range v.Open {
				r.Expected, r.Found = "", ""
				rows[i] = r
			}
			v.Open, v.Redacted = rows, true
		}
		all := v.Open
		v.Open, v.Truncated = fitRows(all, func(rs []DriftRow, n int) Response {
			c := v
			c.Open, c.Truncated = rs, n
			return Response{OK: true, Drift: &c}
		})
		return Response{OK: true, Drift: &v}
	case OpSecretSet:
		if !caller.Admin {
			return fail(ErrAccessDenied)
		}
		if req.Name != SecretSMTP {
			return fail(fmt.Errorf("secret-set: unknown secret %q", req.Name))
		}
		if req.Secret == "" {
			return fail(errors.New("secret-set: empty secret"))
		}
		if h.SetSecret == nil {
			return fail(errors.New("secret store unavailable"))
		}
		if err := h.SetSecret(caller, req.Name, req.Secret, req.Reason); err != nil {
			return fail(fmt.Errorf("secret-set: %w", err))
		}
		return Response{OK: true}
	case OpRunJob:
		if !caller.Admin {
			return fail(ErrAccessDenied)
		}
		if req.Job != "sync" && req.Job != "hashes" {
			return fail(fmt.Errorf("run-job: unknown job %q", req.Job))
		}
		if req.Reason == "" {
			return fail(errors.New("run-job: a reason is required"))
		}
		if req.AllowUnreadableCurrent && req.Job != "hashes" {
			return fail(errors.New("run-job: allow_unreadable_current applies to hashes only"))
		}
		if h.RunJob == nil {
			return fail(errors.New("run-job unavailable"))
		}
		if err := h.RunJob(caller, req.Job, req.AllowUnreadableCurrent, req.Reason); err != nil {
			return fail(err)
		}
		return Response{OK: true}
	default:
		return fail(fmt.Errorf("unknown op %q", req.Op))
	}
}

// fitRows returns the longest prefix of rows whose response, built by mk,
// fits in one message, and the number of rows left out. Callers sort the
// most important rows first.
func fitRows[T any](rows []T, mk func(rows []T, truncated int) Response) ([]T, int) {
	fits := func(n int) bool {
		b, err := json.Marshal(mk(rows[:n], len(rows)-n))
		return err == nil && len(b)+1 <= MaxMessage
	}
	if fits(len(rows)) {
		return rows, 0
	}
	lo, hi := 0, len(rows) // fits(lo) assumed; fits(hi) false
	for hi-lo > 1 {
		if mid := (lo + hi) / 2; fits(mid) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return rows[:lo], len(rows) - lo
}

// Serve reads one request from rw, answers it and returns. A malformed
// request gets an error response.
func (h *Handler) Serve(ctx context.Context, rw io.ReadWriter, caller Caller) error {
	var req Request
	if err := ReadMessage(rw, &req); err != nil {
		_ = WriteMessage(rw, Response{Error: "bad request"})
		return err
	}
	return WriteMessage(rw, h.Handle(ctx, req, caller))
}
