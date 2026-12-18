package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/state"
)

func TestStatusRoundTrip(t *testing.T) {
	gaps, flagged, clean := 3, 2, 5
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	want := Response{OK: true, Status: &Status{
		Version: "1.2.3", Now: now,
		Jobs: []JobStatus{
			{Name: "hashes", Next: now.Add(14 * time.Hour), LastStart: now.Add(-10 * time.Hour), LastEnd: now.Add(-9 * time.Hour), LastResult: "ok"},
			{Name: "sync", Next: now.Add(time.Hour), Running: true},
		},
		Store:        &StoreStatus{Version: "20261204T001500Z", Count: 1_000_000_000, Finished: now.Add(-9 * time.Hour), AgeSeconds: 9 * 3600},
		CoverageGaps: &gaps, Flagged: &flagged, Mode: "report-only", CleanRuns: &clean,
		LastNightly: now.Add(-8 * time.Hour),
		Errors:      []string{"x"},
	}}
	var buf bytes.Buffer
	if err := WriteMessage(&buf, want); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(buf.Bytes(), []byte("\n")) || bytes.Count(buf.Bytes(), []byte("\n")) != 1 {
		t.Fatalf("not one JSON line: %q", buf.String())
	}
	var got Response
	if err := ReadMessage(&buf, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got.Status, want.Status)
	}

	user := Response{OK: true, User: &UserStatus{User: "jdoe", Flagged: true, Status: "flagged", FlaggedAt: now, Deadline: now.Add(14 * 24 * time.Hour), Offences: 1, PasswordChanged: true}}
	buf.Reset()
	if err := WriteMessage(&buf, user); err != nil {
		t.Fatal(err)
	}
	var gotUser Response
	if err := ReadMessage(&buf, &gotUser); err != nil || !reflect.DeepEqual(gotUser, user) {
		t.Fatalf("user round trip: %v %+v", err, gotUser.User)
	}

	req := Request{Op: OpSecretSet, Name: SecretSMTP, Secret: "s3cret", Reason: "rotation"}
	buf.Reset()
	if err := WriteMessage(&buf, req); err != nil {
		t.Fatal(err)
	}
	var gotReq Request
	if err := ReadMessage(&buf, &gotReq); err != nil || gotReq != req {
		t.Fatalf("request round trip: %v %+v", err, gotReq)
	}
}

func TestReadMessageRejects(t *testing.T) {
	var r Request
	if err := ReadMessage(strings.NewReader(`{"op":"status","bogus":1}`+"\n"), &r); err == nil {
		t.Fatal("unknown field accepted")
	}
	long := `{"op":"` + strings.Repeat("a", MaxMessage) + `"}` + "\n"
	if err := ReadMessage(strings.NewReader(long), &r); err == nil {
		t.Fatal("oversized message accepted")
	}
	if err := ReadMessage(strings.NewReader(`{"op":"status"}`), &r); err == nil {
		t.Fatal("unterminated message accepted")
	}
}

func TestHandlerSecretSetNeedsAdmin(t *testing.T) {
	var set []string
	h := &Handler{SetSecret: func(c Caller, name, value, reason string) error {
		set = append(set, c.Name+"|"+name+"|"+value+"|"+reason)
		return nil
	}}
	req := Request{Op: OpSecretSet, Name: SecretSMTP, Secret: "pw", Reason: "r"}
	resp := h.Handle(context.Background(), req, Caller{Name: `CORP\helpdesk1`})
	if resp.OK || resp.Error != ErrAccessDenied.Error() || len(set) != 0 {
		t.Fatalf("non-admin secret-set: %+v %v", resp, set)
	}
	resp = h.Handle(context.Background(), req, Caller{Name: `CORP\admin1`, Admin: true})
	if !resp.OK || len(set) != 1 || set[0] != `CORP\admin1|smtp|pw|r` {
		t.Fatalf("admin secret-set: %+v %v", resp, set)
	}
	if resp := h.Handle(context.Background(), Request{Op: OpSecretSet, Name: "other", Secret: "x"}, Caller{Admin: true}); resp.OK {
		t.Fatal("unknown secret name accepted")
	}
	if resp := h.Handle(context.Background(), Request{Op: OpSecretSet, Name: SecretSMTP}, Caller{Admin: true}); resp.OK {
		t.Fatal("empty secret accepted")
	}
}

func TestHandlerOps(t *testing.T) {
	h := &Handler{
		Status: func(context.Context) Status { return Status{Version: "v"} },
		User: func(_ context.Context, sam string) (UserStatus, error) {
			if sam == "missing" {
				return UserStatus{}, errors.New("find missing: 0 matches")
			}
			return UserStatus{User: sam}, nil
		},
	}
	ctx := context.Background()
	if r := h.Handle(ctx, Request{Op: OpStatus}, Caller{}); !r.OK || r.Status.Version != "v" {
		t.Fatalf("status: %+v", r)
	}
	if r := h.Handle(ctx, Request{Op: OpUser, User: "jdoe"}, Caller{}); !r.OK || r.User.User != "jdoe" {
		t.Fatalf("user: %+v", r)
	}
	if r := h.Handle(ctx, Request{Op: OpUser, User: "missing"}, Caller{}); r.OK || r.Error == "" {
		t.Fatalf("missing user: %+v", r)
	}
	if r := h.Handle(ctx, Request{Op: OpUser}, Caller{}); r.OK {
		t.Fatal("user without name accepted")
	}
	if r := h.Handle(ctx, Request{Op: "nope"}, Caller{Admin: true}); r.OK {
		t.Fatal("unknown op accepted")
	}

	// Serve: one request line in, one response line out.
	out := &bytes.Buffer{}
	rw := struct {
		io.Reader
		io.Writer
	}{strings.NewReader(`{"op":"status"}` + "\n"), out}
	if err := h.Serve(ctx, rw, Caller{}); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := ReadMessage(out, &resp); err != nil || !resp.OK {
		t.Fatalf("serve: %v %+v", err, resp)
	}
}

func TestHandlerRunJob(t *testing.T) {
	var got []string
	h := &Handler{RunJob: func(c Caller, job string, allow bool, reason string) error {
		got = append(got, c.Name+"|"+job+"|"+reason)
		if allow {
			got = append(got, "allow")
		}
		return nil
	}}
	ctx := context.Background()
	req := Request{Op: OpRunJob, Job: "hashes", AllowUnreadableCurrent: true, Reason: "restored store"}
	if r := h.Handle(ctx, req, Caller{Name: `CORP\helpdesk1`}); r.OK || r.Error != ErrAccessDenied.Error() || len(got) != 0 {
		t.Fatalf("non-admin: %+v %v", r, got)
	}
	if r := h.Handle(ctx, req, Caller{Name: `CORP\admin1`, Admin: true}); !r.OK || len(got) != 2 || got[0] != `CORP\admin1|hashes|restored store` {
		t.Fatalf("admin: %+v %v", r, got)
	}
	for name, bad := range map[string]Request{
		"unknown job":   {Op: OpRunJob, Job: "audit", Reason: "r"},
		"no reason":     {Op: OpRunJob, Job: "sync"},
		"allow on sync": {Op: OpRunJob, Job: "sync", Reason: "r", AllowUnreadableCurrent: true},
	} {
		if r := h.Handle(ctx, bad, Caller{Admin: true}); r.OK {
			t.Errorf("%s accepted", name)
		}
	}
	if r := (&Handler{}).Handle(ctx, req, Caller{Admin: true}); r.OK {
		t.Fatal("run-job without a handler accepted")
	}
}

func TestStatusShowsPause(t *testing.T) {
	e := newSyncEnv(t)
	p := &state.SnapshotPause{Since: e.now.Add(-time.Hour), Until: e.now.Add(5 * time.Hour), By: `CORP\admin`, Reason: "patching"}
	e.writePausedSnap(t, p)
	st := e.svc.StatusInfo(context.Background())
	want := &PauseInfo{Since: p.Since, Until: p.Until, By: p.By, Reason: p.Reason}
	if !reflect.DeepEqual(st.Pause, want) {
		t.Fatalf("Status.Pause = %+v, want %+v", st.Pause, want)
	}
	// Over the pipe.
	var buf bytes.Buffer
	if err := WriteMessage(&buf, Response{OK: true, Status: &st}); err != nil {
		t.Fatal(err)
	}
	var got Response
	if err := ReadMessage(&buf, &got); err != nil || !reflect.DeepEqual(got.Status.Pause, want) {
		t.Fatalf("pipe: %v %+v", err, got.Status)
	}
	// An expired pause is not shown; neither is the absence of one.
	e.now = e.now.Add(6 * time.Hour)
	if st := e.svc.StatusInfo(context.Background()); st.Pause != nil {
		t.Fatalf("expired pause shown: %+v", st.Pause)
	}
	e.writeSnap(t, state.ModeEnforced)
	if st := e.svc.StatusInfo(context.Background()); st.Pause != nil {
		t.Fatalf("no pause but shown: %+v", st.Pause)
	}
}

func (e *syncEnv) writeFlagSnap(t *testing.T, flags ...state.SnapshotFlag) {
	t.Helper()
	snap := state.Snapshot{Version: state.SnapshotVersion, WrittenAt: e.svc.Now(), Mode: state.ModeEnforced, OpenFlags: flags}
	if err := state.WriteSnapshot(e.svc.Paths.Snapshot(), snap, nil); err != nil {
		t.Fatal(err)
	}
}

// writeDriftFile saves drift.json with the given findings and sets its mtime.
func (e *syncEnv) writeDriftFile(t *testing.T, mtime time.Time, problem string, opens ...drift.Open) {
	t.Helper()
	st := drift.NewState()
	st.Version, st.DesiredProblem = 7, problem
	for i, o := range opens {
		st.Open[fmt.Sprintf("k%d", i)] = o
	}
	if err := st.Save(e.svc.Paths.DriftState()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(e.svc.Paths.DriftState(), mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func TestPipeFlags(t *testing.T) {
	e := newSyncEnv(t)
	h := e.svc.Handler(nil)
	ctx := context.Background()
	// No snapshot: OK, empty.
	if r := h.Handle(ctx, Request{Op: OpFlags}, Caller{}); !r.OK || len(r.Flags) != 0 {
		t.Fatalf("no snapshot: %+v", r)
	}
	a := state.SnapshotFlag{GUID: strings.Repeat("a", 32), SAM: "alice", FlaggedAt: at(1, 0), ExpiresAt: at(1, 0).Add(14 * 24 * time.Hour), Offences: 1, Status: "flagged"}
	b := state.SnapshotFlag{GUID: strings.Repeat("b", 32), SAM: "bob", FlaggedAt: at(1, 30), ExpiresAt: at(1, 30).Add(14 * 24 * time.Hour), Offences: 2, Status: "enforce_failed"}
	e.writeFlagSnap(t, a, b)
	r := h.Handle(ctx, Request{Op: OpFlags}, Caller{})
	want := []FlagRow{
		{User: "bob", Status: "enforce_failed", FlaggedAt: b.FlaggedAt, Deadline: b.ExpiresAt, Offences: 2},
		{User: "alice", Status: "flagged", FlaggedAt: a.FlaggedAt, Deadline: a.ExpiresAt, Offences: 1},
	}
	if !r.OK || !reflect.DeepEqual(r.Flags, want) {
		t.Fatalf("flags = %+v, want %+v", r, want)
	}
	// An oversized list is capped so the response fits one line.
	var many []state.SnapshotFlag
	for i := range 2000 {
		many = append(many, state.SnapshotFlag{GUID: fmt.Sprintf("%032x", i), SAM: fmt.Sprintf("user%04d", i), FlaggedAt: at(1, 0).Add(time.Duration(i) * time.Second), ExpiresAt: at(1, 0), Status: "flagged"})
	}
	e.writeFlagSnap(t, many...)
	r = h.Handle(ctx, Request{Op: OpFlags}, Caller{})
	if !r.OK || r.FlagsTruncated == 0 || len(r.Flags)+r.FlagsTruncated != 2000 || r.Flags[0].User != "user1999" {
		t.Fatalf("capped: ok=%v n=%d trunc=%d", r.OK, len(r.Flags), r.FlagsTruncated)
	}
	if err := WriteMessage(io.Discard, r); err != nil {
		t.Fatalf("capped response does not fit: %v", err)
	}
}

func TestPipeDrift(t *testing.T) {
	e := newSyncEnv(t)
	h := e.svc.Handler(nil)
	ctx := context.Background()
	if r := h.Handle(ctx, Request{Op: OpDrift}, Caller{}); !r.OK || r.Drift == nil || len(r.Drift.Open) != 0 || !r.Drift.CheckedAt.IsZero() {
		t.Fatalf("missing file: %+v", r)
	}
	seen := at(0, 30)
	e.writeDriftFile(t, at(1, 45), "desired_missing", drift.Open{
		Finding:   drift.Finding{Object: "PSO-Baseline", Attribute: "MinLength", Expected: "14", Found: "8", Key: "pso|PSO-Baseline|MinLength"},
		FirstSeen: seen,
	})
	r := h.Handle(ctx, Request{Op: OpDrift}, Caller{Admin: true})
	if !r.OK || r.Drift == nil || r.Drift.Version != 7 || r.Drift.Problem != "desired_missing" || !r.Drift.CheckedAt.Equal(at(1, 45)) || len(r.Drift.Open) != 1 {
		t.Fatalf("drift: %+v", r)
	}
	want := DriftRow{Object: "PSO-Baseline", Attribute: "MinLength", Expected: "14", Found: "8", FirstSeen: seen}
	if r.Drift.Open[0] != want {
		t.Fatalf("row = %+v, want %+v", r.Drift.Open[0], want)
	}
	// An unreadable drift.json is an error response.
	if err := os.WriteFile(e.svc.Paths.DriftState(), []byte(`{"format": 99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := h.Handle(ctx, Request{Op: OpDrift}, Caller{}); r.OK || r.Error == "" {
		t.Fatalf("bad file: %+v", r)
	}
}

func TestStatusDriftSummary(t *testing.T) {
	e := newSyncEnv(t)
	e.writeSnap(t, state.ModeEnforced)
	o := drift.Open{Finding: drift.Finding{Object: "o", Attribute: "a", Key: "k"}, FirstSeen: at(0, 0)}
	e.writeDriftFile(t, at(1, 45), "desired_unreadable", o, o)
	st := e.svc.StatusInfo(context.Background())
	want := &DriftSummary{Open: 2, CheckedAt: at(1, 45), Problem: "desired_unreadable"}
	if !reflect.DeepEqual(st.Drift, want) {
		t.Fatalf("Status.Drift = %+v, want %+v", st.Drift, want)
	}
	if err := os.Remove(e.svc.Paths.DriftState()); err != nil {
		t.Fatal(err)
	}
	if st := e.svc.StatusInfo(context.Background()); st.Drift == nil || st.Drift.Open != 0 || !st.Drift.CheckedAt.IsZero() {
		t.Fatalf("missing file: %+v", st.Drift)
	}
}

// The pipe's DACL decides who can connect (administrators and the status
// group); Handle gates only state-changing ops. A status-group caller (not
// an admin) gets the read-only ops; the new ops need no admin and change
// nothing. A caller in neither group never reaches Handle: the pipe refuses
// the connection.
func TestPipeNewOpsAccess(t *testing.T) {
	e := newSyncEnv(t)
	h := e.svc.Handler(nil)
	ctx := context.Background()
	helpdesk := Caller{Name: `CORP\helpdesk1`}
	for _, op := range []string{OpFlags, OpDrift} {
		if r := h.Handle(ctx, Request{Op: op}, helpdesk); !r.OK {
			t.Errorf("%s denied to a status-group caller: %+v", op, r)
		}
	}
	if r := h.Handle(ctx, Request{Op: OpRunJob, Job: "sync", Reason: "r"}, helpdesk); r.OK || r.Error != ErrAccessDenied.Error() {
		t.Fatalf("run-job for non-admin: %+v", r)
	}
	if got := len(e.bus.evs); got != 0 {
		t.Fatalf("read-only ops emitted %d events", got)
	}
}

// Ruling R4: a caller who is not an administrator never sees a drift
// finding's expected and found values; the counts are unchanged.
func TestPipeDriftRedactedForNonAdmin(t *testing.T) {
	e := newSyncEnv(t)
	e.writeSnap(t, state.ModeEnforced)
	h := e.svc.Handler(nil)
	ctx := context.Background()
	e.writeDriftFile(t, at(1, 45), "", drift.Open{
		Finding:   drift.Finding{Object: "PSO-Baseline", Attribute: "MinLength", Expected: "14", Found: "8", Key: "pso|PSO-Baseline|MinLength"},
		FirstSeen: at(0, 30),
	})
	r := h.Handle(ctx, Request{Op: OpDrift}, Caller{Name: `CORP\helpdesk1`})
	if !r.OK || r.Drift == nil || len(r.Drift.Open) != 1 || !r.Drift.Redacted {
		t.Fatalf("status-group drift: %+v", r)
	}
	if row := r.Drift.Open[0]; row.Expected != "" || row.Found != "" || row.Object != "PSO-Baseline" || row.Attribute != "MinLength" {
		t.Fatalf("status-group row %+v", row)
	}
	r = h.Handle(ctx, Request{Op: OpDrift}, Caller{Name: `CORP\alice`, Admin: true})
	if !r.OK || r.Drift == nil || len(r.Drift.Open) != 1 || r.Drift.Redacted {
		t.Fatalf("admin drift: %+v", r)
	}
	if row := r.Drift.Open[0]; row.Expected != "14" || row.Found != "8" {
		t.Fatalf("admin row %+v", row)
	}
	if st := e.svc.StatusInfo(ctx); st.Drift == nil || st.Drift.Open != 1 {
		t.Fatalf("Status.Drift = %+v", st.Drift)
	}
}

// A newer service may add fields to its replies (v2.3.0 added status.drift):
// an older client must still read them, or `upgrade` run by the installed
// build cannot see the new build answer and rolls back (2026-12-18).
func TestReadResponseToleratesNewerFields(t *testing.T) {
	line := `{"ok":true,"status":{"version":"v9.9.9","future":{"x":1}},"later":[1,2]}` + "\n"
	var resp Response
	if err := ReadResponse(strings.NewReader(line), &resp); err != nil {
		t.Fatalf("newer reply refused: %v", err)
	}
	if !resp.OK || resp.Status == nil || resp.Status.Version != "v9.9.9" {
		t.Fatalf("reply not decoded: %+v", resp)
	}
	long := `{"error":"` + strings.Repeat("a", MaxMessage) + `"}` + "\n"
	if err := ReadResponse(strings.NewReader(long), &resp); err == nil {
		t.Fatal("oversized reply accepted")
	}
	if err := ReadResponse(strings.NewReader(`{"ok":true}`), &resp); err == nil {
		t.Fatal("unterminated reply accepted")
	}
}
