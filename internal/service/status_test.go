package service

import (
	"bytes"
	"context"
	"errors"
	"io"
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
