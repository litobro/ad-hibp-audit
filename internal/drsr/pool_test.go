package drsr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// countRepl records how many calls run at once on it; it must never be more
// than one (a pool member is used by one caller at a time).
type countRepl struct {
	in, max atomic.Int32
	closed  atomic.Bool
	total   *atomic.Int32
}

func (c *countRepl) NTHash(ctx context.Context, g ad.GUID, out *[16]byte) (Result, error) {
	n := c.in.Add(1)
	defer c.in.Add(-1)
	for {
		m := c.max.Load()
		if n <= m || c.max.CompareAndSwap(m, n) {
			break
		}
	}
	c.total.Add(1)
	time.Sleep(2 * time.Millisecond)
	out[0] = g[0]
	return Result{HasPwd: true, PwdLastSet: int64(g[0]), HavePwdLastSet: true}, nil
}

func (c *countRepl) Close() error { c.closed.Store(true); return nil }

func TestPoolSpreadsCallsOneAtATimePerMember(t *testing.T) {
	var total atomic.Int32
	members := []*countRepl{{total: &total}, {total: &total}, {total: &total}}
	rs := make([]Replicator, len(members))
	for i, m := range members {
		rs[i] = m
	}
	p := NewPool(rs)
	if p.Size() != 3 {
		t.Fatalf("size %d", p.Size())
	}
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out [16]byte
			res, err := p.NTHash(context.Background(), ad.GUID{byte(i)}, &out)
			if err != nil || out[0] != byte(i) || res.PwdLastSet != int64(i) {
				t.Errorf("call %d: %+v %v", i, res, err)
			}
		}()
	}
	wg.Wait()
	if total.Load() != 30 {
		t.Fatalf("%d calls", total.Load())
	}
	for i, m := range members {
		if m.max.Load() > 1 {
			t.Fatalf("member %d ran %d calls at once", i, m.max.Load())
		}
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	for i, m := range members {
		if !m.closed.Load() {
			t.Fatalf("member %d not closed", i)
		}
	}
}

func TestPoolHonoursContextWhileWaiting(t *testing.T) {
	var total atomic.Int32
	block := &blockRepl{c: make(chan struct{})}
	p := NewPool([]Replicator{block})
	go func() { var out [16]byte; _, _ = p.NTHash(context.Background(), ad.GUID{1}, &out) }()
	time.Sleep(10 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	var out [16]byte
	if _, err := p.NTHash(ctx, ad.GUID{2}, &out); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
	close(block.c)
	_ = total.Load()
}

type blockRepl struct{ c chan struct{} }

func (b *blockRepl) NTHash(context.Context, ad.GUID, *[16]byte) (Result, error) {
	<-b.c
	return Result{}, nil
}
func (b *blockRepl) Close() error { return nil }

func TestPwdLastSetValue(t *testing.T) {
	if v, ok := pwdLastSetValue(uint64(133000000000000000)); !ok || v != 133000000000000000 {
		t.Fatalf("%d %v", v, ok)
	}
	if _, ok := pwdLastSetValue("x"); ok {
		t.Fatal("non-integer accepted")
	}
}

// deadRepl fails every call with a transport error.
type deadRepl struct{ closed atomic.Bool }

func (d *deadRepl) NTHash(context.Context, ad.GUID, *[16]byte) (Result, error) {
	return Result{}, fmt.Errorf("drsr: GetNCChanges: %w", net.ErrClosed)
}
func (d *deadRepl) Close() error { d.closed.Store(true); return nil }

// stalledErr is what go-msrpc returns when the DC does not answer within its
// per-packet network timeout: its own context.DeadlineExceeded, wrapped with
// %w, while the caller's context is still live. The transport is closed.
func stalledErr() error {
	return fmt.Errorf("drsr: GetNCChanges: %w",
		fmt.Errorf("dcerpc: invoke: /drsuapi/v4/IDL_DRSGetNCChanges: %w", fmt.Errorf("response: %w", context.DeadlineExceeded)))
}

type stalledRepl struct{ closed atomic.Bool }

func (s *stalledRepl) NTHash(context.Context, ad.GUID, *[16]byte) (Result, error) {
	return Result{}, stalledErr()
}
func (s *stalledRepl) Close() error { s.closed.Store(true); return nil }

// A DC reply that stalls past go-msrpc's network timeout kills that
// connection. The pool must treat it like any broken connection: close it,
// open a new one and retry, instead of feeding the dead one every account
// left in the run (seen in production: one stall failed 3213 accounts).
func TestPoolReopensStalledConnection(t *testing.T) {
	var total atomic.Int32
	stalled := &stalledRepl{}
	reopened := 0
	p := NewPoolWithReopen([]Replicator{stalled}, func(context.Context) (Replicator, error) {
		reopened++
		return &countRepl{total: &total}, nil
	})
	var out [16]byte
	res, err := p.NTHash(context.Background(), ad.GUID{7}, &out)
	if err != nil || !res.HasPwd || out[0] != 7 {
		t.Fatalf("retry on the new connection: %+v %v", res, err)
	}
	if !stalled.closed.Load() || reopened != 1 {
		t.Fatalf("closed=%v reopened=%d", stalled.closed.Load(), reopened)
	}
}

// flakyRepl stalls on one account and answers every other one.
type flakyRepl struct{ bad ad.GUID }

func (f *flakyRepl) NTHash(_ context.Context, g ad.GUID, out *[16]byte) (Result, error) {
	if g == f.bad {
		return Result{}, stalledErr()
	}
	out[0] = g[0]
	return Result{HasPwd: true}, nil
}
func (f *flakyRepl) Close() error { return nil }

// The reopen budget is for consecutive breaks: a connection that answers
// again earns it back. Otherwise a few accounts that always stall would
// drain every slot over a long run and fail every account after them.
func TestPoolReopenBudgetResetsAfterSuccess(t *testing.T) {
	bad := ad.GUID{9}
	p := NewPoolWithReopen([]Replicator{&flakyRepl{bad: bad}}, func(context.Context) (Replicator, error) {
		return &flakyRepl{bad: bad}, nil
	})
	var out [16]byte
	for i := 0; i < 10; i++ {
		if _, err := p.NTHash(context.Background(), bad, &out); err == nil {
			t.Fatal("the stalling account answered")
		}
		if _, err := p.NTHash(context.Background(), ad.GUID{1}, &out); err != nil {
			t.Fatalf("round %d: healthy account failed: %v", i, err)
		}
	}
	if p.Live() != 1 {
		t.Fatalf("%d live members, want 1", p.Live())
	}
}

// When the caller's own deadline has passed, a deadline error is the
// caller's, not the connection's: nothing is reopened or retried.
func TestPoolDoesNotReopenOnCallerDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	reopened := 0
	p := NewPoolWithReopen([]Replicator{&stalledRepl{}}, func(context.Context) (Replicator, error) {
		reopened++
		return nil, errors.New("unexpected")
	})
	var out [16]byte
	if _, err := p.NTHash(ctx, ad.GUID{1}, &out); err == nil {
		t.Fatal("want an error")
	}
	if reopened != 0 {
		t.Fatalf("reopened %d times on the caller's deadline", reopened)
	}
}

// A member whose connection breaks is closed and replaced, and the call is
// retried once on the new connection; a dead connection is not fed more work.
func TestPoolReopensBrokenConnection(t *testing.T) {
	var total atomic.Int32
	dead := &deadRepl{}
	reopened := 0
	p := NewPoolWithReopen([]Replicator{dead}, func(context.Context) (Replicator, error) {
		reopened++
		return &countRepl{total: &total}, nil
	})
	var out [16]byte
	res, err := p.NTHash(context.Background(), ad.GUID{5}, &out)
	if err != nil || !res.HasPwd || out[0] != 5 {
		t.Fatalf("retry on the new connection: %+v %v", res, err)
	}
	if !dead.closed.Load() || reopened != 1 {
		t.Fatalf("closed=%v reopened=%d", dead.closed.Load(), reopened)
	}
	for i := 0; i < 5; i++ {
		if _, err := p.NTHash(context.Background(), ad.GUID{byte(i)}, &out); err != nil {
			t.Fatal(err)
		}
	}
	if reopened != 1 {
		t.Fatalf("reopened %d times", reopened)
	}
}

// Reopening is bounded: a member that cannot be reopened is dropped, the
// others keep serving, and with none left calls fail at once (no hang).
func TestPoolDropsMembersThatCannotReopen(t *testing.T) {
	var total atomic.Int32
	good := &countRepl{total: &total}
	attempts := 0
	p := NewPoolWithReopen([]Replicator{&deadRepl{}, good}, func(context.Context) (Replicator, error) {
		attempts++
		return nil, errors.New("rpc refused")
	})
	var out [16]byte
	for i := 0; i < 10; i++ {
		_, _ = p.NTHash(context.Background(), ad.GUID{1}, &out)
	}
	if attempts > maxReopensPerMember {
		t.Fatalf("%d reopen attempts", attempts)
	}
	if p.Live() != 1 {
		t.Fatalf("%d live members, want 1", p.Live())
	}
	if _, err := p.NTHash(context.Background(), ad.GUID{2}, &out); err != nil {
		t.Fatalf("healthy member not serving: %v", err)
	}

	only := NewPoolWithReopen([]Replicator{&deadRepl{}}, func(context.Context) (Replicator, error) {
		return nil, errors.New("rpc refused")
	})
	done := make(chan error, 1)
	go func() {
		var o [16]byte
		_, _ = only.NTHash(context.Background(), ad.GUID{1}, &o)
		_, err := only.NTHash(context.Background(), ad.GUID{1}, &o)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNoConnection) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("empty pool hung")
	}
}

func TestIsTransportError(t *testing.T) {
	for _, err := range []error{net.ErrClosed, io.EOF, io.ErrUnexpectedEOF, &net.OpError{Op: "read", Err: errors.New("reset")}} {
		if !IsTransportError(fmt.Errorf("drsr: GetNCChanges: %w", err)) {
			t.Errorf("%v not a transport error", err)
		}
	}
	if !IsTransportError(stalledErr()) {
		t.Errorf("go-msrpc network timeout not a transport error: %v", stalledErr())
	}
	for _, err := range []error{errors.New("ERROR_DS_DRA_ACCESS_DENIED"), context.Canceled} {
		if IsTransportError(err) {
			t.Errorf("%v taken for a transport error", err)
		}
	}
}
