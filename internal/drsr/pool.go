package drsr

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// maxReopensPerMember bounds how often in a row one pool slot replaces a
// broken connection (a successful call resets the count). Past it the slot
// is dropped.
const maxReopensPerMember = 2

// ErrNoConnection is returned when every connection of a pool has broken
// and none could be reopened.
var ErrNoConnection = errors.New("drsr: no replication connection left")

// Pool spreads concurrent NTHash calls over several replicators, each used
// by one caller at a time. go-msrpc is not documented as safe for
// concurrent calls on one association (call multiplexing is a negotiated
// option, and the session key and seal state belong to the connection), so
// the audit opens one DRSR connection per concurrent call instead.
//
// A member whose call fails with a transport error (the connection broke)
// is closed and, when the pool can reopen, replaced by a new connection, on
// which the call is retried once. A broken connection is never fed more
// work: a slot that cannot be reopened (at most maxReopensPerMember times)
// is dropped, and the remaining members carry on.
type Pool struct {
	mu      sync.Mutex
	all     []Replicator // every member ever opened, for Close
	live    int
	idle    chan Replicator
	empty   chan struct{} // closed when live reaches 0
	reopens map[Replicator]int
	reopen  func(ctx context.Context) (Replicator, error)
}

// NewPool returns a pool over rs. It owns them: Close closes every one.
func NewPool(rs []Replicator) *Pool { return NewPoolWithReopen(rs, nil) }

// NewPoolWithReopen is NewPool with a way to open a replacement connection
// (nil: a broken member is only dropped).
func NewPoolWithReopen(rs []Replicator, reopen func(ctx context.Context) (Replicator, error)) *Pool {
	p := &Pool{all: append([]Replicator(nil), rs...), live: len(rs), idle: make(chan Replicator, len(rs)),
		empty: make(chan struct{}), reopens: map[Replicator]int{}, reopen: reopen}
	for _, r := range rs {
		p.idle <- r
	}
	if len(rs) == 0 {
		close(p.empty)
	}
	return p
}

// Size is the number of replicators the pool started with: the most calls
// that run at once.
func (p *Pool) Size() int { return cap(p.idle) }

// Live is the number of members still serving.
func (p *Pool) Live() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.live
}

// NTHash waits for an idle replicator (or ctx) and replicates g on it.
func (p *Pool) NTHash(ctx context.Context, g ad.GUID, out *[16]byte) (Result, error) {
	var r Replicator
	select {
	case r = <-p.idle:
	case <-p.empty:
		return Result{}, ErrNoConnection
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	res, err := r.NTHash(ctx, g, out)
	if err == nil || callerDone(ctx) || !IsTransportError(err) {
		if err == nil {
			p.answered(r)
		}
		p.idle <- r
		return res, err
	}
	// The connection broke: replace it and retry this call once on the
	// new connection. If that one breaks too, it is replaced or dropped in
	// the same way, so a dead connection is never handed out again.
	nr := p.replace(ctx, r)
	if nr == nil {
		return res, err
	}
	res, err = nr.NTHash(ctx, g, out)
	if err == nil {
		p.answered(nr)
	}
	if err != nil && !callerDone(ctx) && IsTransportError(err) {
		if nn := p.replace(ctx, nr); nn != nil {
			p.idle <- nn
		}
		return res, err
	}
	p.idle <- nr
	return res, err
}

// answered resets a member's reopen count: the budget bounds consecutive
// breaks, so a connection that answers again earns it back. Without this,
// a few accounts that always stall would drain every slot over a long run.
func (p *Pool) answered(r Replicator) {
	p.mu.Lock()
	delete(p.reopens, r)
	p.mu.Unlock()
}

// callerDone reports whether ctx is finished or its deadline has passed.
// The deadline check covers the moment between a call's own timer for that
// deadline firing and ctx recording it: such an error is the caller's, not
// a broken connection's.
func callerDone(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	d, ok := ctx.Deadline()
	return ok && !time.Now().Before(d)
}

// replace closes a broken member and opens its successor, or drops the
// slot. It returns the successor or nil.
func (p *Pool) replace(ctx context.Context, broken Replicator) Replicator {
	_ = broken.Close()
	p.mu.Lock()
	n := p.reopens[broken]
	delete(p.reopens, broken)
	p.mu.Unlock()
	if p.reopen != nil && n < maxReopensPerMember {
		if nr, err := p.reopen(ctx); err == nil && nr != nil {
			p.mu.Lock()
			p.all = append(p.all, nr)
			p.reopens[nr] = n + 1
			p.mu.Unlock()
			return nr
		}
	}
	p.mu.Lock()
	p.live--
	if p.live == 0 {
		close(p.empty)
	}
	p.mu.Unlock()
	return nil
}

// Close closes every replicator (a broken one a second time, which is
// harmless for drsr's replicator).
func (p *Pool) Close() error {
	p.mu.Lock()
	all := append([]Replicator(nil), p.all...)
	p.mu.Unlock()
	var errs []error
	for _, r := range all {
		if err := r.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// IsTransportError reports whether err means the connection itself failed
// (closed, reset, timed out, cut short) rather than the DC answering with
// an error, such as access denied. A cancelled context is not one.
//
// context.DeadlineExceeded is one: go-msrpc reports a DC that does not
// answer within its network timeout as its own DeadlineExceeded and closes
// the connection. Callers must check their own context first (Pool does),
// so a deadline that is the caller's never reaches this function.
func IsTransportError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) ||
		errors.As(err, &ne)
}
