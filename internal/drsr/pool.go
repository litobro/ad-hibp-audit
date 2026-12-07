package drsr

import (
	"context"
	"errors"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// Pool spreads concurrent NTHash calls over several replicators, each used
// by one caller at a time. go-msrpc is not documented as safe for
// concurrent calls on one association (call multiplexing is a negotiated
// option, and the session key and seal state belong to the connection), so
// the audit opens one DRSR connection per concurrent call instead.
type Pool struct {
	all  []Replicator
	idle chan Replicator
}

// NewPool returns a pool over rs. It owns them: Close closes every one.
func NewPool(rs []Replicator) *Pool {
	p := &Pool{all: rs, idle: make(chan Replicator, len(rs))}
	for _, r := range rs {
		p.idle <- r
	}
	return p
}

// Size is the number of replicators, the most calls that run at once.
func (p *Pool) Size() int { return len(p.all) }

// NTHash waits for an idle replicator (or ctx) and replicates g on it.
func (p *Pool) NTHash(ctx context.Context, g ad.GUID, out *[16]byte) (Result, error) {
	var r Replicator
	select {
	case r = <-p.idle:
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	defer func() { p.idle <- r }()
	return r.NTHash(ctx, g, out)
}

// Close closes every replicator.
func (p *Pool) Close() error {
	var errs []error
	for _, r := range p.all {
		if err := r.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
