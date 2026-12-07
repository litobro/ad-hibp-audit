package drsr

import (
	"context"
	"errors"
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
