package hibp

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/hashstore"
)

// rangeBody returns one line for the prefix: digits of prefix are followed by
// a suffix of 32-digits hex digits.
func rangeBody(prefix string) string {
	return strings.Repeat("A", 32-len(prefix)) + ":3\r\n" + strings.Repeat("B", 32-len(prefix)) + ":0\r\n"
}

func newWriter(t *testing.T, bits int) *hashstore.Writer {
	t.Helper()
	w, err := hashstore.NewWriterBits(filepath.Join(t.TempDir(), "v"), bits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

func prefixOf(r *http.Request) string { return strings.TrimPrefix(r.URL.Path, "/range/") }

// fast makes sleeps instant and records them.
type fast struct {
	mu sync.Mutex
	ds []time.Duration
}

func (f *fast) sleep(ctx context.Context, d time.Duration) error {
	f.mu.Lock()
	f.ds = append(f.ds, d)
	f.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Millisecond):
		return nil
	}
}

func opts(srv *httptest.Server, n int, f *fast) Options {
	return Options{BaseURL: srv.URL, Concurrency: 4, UserAgent: "adhibp/test", Prefixes: n, MaxRetries: 5, sleep: f.sleep}
}

func TestFetchAllPrefixes(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Duration(rand.IntN(5)) * time.Millisecond)
		mu.Lock()
		seen[prefixOf(r)]++
		mu.Unlock()
		fmt.Fprint(rw, rangeBody(prefixOf(r)))
	}))
	defer srv.Close()
	w := newWriter(t, 4)
	if err := Fetch(context.Background(), w, opts(srv, 16, &fast{})); err != nil {
		t.Fatal(err)
	}
	m, err := w.Finish("test")
	if err != nil {
		t.Fatal(err)
	}
	if m.Count != 16 || len(seen) != 16 {
		t.Fatalf("count %d, distinct prefixes %d, want 16/16", m.Count, len(seen))
	}
	for p, n := range seen {
		if n != 1 || len(p) != 1 || p != strings.ToUpper(p) {
			t.Fatalf("prefix %q fetched %d times", p, n)
		}
	}
}

func TestFetchRetryAfter(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if prefixOf(r) == "0" && calls.Add(1) == 1 {
			rw.Header().Set("Retry-After", "1")
			rw.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(rw, rangeBody(prefixOf(r)))
	}))
	defer srv.Close()
	f := &fast{}
	w := newWriter(t, 4)
	if err := Fetch(context.Background(), w, opts(srv, 16, f)); err != nil {
		t.Fatal(err)
	}
	if len(f.ds) != 1 || f.ds[0] != time.Second {
		t.Fatalf("sleeps = %v, want [1s]", f.ds)
	}
	if _, err := w.Finish("t"); err != nil {
		t.Fatal(err)
	}
}

func TestFetchRetryAfterHTTPDate(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if prefixOf(r) == "0" && calls.Add(1) == 1 {
			rw.Header().Set("Retry-After", now.Add(7*time.Second).Format(http.TimeFormat))
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(rw, rangeBody(prefixOf(r)))
	}))
	defer srv.Close()
	f := &fast{}
	o := opts(srv, 16, f)
	o.now = func() time.Time { return now }
	if err := Fetch(context.Background(), newWriter(t, 4), o); err != nil {
		t.Fatal(err)
	}
	if len(f.ds) != 1 || f.ds[0] != 7*time.Second {
		t.Fatalf("sleeps = %v, want [7s]", f.ds)
	}
}

func TestBackoffSchedule(t *testing.T) {
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60}
	for i, w := range want {
		if got := backoff(i); got != w*time.Second {
			t.Errorf("backoff(%d) = %v, want %vs", i, got, w)
		}
	}
	if got := backoff(1000); got != 60*time.Second {
		t.Errorf("backoff(1000) = %v", got)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Now()
	for in, want := range map[string]time.Duration{
		"": 0, "3": 3 * time.Second, "0": 0, "-4": 0, "junk": 0,
		"99999": maxRetryAfter,
		now.Add(-time.Hour).UTC().Format(http.TimeFormat): 0,
	} {
		if got := parseRetryAfter(in, now); got != want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestFetchExponentialBackoffAndGiveUp(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		rw.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	f := &fast{}
	o := opts(srv, 16, f)
	o.Concurrency = 1
	o.MaxRetries = 3
	err := Fetch(context.Background(), newWriter(t, 4), o)
	if err == nil || !strings.Contains(err.Error(), "giving up") {
		t.Fatalf("err = %v", err)
	}
	if calls.Load() != 4 {
		t.Fatalf("calls = %d, want 4", calls.Load())
	}
	if fmt.Sprint(f.ds) != "[1s 2s 4s]" {
		t.Fatalf("sleeps = %v", f.ds)
	}
}

func TestFetchFatal4xx(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		rw.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	f := &fast{}
	o := opts(srv, 16, f)
	o.Concurrency = 1
	err := Fetch(context.Background(), newWriter(t, 4), o)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v", err)
	}
	if calls.Load() != 1 || len(f.ds) != 0 {
		t.Fatalf("calls %d sleeps %v: 403 must not be retried", calls.Load(), f.ds)
	}
}

func TestFetchRetriesTruncatedBody(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if prefixOf(r) == "3" && calls.Add(1) == 1 {
			rw.Header().Set("Content-Length", "500")
			fmt.Fprint(rw, "AAAA") // then the handler returns short: unexpected EOF
			return
		}
		fmt.Fprint(rw, rangeBody(prefixOf(r)))
	}))
	defer srv.Close()
	w := newWriter(t, 4)
	if err := Fetch(context.Background(), w, opts(srv, 16, &fast{})); err != nil {
		t.Fatal(err)
	}
	if m, err := w.Finish("t"); err != nil || m.Count != 16 {
		t.Fatalf("finish: %v %v", m.Count, err)
	}
}

func TestFetchBadBodyIsFatal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		fmt.Fprint(rw, "NOTAHASH:1\n")
	}))
	defer srv.Close()
	f := &fast{}
	if err := Fetch(context.Background(), newWriter(t, 4), opts(srv, 16, f)); err == nil || len(f.ds) != 0 {
		t.Fatalf("err = %v, sleeps %v", err, f.ds)
	}
}

func TestFetchSendsHeaders(t *testing.T) {
	var bad atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "adhibp/test" || r.URL.Query().Get("mode") != "ntlm" || r.Method != "GET" {
			bad.Store(fmt.Sprintf("ua=%q query=%q", r.Header.Get("User-Agent"), r.URL.RawQuery))
		}
		fmt.Fprint(rw, rangeBody(prefixOf(r)))
	}))
	defer srv.Close()
	if err := Fetch(context.Background(), newWriter(t, 4), opts(srv, 16, &fast{})); err != nil {
		t.Fatal(err)
	}
	if v := bad.Load(); v != nil {
		t.Fatal(v)
	}
}

func TestFetchCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 3 {
			cancel()
		}
		fmt.Fprint(rw, rangeBody(prefixOf(r)))
	}))
	defer srv.Close()
	w := newWriter(t, 4)
	o := opts(srv, 16, &fast{})
	o.Concurrency = 1
	err := Fetch(ctx, w, o)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	// Fetch must not have finished the writer: Finish still reports the
	// store as incomplete rather than "writer closed".
	if _, err := w.Finish("t"); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("Finish after cancel: %v", err)
	}
}

func TestFetchBadPrefixes(t *testing.T) {
	if err := Fetch(context.Background(), newWriter(t, 4), Options{Prefixes: 100}); err == nil {
		t.Fatal("Prefixes=100 accepted")
	}
}

func TestPrefixHexDigits(t *testing.T) {
	for n, want := range map[int]int{0: 5, 16: 1, 256: 2, 65536: 4, 1 << 20: 5, 15: 0, 32: 0, 1: 0} {
		if got := (Options{Prefixes: n}).PrefixHexDigits(); got != want {
			t.Errorf("Prefixes %d: %d, want %d", n, got, want)
		}
	}
}

// A 16-bit writer buffers at most 4096 prefixes ahead. If an early prefix
// fails and other workers race on, they block in AddRangeContext waiting for
// it; the in-order claim and in-place retry must keep that from deadlocking.
func TestFetchEarlyFailureNoDeadlock(t *testing.T) {
	if testing.Short() {
		t.Skip("65536 requests")
	}
	var fails atomic.Int32
	var served atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		p := prefixOf(r)
		if p == "0000" && fails.Add(1) <= 2 {
			// Hold the failure until the others are well ahead.
			for i := 0; i < 2000 && served.Load() < 4000; i++ {
				time.Sleep(time.Millisecond)
			}
			rw.Header().Set("Retry-After", "1")
			rw.WriteHeader(http.StatusTooManyRequests)
			return
		}
		served.Add(1)
		fmt.Fprint(rw, rangeBody(p))
	}))
	defer srv.Close()
	f := &fast{}
	o := opts(srv, 1<<16, f)
	o.Concurrency = 16
	w := newWriter(t, 16)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := Fetch(ctx, w, o); err != nil {
		t.Fatal(err)
	}
	if m, err := w.Finish("t"); err != nil || m.Count != 1<<16 {
		t.Fatalf("finish: %d %v", m.Count, err)
	}
	if fails.Load() != 3 || len(f.ds) != 2 {
		t.Fatalf("fails %d sleeps %v", fails.Load(), f.ds)
	}
}

// A fatal error while other workers are blocked on the writer window must
// release them.
func TestFetchFatalReleasesBlockedWorkers(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if prefixOf(r) == "0000" {
			time.Sleep(300 * time.Millisecond) // let the others fill the window
			rw.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(rw, rangeBody(prefixOf(r)))
	}))
	defer srv.Close()
	o := opts(srv, 1<<16, &fast{})
	o.Concurrency = 16
	done := make(chan error, 1)
	go func() { done <- Fetch(context.Background(), newWriter(t, 16), o) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "403") {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("Fetch did not return after a fatal error")
	}
}
