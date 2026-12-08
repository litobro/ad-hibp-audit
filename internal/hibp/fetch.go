// Package hibp downloads the Have I Been Pwned NTLM hash ranges.
package hibp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/hashstore"
)

// Defaults and limits.
const (
	DefaultBaseURL     = "https://api.pwnedpasswords.com"
	DefaultConcurrency = 32
	DefaultPrefixes    = 1 << 20
	DefaultMaxRetries  = 8

	minBackoff     = time.Second
	maxBackoff     = 60 * time.Second
	maxRetryAfter  = 5 * time.Minute // bound on a server-supplied delay
	maxBodyBytes   = 16 << 20        // a real range body is ~40 KiB
	requestTimeout = 2 * time.Minute
)

// Options configures Fetch.
type Options struct {
	BaseURL     string // default DefaultBaseURL
	Concurrency int    // default DefaultConcurrency
	UserAgent   string // sent verbatim, e.g. "adhibp/1.2.3"
	Prefixes    int    // number of ranges; a power of 16 (tests: 16); default 1<<20
	// MaxRetries is how many times one range is retried after its first
	// attempt fails retryably. 0 means DefaultMaxRetries; negative means no
	// retries.
	MaxRetries int

	// Test hooks.
	client *http.Client
	sleep  func(ctx context.Context, d time.Duration) error
	now    func() time.Time
}

// PrefixHexDigits is the number of hex digits in a range prefix: 5 for the
// production 1,048,576 ranges, 1 for 16. It returns 0 if Prefixes is not a
// power of 16.
func (o Options) PrefixHexDigits() int {
	p := o.Prefixes
	if p == 0 {
		p = DefaultPrefixes
	}
	n := 0
	for p > 1 && p%16 == 0 {
		p /= 16
		n++
	}
	if p != 1 || n == 0 {
		return 0
	}
	return n
}

// Fetch downloads every range 0..Prefixes-1 with o.Concurrency workers and
// hands each to w. It does not call w.Finish or w.Close; the caller does.
//
// Workers claim prefixes in ascending order from a shared counter and retry
// a failing range in place, so the lowest outstanding prefix is always being
// worked on and the writer's reordering window can never wedge. The first
// fatal error cancels the remaining workers and is returned.
func Fetch(ctx context.Context, w *hashstore.Writer, o Options) error {
	if o.BaseURL == "" {
		o.BaseURL = DefaultBaseURL
	}
	if o.Concurrency <= 0 {
		o.Concurrency = DefaultConcurrency
	}
	if o.Prefixes == 0 {
		o.Prefixes = DefaultPrefixes
	}
	digits := o.PrefixHexDigits()
	if digits == 0 {
		return fmt.Errorf("hibp: Prefixes %d is not a power of 16", o.Prefixes)
	}
	switch {
	case o.MaxRetries == 0:
		o.MaxRetries = DefaultMaxRetries
	case o.MaxRetries < 0:
		o.MaxRetries = 0
	}
	if o.sleep == nil {
		o.sleep = sleepCtx
	}
	if o.now == nil {
		o.now = time.Now
	}
	if o.client == nil {
		c, closeIdle := newClient(o.Concurrency)
		defer closeIdle()
		o.client = c
	}
	base := strings.TrimRight(o.BaseURL, "/")

	if err := ctx.Err(); err != nil {
		return err
	}
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		next     atomic.Uint32
		once     sync.Once
		firstErr error
		wg       sync.WaitGroup
	)
	fail := func(err error) {
		once.Do(func() { firstErr = err })
		cancel()
	}
	total := uint32(o.Prefixes)
	for range min(o.Concurrency, o.Prefixes) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for wctx.Err() == nil {
				p := next.Add(1) - 1
				if p >= total {
					return
				}
				if err := fetchOne(wctx, w, &o, base, digits, p); err != nil {
					fail(err)
					return
				}
			}
		}()
	}
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return err
	}
	return firstErr
}

func newClient(conc int) (*http.Client, func()) {
	t := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          conc,
		MaxIdleConnsPerHost:   conc,
		MaxConnsPerHost:       conc,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{Transport: t, Timeout: requestTimeout}, t.CloseIdleConnections
}

// fatalError marks an error that must not be retried.
type fatalError struct{ err error }

func (e fatalError) Error() string { return e.err.Error() }
func (e fatalError) Unwrap() error { return e.err }

// retryableError is a failed attempt worth retrying; after, if non-zero, is
// the server's Retry-After.
type retryableError struct {
	err   error
	after time.Duration
}

func (e retryableError) Error() string { return e.err.Error() }
func (e retryableError) Unwrap() error { return e.err }

func fetchOne(ctx context.Context, w *hashstore.Writer, o *Options, base string, digits int, p uint32) error {
	prefix := fmt.Sprintf("%0*X", digits, p)
	u := base + "/range/" + prefix + "?mode=ntlm"
	for attempt := 0; ; attempt++ {
		body, err := attemptOnce(ctx, o, u)
		if err == nil {
			// The body is fully read, so a parse or writer failure is not
			// a transport problem and is not retried.
			if err := w.AddRangeContext(ctx, p, bytes.NewReader(body)); err != nil {
				return fmt.Errorf("hibp: range %s: %w", prefix, err)
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var re retryableError
		if !errors.As(err, &re) {
			return fmt.Errorf("hibp: range %s: %w", prefix, err)
		}
		if attempt >= o.MaxRetries {
			return fmt.Errorf("hibp: range %s: giving up after %d retries: %w", prefix, attempt, err)
		}
		d := backoff(attempt)
		if re.after > 0 {
			d = min(re.after, maxRetryAfter)
		}
		if err := o.sleep(ctx, d); err != nil {
			return err
		}
	}
}

// backoff is 1s, 2s, 4s ... capped at 60s.
func backoff(attempt int) time.Duration {
	if attempt >= 6 {
		return maxBackoff
	}
	return min(minBackoff<<attempt, maxBackoff)
}

func attemptOnce(ctx context.Context, o *Options, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fatalError{err}
	}
	if o.UserAgent != "" {
		req.Header.Set("User-Agent", o.UserAgent)
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, retryableError{err: errors.New("request failed: " + urlErrReason(err))}
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // let the connection be reused
		return nil, retryableError{
			err:   fmt.Errorf("HTTP %d", resp.StatusCode),
			after: parseRetryAfter(resp.Header.Get("Retry-After"), o.now()),
		}
	default:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, fatalError{fmt.Errorf("HTTP %d", resp.StatusCode)}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, retryableError{err: errors.New("reading body: " + urlErrReason(err))}
	}
	if len(b) > maxBodyBytes {
		return nil, fatalError{errors.New("response body too large")}
	}
	return b, nil
}

// urlErrReason strips the URL out of a *url.Error; the message is enough.
func urlErrReason(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return err.Error()
}

// parseRetryAfter reads delta-seconds or an HTTP date; 0 if absent or invalid.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n <= 0 {
			return 0
		}
		return time.Duration(min(n, int64(maxRetryAfter/time.Second))) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
