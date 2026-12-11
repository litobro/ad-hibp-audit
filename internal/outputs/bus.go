// Package outputs fans adhibp events out to syslog, a JSON lines file, email
// and the Windows Event Log (design section 8).
package outputs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

// emitBudget is the longest Emit blocks the caller when a sink queue is full.
const emitBudget = time.Second

// queueSize bounds the in-memory queue in front of each sink.
const queueSize = 1024

// SecretSource supplies secrets that must not live in the config file.
type SecretSource interface {
	SMTPPassword() (string, error)
}

// sink receives already-pseudonymised events. Write may be slow; the bus
// calls it from the sink's own goroutine.
type sink interface {
	Write(e events.Event)
	Close() error
}

// Option customises a Bus.
type Option func(*options)

type options struct {
	namesKey   []byte
	jsonlDir   string
	caFile     string
	host       string
	version    string
	spoolCap   int64
	backoff    func(attempt int) time.Duration
	dialTimout time.Duration
	ctx        context.Context
	closeWait  time.Duration
	onSpool    func()
	notice     func(string)
}

// WithNamesKey sets the HMAC key used when account_names is "hashed". Without
// a key, hashed mode fails closed to "none".
func WithNamesKey(k []byte) Option { return func(o *options) { o.namesKey = k } }

// WithJSONLDir enables the JSON lines file output under dir.
func WithJSONLDir(dir string) Option { return func(o *options) { o.jsonlDir = dir } }

// WithCAFile adds a PEM CA bundle to the system roots for tls:// syslog.
func WithCAFile(path string) Option { return func(o *options) { o.caFile = path } }

// WithHostname overrides the RFC 5424 HOSTNAME (default os.Hostname).
func WithHostname(h string) Option { return func(o *options) { o.host = h } }

// WithVersion overrides the version string put in CEF (default version.Version).
func WithVersion(v string) Option { return func(o *options) { o.version = v } }

// WithSpoolCap sets the per-target spool size cap in bytes (default 100 MiB).
func WithSpoolCap(n int64) Option { return func(o *options) { o.spoolCap = n } }

// WithBackoff sets the syslog retry backoff (attempt starts at 0).
func WithBackoff(f func(attempt int) time.Duration) Option {
	return func(o *options) { o.backoff = f }
}

// WithCloseTimeout bounds how long Close waits for queues to drain
// (default 5s); anything left is discarded.
func WithCloseTimeout(d time.Duration) Option { return func(o *options) { o.closeWait = d } }

// WithNotice sets where the bus reports a degraded output it can still
// use, such as an Event Log channel that is not registered (default: a
// line on stderr). Services pass their diagnostic log: stderr is discarded
// under the SCM.
func WithNotice(f func(string)) Option { return func(o *options) { o.notice = f } }

// Bus delivers events to every configured output.
type Bus struct {
	mode  string
	key   []byte
	sinks []*queued
	email *emailSink

	cancel    context.CancelFunc
	closeWait time.Duration

	closeOnce sync.Once
	closeMu   sync.RWMutex
	closed    bool
}

// NewBus builds the sinks described by cfg. spoolDir holds the syslog spools.
func NewBus(cfg config.Outputs, spoolDir string, secrets SecretSource, opts ...Option) (*Bus, error) {
	o := options{
		spoolCap:   DefaultSpoolCap,
		version:    version.Version,
		backoff:    defaultBackoff,
		dialTimout: 5 * time.Second,
		closeWait:  5 * time.Second,
	}
	ctx, cancel := context.WithCancel(context.Background())
	o.ctx = ctx
	for _, f := range opts {
		f(&o)
	}
	if o.notice == nil {
		o.notice = func(s string) { fmt.Fprintln(os.Stderr, "adhibp: "+s) }
	}
	if o.host == "" {
		if h, err := os.Hostname(); err == nil {
			o.host = h
		}
	}
	mode := cfg.AccountNames
	if mode == "" {
		mode = "plain"
	}
	b := &Bus{mode: mode, key: o.namesKey}

	var built []sink
	b.cancel, b.closeWait = cancel, o.closeWait
	fail := func(err error) (*Bus, error) {
		cancel()
		for _, s := range built {
			_ = s.Close()
		}
		return nil, err
	}
	for i, sc := range cfg.Syslog {
		s, err := newSyslogSink(i, sc, spoolDir, o)
		if err != nil {
			return fail(fmt.Errorf("outputs.syslog[%d]: %w", i, err))
		}
		built = append(built, s)
	}
	if o.jsonlDir != "" {
		built = append(built, newJSONLSink(o.jsonlDir))
	}
	if cfg.EventLog.Enabled {
		el, err := newEventLogSink(cfg.EventLog.LegacyApplicationLog, o.notice)
		if err != nil {
			return fail(fmt.Errorf("event log: %w", err))
		}
		if el != nil {
			built = append(built, el)
		}
	}
	if cfg.Email != nil {
		es, err := newEmailSink(*cfg.Email, mode, secrets, o)
		if err != nil {
			return fail(err)
		}
		b.email = es
		built = append(built, es)
	}
	for _, s := range built {
		b.sinks = append(b.sinks, newQueued(o.ctx, s))
	}
	return b, nil
}

// Emit pseudonymises e once, then offers it to every sink. It blocks the
// caller for at most one second in total; an event that cannot be queued in
// that time is dropped for the slow sink only.
func (b *Bus) Emit(e events.Event) {
	b.closeMu.RLock()
	defer b.closeMu.RUnlock()
	if b.closed {
		return
	}
	e = events.ApplyNames(e, b.mode, b.key)
	timer := time.NewTimer(emitBudget)
	defer timer.Stop()
	expired := false
	for _, q := range b.sinks {
		if expired {
			q.tryOffer(e)
			continue
		}
		select {
		case q.ch <- e:
		case <-timer.C:
			expired = true
			q.tryOffer(e)
		}
	}
}

// Digest sends the digest email. It is a no-op without an email output.
func (b *Bus) Digest(now time.Time, d DigestData) error {
	if b.email == nil {
		return nil
	}
	return b.email.digest(now, d)
}

// Close drains the queues and closes every sink.
func (b *Bus) Close() error {
	var errs []error
	b.closeOnce.Do(func() {
		b.closeMu.Lock()
		b.closed = true
		b.closeMu.Unlock()
		for _, q := range b.sinks {
			close(q.ch)
		}
		timer := time.NewTimer(b.closeWait)
		defer timer.Stop()
		expired := false
		for _, q := range b.sinks {
			if !expired {
				select {
				case <-q.done:
					continue
				case <-timer.C:
					expired = true
					b.cancel() // abort in-flight sends; queued events are discarded
				}
			}
			<-q.done
		}
		b.cancel()
		for _, q := range b.sinks {
			if err := q.s.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	})
	return errors.Join(errs...)
}

// queued runs a sink behind a bounded queue and its own goroutine.
type queued struct {
	s    sink
	ch   chan events.Event
	done chan struct{}
}

func newQueued(ctx context.Context, s sink) *queued {
	q := &queued{s: s, ch: make(chan events.Event, queueSize), done: make(chan struct{})}
	go func() {
		defer close(q.done)
		for e := range q.ch {
			if ctx.Err() != nil {
				continue // closing: discard
			}
			q.s.Write(e)
		}
	}()
	return q
}

func (q *queued) tryOffer(e events.Event) {
	select {
	case q.ch <- e:
	default:
	}
}

// levelFor maps a CEF severity to an Event Log level: >=7 error, 5-6
// warning, otherwise info.
func levelFor(sev int) string {
	switch {
	case sev >= 7:
		return "error"
	case sev >= 5:
		return "warning"
	default:
		return "info"
	}
}
