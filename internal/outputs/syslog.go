package outputs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
)

// DefaultSpoolCap is the default per-target spool size cap (100 MiB).
const DefaultSpoolCap = 100 << 20

const syslogApp = "adhibp"

func defaultBackoff(attempt int) time.Duration {
	d := time.Second << min(attempt, 10)
	return min(d, 5*time.Minute)
}

type syslogSink struct {
	scheme  string // udp, tcp, tls
	addr    string
	json    bool
	host    string
	version string
	tlsCfg  *tls.Config
	timeout time.Duration
	backoff func(int) time.Duration

	spoolPath string
	spoolCap  int64

	mu      sync.Mutex // guards conn, spool and attempt
	conn    net.Conn
	attempt int

	wake chan struct{}
	ctx  context.Context
	stop context.CancelFunc
	done chan struct{}

	onSpool func()
}

func newSyslogSink(idx int, sc config.Syslog, spoolDir string, o options) (*syslogSink, error) {
	u, err := url.Parse(sc.Target)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid target %q (want udp://, tcp:// or tls://host:port)", sc.Target)
	}
	s := &syslogSink{
		scheme: u.Scheme, addr: u.Host, host: o.host, version: o.version,
		timeout: o.dialTimout, backoff: o.backoff, spoolCap: o.spoolCap,
		wake: make(chan struct{}, 1), done: make(chan struct{}), onSpool: o.onSpool,
	}
	s.ctx, s.stop = context.WithCancel(o.ctx)
	switch u.Scheme {
	case "udp", "tcp", "tls":
	default:
		return nil, fmt.Errorf("unsupported scheme %q in %q", u.Scheme, sc.Target)
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return nil, fmt.Errorf("target %q needs host:port", sc.Target)
	}
	switch sc.Format {
	case "", "cef":
	case "json":
		s.json = true
	default:
		return nil, fmt.Errorf("unsupported format %q", sc.Format)
	}
	if u.Scheme == "tls" {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if o.caFile != "" {
			pem, err := os.ReadFile(o.caFile)
			if err != nil {
				return nil, fmt.Errorf("read CA file: %w", err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("CA file %s has no certificates", o.caFile)
			}
			cfg.RootCAs = pool
		}
		s.tlsCfg = cfg
	}
	if u.Scheme != "udp" {
		if spoolDir == "" {
			return nil, fmt.Errorf("spoolDir required for %s targets", u.Scheme)
		}
		if err := os.MkdirAll(spoolDir, 0o700); err != nil {
			return nil, err
		}
		sum := sha256.Sum256([]byte(sc.Target))
		s.spoolPath = filepath.Join(spoolDir, "syslog-"+strconv.Itoa(idx)+"-"+hex.EncodeToString(sum[:4])+".spool")
		s.recoverSpool()
		if st, err := os.Stat(s.spoolPath); err == nil && st.Size() > 0 {
			s.poke()
		}
		go s.retryLoop()
	} else {
		close(s.done)
	}
	return s, nil
}

func (s *syslogSink) payload(e events.Event) []byte {
	if s.json {
		return events.JSON(e)
	}
	return []byte(events.CEF(e, s.version))
}

func (s *syslogSink) dial() (net.Conn, error) {
	d := net.Dialer{Timeout: s.timeout}
	if s.scheme == "tls" {
		td := tls.Dialer{NetDialer: &d, Config: s.tlsCfg}
		return td.DialContext(s.ctx, "tcp", s.addr)
	}
	return d.DialContext(s.ctx, s.scheme, s.addr)
}

func (s *syslogSink) Write(e events.Event) {
	p := s.payload(e)
	if s.scheme == "udp" {
		c, err := s.dial()
		if err != nil {
			return
		}
		_, _ = c.Write(events.Message5424(e, s.host, syslogApp, p))
		_ = c.Close()
		return
	}
	frame := events.Frame5424(e, s.host, syslogApp, p)
	s.mu.Lock()
	defer s.mu.Unlock()
	// Preserve order: while a backlog exists, new events join it.
	if st, err := os.Stat(s.spoolPath); err == nil && st.Size() > 0 {
		s.spool(frame)
		return
	}
	if err := s.send(frame); err != nil {
		s.spool(frame)
	}
}

func (s *syslogSink) spool(frame []byte) {
	s.appendSpool(frame)
	s.poke()
	if s.onSpool != nil {
		s.onSpool()
	}
}

func (s *syslogSink) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// send writes one frame on the (re)established connection. Caller holds mu.
func (s *syslogSink) send(frame []byte) error {
	if s.conn == nil {
		c, err := s.dial()
		if err != nil {
			return err
		}
		s.conn = c
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(s.timeout))
	if _, err := s.conn.Write(frame); err != nil {
		_ = s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}

// appendSpool adds a frame, dropping the oldest frames if the cap would be
// exceeded. Errors are swallowed: reporting them would emit events recursively.
func (s *syslogSink) appendSpool(frame []byte) {
	if int64(len(frame)) > s.spoolCap {
		return
	}
	if st, err := os.Stat(s.spoolPath); err == nil && st.Size()+int64(len(frame)) > s.spoolCap {
		frames := s.readSpool()
		total := int64(len(frame))
		for _, f := range frames {
			total += int64(len(f))
		}
		for total > s.spoolCap && len(frames) > 0 {
			total -= int64(len(frames[0]))
			frames = frames[1:]
		}
		s.writeSpool(frames)
	}
	f, err := os.OpenFile(s.spoolPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(frame)
	_ = f.Sync()
	_ = f.Close()
}

// readSpool splits the spool into octet-counted frames, ignoring a torn tail.
func (s *syslogSink) readSpool() [][]byte {
	f, _ := s.parseSpool()
	return f
}

// parseSpool returns the complete frames and the byte length they occupy.
func (s *syslogSink) parseSpool() ([][]byte, int) {
	b, err := os.ReadFile(s.spoolPath)
	if err != nil {
		return nil, 0
	}
	total := len(b)
	var out [][]byte
	for len(b) > 0 {
		sp := bytes.IndexByte(b, ' ')
		if sp <= 0 {
			break
		}
		n, err := strconv.Atoi(string(b[:sp]))
		if err != nil || n < 0 || sp+1+n > len(b) {
			break
		}
		out = append(out, b[:sp+1+n])
		b = b[sp+1+n:]
	}
	return out, total - len(b)
}

// recoverSpool removes a leftover temp file and truncates a torn tail (a
// partial frame from a crash) so later appends start on a frame boundary.
func (s *syslogSink) recoverSpool() {
	_ = os.Remove(s.spoolPath + ".tmp")
	_, valid := s.parseSpool()
	if st, err := os.Stat(s.spoolPath); err == nil && st.Size() > int64(valid) {
		_ = os.Truncate(s.spoolPath, int64(valid))
	}
}

func (s *syslogSink) writeSpool(frames [][]byte) {
	if len(frames) == 0 {
		_ = os.Remove(s.spoolPath)
		return
	}
	tmp := s.spoolPath + ".tmp"
	if err := os.WriteFile(tmp, bytes.Join(frames, nil), 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, s.spoolPath)
}

// drain sends spooled frames oldest first; true when the spool is empty.
func (s *syslogSink) drain() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	frames := s.readSpool()
	sent := 0
	for _, f := range frames {
		if s.ctx.Err() != nil {
			break
		}
		if err := s.send(f); err != nil {
			break
		}
		sent++
	}
	s.writeSpool(frames[sent:])
	return sent == len(frames)
}

func (s *syslogSink) retryLoop() {
	defer close(s.done)
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.wake:
		}
		for {
			if s.drain() {
				s.mu.Lock()
				s.attempt = 0
				s.mu.Unlock()
				break
			}
			s.mu.Lock()
			d := s.backoff(s.attempt)
			s.attempt++
			s.mu.Unlock()
			t := time.NewTimer(d)
			select {
			case <-s.ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
	}
}

func (s *syslogSink) Close() error {
	s.stop()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		err := s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}
