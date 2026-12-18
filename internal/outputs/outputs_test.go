package outputs

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
)

func mustEvent(t *testing.T, id int, f map[string]string) events.Event {
	t.Helper()
	e, err := events.New(id, f)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// readFrames reads octet-counted frames from c and sends each on out.
func readFrames(c net.Conn, out chan<- string) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		lenStr, err := r.ReadString(' ')
		if err != nil {
			return
		}
		n, err := strconv.Atoi(strings.TrimSpace(lenStr))
		if err != nil {
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return
		}
		out <- string(buf)
	}
}

func serveFrames(t *testing.T, l net.Listener, out chan<- string) {
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go readFrames(c, out)
		}
	}()
}

func waitFrame(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case s := <-ch:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for syslog frame")
		return ""
	}
}

func fastBackoff(int) time.Duration { return time.Millisecond }

func TestSyslogTCPDelivers(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 4)
	serveFrames(t, l, got)

	bus, err := NewBus(config.Outputs{AccountNames: "plain",
		Syslog: []config.Syslog{{Target: "tcp://" + l.Addr().String(), Format: "cef"}}},
		t.TempDir(), nil, WithHostname("h1"), WithBackoff(fastBackoff))
	if err != nil {
		t.Fatal(err)
	}
	bus.Emit(mustEvent(t, 1100, map[string]string{"user": "alice", "run_id": "r1"}))
	msg := waitFrame(t, got)
	if err := bus.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(msg, "<36>1 ") || !strings.Contains(msg, " h1 adhibp - 1100 - CEF:0|ad-hibp-audit|adhibp|") || !strings.Contains(msg, "duser=alice") {
		t.Fatalf("unexpected message %q", msg)
	}
}

func TestSyslogSpoolsWhenDown(t *testing.T) {
	// Reserve a port, then close it so the first attempt is refused.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	spool := t.TempDir()
	spooled := make(chan struct{}, 8)
	bus, err := NewBus(config.Outputs{AccountNames: "plain",
		Syslog: []config.Syslog{{Target: "tcp://" + addr, Format: "json"}}},
		spool, nil, WithBackoff(fastBackoff), func(o *options) { o.onSpool = func() { spooled <- struct{}{} } })
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	bus.Emit(mustEvent(t, 1200, map[string]string{"new_flags": "9", "limit": "5"}))
	bus.Emit(mustEvent(t, 1700, nil))
	for i := 0; i < 2; i++ {
		select {
		case <-spooled:
		case <-time.After(5 * time.Second):
			t.Fatal("event was not spooled")
		}
	}

	l2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("cannot rebind %s: %v", addr, err)
	}
	defer l2.Close()
	got := make(chan string, 4)
	serveFrames(t, l2, got)
	first, second := waitFrame(t, got), waitFrame(t, got)
	if !strings.Contains(first, `"id":1200`) || !strings.Contains(second, `"id":1700`) {
		t.Fatalf("order/content wrong: %q / %q", first, second)
	}
}

func TestSpoolCapDropsOldest(t *testing.T) {
	dir := t.TempDir()
	s := &syslogSink{spoolPath: filepath.Join(dir, "x.spool"), spoolCap: 100}
	for _, p := range []string{"aaaa", "bbbb", "cccc"} {
		f := []byte(strconv.Itoa(len(strings.Repeat(p, 10))) + " " + strings.Repeat(p, 10))
		s.appendSpool(f)
	}
	frames := s.readSpool()
	if len(frames) != 2 || !strings.Contains(string(frames[0]), "bbbb") || !strings.Contains(string(frames[1]), "cccc") {
		t.Fatalf("frames: %q", frames)
	}
}

// fakeSMTP accepts plain SMTP (no TLS, no auth) and records DATA bodies.
type fakeSMTP struct {
	l    net.Listener
	mu   sync.Mutex
	msgs []string
}

func newFakeSMTP(t *testing.T) *fakeSMTP {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{l: l}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	tp := textproto.NewConn(c)
	_ = tp.PrintfLine("220 fake ESMTP")
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		switch cmd := strings.ToUpper(line); {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			_ = tp.PrintfLine("250 fake")
		case strings.HasPrefix(cmd, "DATA"):
			_ = tp.PrintfLine("354 go")
			b, err := tp.ReadDotBytes()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.msgs = append(f.msgs, string(b))
			f.mu.Unlock()
			_ = tp.PrintfLine("250 queued")
		case strings.HasPrefix(cmd, "QUIT"):
			_ = tp.PrintfLine("221 bye")
			return
		default:
			_ = tp.PrintfLine("250 ok")
		}
	}
}

func (f *fakeSMTP) messages() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.msgs...)
}

func emailCfg(f *fakeSMTP, names bool) config.Outputs {
	return config.Outputs{AccountNames: "plain", Email: &config.Email{
		SMTP: f.l.Addr().String(), TLS: "none", Auth: "none", From: "adhibp@corp.contoso.com",
		AdminTo: []string{"itsec@corp.contoso.com"}, Alerts: 7, Names: names}}
}

func TestEmailAlertOnSeverity7(t *testing.T) {
	f := newFakeSMTP(t)
	bus, err := NewBus(emailCfg(f, true), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	bus.Emit(mustEvent(t, 1200, map[string]string{"new_flags": "9", "limit": "5"}))
	bus.Emit(mustEvent(t, 1600, map[string]string{"added": "1"})) // severity 1
	if err := bus.Close(); err != nil {
		t.Fatal(err)
	}
	m := f.messages()
	if len(m) != 1 || !strings.Contains(m[0], "Circuit breaker tripped") {
		t.Fatalf("messages: %q", m)
	}
}

func TestDigestNamesFalse(t *testing.T) {
	d := DigestData{
		Counts:     map[int]int{1100: 2, 1102: 1},
		Accounts:   map[int][]string{1100: {"alice", "bob"}, 1102: {"carol"}},
		StoreAge:   30 * time.Hour,
		NightlyAge: 5 * time.Hour,
		NextRuns:   map[string]time.Time{"audit": time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC)},
	}
	now := time.Date(2026, 12, 4, 7, 0, 0, 0, time.UTC)

	f := newFakeSMTP(t)
	bus, err := NewBus(emailCfg(f, false), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := bus.Digest(now, d); err != nil {
		t.Fatal(err)
	}
	bus.Close()
	m := f.messages()
	if len(m) != 1 {
		t.Fatalf("want 1 message, got %d", len(m))
	}
	for _, n := range []string{"alice", "bob", "carol"} {
		if strings.Contains(m[0], n) {
			t.Fatalf("digest leaks %q", n)
		}
	}
	if !strings.Contains(m[0], "1100 Account flagged: 2") {
		t.Fatalf("counts missing: %s", m[0])
	}
	if !strings.Contains(m[0], "Last nightly audit: 5h ago") {
		t.Fatalf("nightly age missing: %s", m[0])
	}

	f2 := newFakeSMTP(t)
	bus2, _ := NewBus(emailCfg(f2, true), t.TempDir(), nil)
	if err := bus2.Digest(now, d); err != nil {
		t.Fatal(err)
	}
	bus2.Close()
	if m := f2.messages(); len(m) != 1 || !strings.Contains(m[0], "alice") {
		t.Fatalf("names=true digest should list accounts: %q", m)
	}
}

func TestAlertOmitsNamesWhenNamesFalse(t *testing.T) {
	f := newFakeSMTP(t)
	bus, _ := NewBus(emailCfg(f, false), t.TempDir(), nil)
	bus.Emit(mustEvent(t, 1102, map[string]string{"user": "carol", "run_id": "r"}))
	bus.Close()
	if m := f.messages(); len(m) != 1 || strings.Contains(m[0], "carol") {
		t.Fatalf("alert leaked name or missing: %q", m)
	}
}

func TestJSONLDailyRotation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	bus, err := NewBus(config.Outputs{AccountNames: "plain"}, "", nil, WithJSONLDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	e1 := mustEvent(t, 1000, map[string]string{"job": "audit"})
	e1.Time = time.Date(2026, 12, 4, 23, 59, 0, 0, time.UTC)
	e2 := mustEvent(t, 1001, map[string]string{"job": "audit"})
	e2.Time = time.Date(2026, 12, 5, 0, 1, 0, 0, time.UTC)
	bus.Emit(e1)
	bus.Emit(e2)
	if err := bus.Close(); err != nil {
		t.Fatal(err)
	}
	for day, id := range map[string]string{"2026-12-04": `"id":1000`, "2026-12-05": `"id":1001`} {
		p := filepath.Join(dir, "events-"+day+".jsonl")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), id) || strings.Count(string(b), "\n") != 1 {
			t.Fatalf("%s: %q", p, b)
		}
		if runtime.GOOS != "windows" {
			if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode %v", p, st.Mode().Perm())
			}
		}
	}
}

func TestNamesPseudonymisedOnce(t *testing.T) {
	dir := t.TempDir()
	bus, _ := NewBus(config.Outputs{AccountNames: "hashed"}, "", nil, WithJSONLDir(dir), WithNamesKey([]byte("k")))
	bus.Emit(mustEvent(t, 1100, map[string]string{"user": "alice"}))
	bus.Close()
	m, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	b, _ := os.ReadFile(m[0])
	if strings.Contains(string(b), "alice") || !strings.Contains(string(b), `"account"`) {
		t.Fatalf("hashing not applied: %s", b)
	}
}

func TestEventLogLevel(t *testing.T) {
	for sev, want := range map[int]string{9: "error", 7: "error", 6: "warning", 5: "warning", 4: "info", 0: "info"} {
		if got := eventLogLevel(sev); got != want {
			t.Errorf("sev %d: %s want %s", sev, got, want)
		}
	}
}

func TestUDPUnframed(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	bus, err := NewBus(config.Outputs{AccountNames: "plain", Syslog: []config.Syslog{{Target: "udp://" + pc.LocalAddr().String()}}}, "", nil, WithHostname("h"))
	if err != nil {
		t.Fatal(err)
	}
	bus.Emit(mustEvent(t, 1700, nil))
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := pc.ReadFrom(buf)
	bus.Close()
	if err != nil || !strings.HasPrefix(string(buf[:n]), "<39>1 ") {
		t.Fatalf("udp: %v %q", err, buf[:n])
	}
}

func TestSpoolTornTailRecovered(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 8)
	serveFrames(t, l, got)

	spool := t.TempDir()
	target := "tcp://" + l.Addr().String()
	// Create the spool file name the sink will use by building it once.
	b0, err := NewBus(config.Outputs{Syslog: []config.Syslog{{Target: target}}}, spool, nil)
	if err != nil {
		t.Fatal(err)
	}
	b0.Close()
	sink0 := b0.sinks[0].s.(*syslogSink)
	f1, f2 := "5 hello", "5 world"
	if err := os.WriteFile(sink0.spoolPath, []byte(f1+f2+"50 torn-par"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sink0.spoolPath+".tmp", []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}

	bus, err := NewBus(config.Outputs{AccountNames: "plain",
		Syslog: []config.Syslog{{Target: target, Format: "json"}}},
		spool, nil, WithBackoff(fastBackoff))
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	if _, err := os.Stat(sink0.spoolPath + ".tmp"); err == nil {
		t.Fatal("tmp file not removed")
	}
	// Backlog drains at start without a new event.
	if a, b := waitFrame(t, got), waitFrame(t, got); a != "hello" || b != "world" {
		t.Fatalf("backlog: %q %q", a, b)
	}
	bus.Emit(mustEvent(t, 1700, nil))
	if m := waitFrame(t, got); !strings.Contains(m, `"id":1700`) {
		t.Fatalf("new frame: %q", m)
	}
}

func TestCloseBoundedWithHungSMTP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close() // never speaks
		}
	}()
	cfg := config.Outputs{AccountNames: "plain", Email: &config.Email{
		SMTP: l.Addr().String(), TLS: "none", Auth: "none", From: "a@corp.contoso.com",
		AdminTo: []string{"b@corp.contoso.com"}, Alerts: 7, Names: true}}
	bus, err := NewBus(cfg, t.TempDir(), nil, WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		bus.Emit(mustEvent(t, 1200, map[string]string{"new_flags": "9", "limit": "5"}))
	}
	start := time.Now()
	bus.Close()
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Close took %v", d)
	}
}

func TestEmailCAFileMustBeUsablePEM(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := config.Email{SMTP: "smtp.corp.contoso.com:587", TLS: "starttls", From: "a@corp.contoso.com", AdminTo: []string{"b@corp.contoso.com"}}
	o := options{ctx: context.Background()}
	for name, path := range map[string]string{"garbage": bad, "missing": filepath.Join(dir, "none.pem")} {
		c := base
		c.CAFile = path
		if _, err := newEmailSink(c, "plain", nil, o); err == nil || !strings.Contains(err.Error(), "ca_file") {
			t.Errorf("%s: err = %v, want a ca_file error", name, err)
		}
	}
	if _, err := newEmailSink(base, "plain", nil, o); err != nil {
		t.Fatalf("no ca_file: %v", err)
	}
}

// The drift lines come last, after the existing sections, as given.
func TestDigestDriftLines(t *testing.T) {
	d := DigestData{Counts: map[int]int{}, NextRuns: map[string]time.Time{"sync": time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC)},
		Drift: []string{"drift: 1 open", "  pso PSO-Baseline min_length: 15 → 12 (since 2026-12-03)"}}
	body := (&emailSink{}).digestBody(time.Date(2026, 12, 4, 7, 0, 0, 0, time.UTC), d)
	i, j := strings.Index(body, "Upcoming runs"), strings.Index(body, "\ndrift: 1 open\n")
	if i < 0 || j < i || !strings.HasSuffix(body, "  pso PSO-Baseline min_length: 15 → 12 (since 2026-12-03)\n") {
		t.Fatalf("drift lines missing or misplaced:\n%s", body)
	}
	d.Drift = nil
	if body := (&emailSink{}).digestBody(time.Now(), d); strings.Contains(body, "drift") {
		t.Fatalf("drift section without lines:\n%s", body)
	}
}

type recWrite struct {
	log, level string
	id         uint32
}

type recWriter struct{ got []recWrite }

func (r *recWriter) Write(log string, id uint32, level, _ string) error {
	r.got = append(r.got, recWrite{log, level, id})
	return nil
}

func TestEventLogSinkRouting(t *testing.T) {
	logs := func(r *recWriter) []string {
		var out []string
		for _, w := range r.got {
			out = append(out, w.log)
		}
		return out
	}
	for _, c := range []struct {
		sev    int
		legacy bool
		want   []string
	}{
		{5, true, []string{LogOperational, "Application"}},
		{5, false, []string{LogOperational}},
		{6, false, []string{LogOperational}},
		{7, true, []string{LogOperational, LogAdmin, "Application"}},
		{7, false, []string{LogOperational, LogAdmin}},
		{9, false, []string{LogOperational, LogAdmin}},
	} {
		w := &recWriter{}
		s := &eventLogSink{w: w, legacy: c.legacy}
		e := mustEvent(t, 1920, nil)
		e.Severity = c.sev
		s.Write(e)
		if got := logs(w); !slices.Equal(got, c.want) {
			t.Errorf("sev %d legacy %v: wrote to %v, want %v", c.sev, c.legacy, got, c.want)
		}
		for _, g := range w.got {
			if g.id != 1920 || g.level != eventLogLevel(c.sev) {
				t.Errorf("sev %d: %+v", c.sev, g)
			}
		}
	}
	if SourceOf(LogOperational) != "adhibp-op" || SourceOf(LogAdmin) != "adhibp-admin" || SourceOf("Application") != "" {
		t.Error("log to source mapping")
	}
	for _, n := range []string{LogOperational, LogAdmin, SourceOperational, SourceAdmin} {
		if strings.Contains(n, "/") {
			t.Errorf("%q: a slash name silently falls into the Application log", n)
		}
	}
}

func TestSinkLogsForcesLegacyWhenChannelsMissing(t *testing.T) {
	for _, c := range []struct {
		op, admin, legacy bool
		wantLegacy        bool
		forced            bool
	}{
		{true, true, false, false, false},
		{true, true, true, true, false},
		{false, false, false, true, true},
		{true, false, false, true, true},
		{false, true, false, true, true},
		{false, false, true, true, false},
	} {
		skip, legacy, forced := sinkLogs(c.op, c.admin, c.legacy)
		if legacy != c.wantLegacy || forced != c.forced || skip[LogOperational] == c.op || skip[LogAdmin] == c.admin {
			t.Errorf("%+v: skip %v legacy %v forced %v", c, skip, legacy, forced)
		}
	}
}

func TestNowLogs(t *testing.T) {
	for _, c := range []struct {
		admin, legacy bool
		want          []string
	}{
		{true, false, []string{LogAdmin}},
		{true, true, []string{LogAdmin, LogLegacy}},
		{false, false, []string{LogLegacy}},
		{false, true, []string{LogLegacy}},
	} {
		if got := nowLogs(c.admin, c.legacy); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// TestEventLogNoticeReachesLogger: a sink that skips a channel says so
// through the bus's notice function (the service diagnostic log under the
// SCM), whether legacy was forced on or already on; with every channel
// registered it says nothing.
func TestEventLogNoticeReachesLogger(t *testing.T) {
	for _, c := range []struct {
		op, admin, legacy bool
		want              []string
	}{
		{true, true, false, nil},
		{true, true, true, nil},
		{false, false, false, []string{"adhibp-Operational, adhibp-Admin", "not registered", "writing every event to the Application log instead", "next start"}},
		{false, true, true, []string{"adhibp-Operational", "not registered", "Application log only"}},
		{true, false, true, []string{"adhibp-Admin", "not registered"}},
	} {
		var got []string
		eventLogPlan(c.op, c.admin, c.legacy, func(s string) { got = append(got, s) })
		if c.want == nil {
			if len(got) != 0 {
				t.Errorf("%+v: notice %q", c, got)
			}
			continue
		}
		if len(got) != 1 {
			t.Fatalf("%+v: notices %q, want one", c, got)
		}
		for _, w := range c.want {
			if !strings.Contains(got[0], w) {
				t.Errorf("%+v: notice %q lacks %q", c, got[0], w)
			}
		}
	}
	var o options
	WithNotice(func(string) {})(&o)
	if o.notice == nil {
		t.Fatal("WithNotice did not set the notice function")
	}
}
