package cli

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/plan"
)

// withOutputs rewrites the harness config with a syslog target and a JSON
// lines folder.
func (h *harness) withOutputs(target, jsonlDir string) {
	h.t.Helper()
	cfg, err := config.Load(h.paths().Config())
	if err != nil {
		h.t.Fatal(err)
	}
	cfg.Outputs.Syslog = []config.Syslog{{Target: target, Format: "json"}}
	cfg.Outputs.JSONL = &config.JSONL{Dir: jsonlDir}
	b, err := marshalConfig(cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := writeNew(h.paths().Config(), b, true); err != nil {
		h.t.Fatal(err)
	}
}

// TestCLIEventsReachSyslogAndJSONL: an admin action goes to the configured
// syslog targets and JSON lines folder as well as the Event Log (stderr off
// Windows), found through the command's own --root.
func TestCLIEventsReachSyslogAndJSONL(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					b := make([]byte, 4096)
					n, err := r.Read(b)
					if n > 0 {
						got <- string(b[:n])
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	svcJSONL := filepath.Join(t.TempDir(), "events")
	h.withOutputs("tcp://"+ln.Addr().String(), svcJSONL)
	h.trustedCLIEvents()
	h.e.emit = h.e.deliverEvent

	if code := runEnforce(h.sargs("on", "-m", "cutover"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	var all strings.Builder
	deadline := time.After(5 * time.Second)
	for !strings.Contains(all.String(), "1900") || !strings.Contains(all.String(), "1910") {
		select {
		case s := <-got:
			all.WriteString(s)
		case <-deadline:
			t.Fatalf("syslog received %q", all.String())
		}
	}
	// JSON lines go to the CLI's own events\cli folder only, never to the
	// service-writable outputs.jsonl.dir.
	files, _ := filepath.Glob(filepath.Join(h.paths().CLIEvents(), "events-*.jsonl"))
	if len(files) != 1 {
		t.Fatalf("jsonl files %v", files)
	}
	b, _ := os.ReadFile(files[0])
	if !strings.Contains(string(b), `"id":1900`) || !strings.Contains(string(b), `"id":1910`) {
		t.Fatalf("jsonl:\n%s", b)
	}
	if other, _ := filepath.Glob(filepath.Join(svcJSONL, "*")); len(other) != 0 {
		t.Fatalf("CLI wrote into outputs.jsonl.dir: %v", other)
	}
}

// trustedCLIEvents creates events\cli on disk and on the fake host as apply
// would: an Administrators-owned folder nobody else can write.
func (h *harness) trustedCLIEvents() {
	h.t.Helper()
	if err := os.MkdirAll(h.paths().CLIEvents(), 0o700); err != nil {
		h.t.Fatal(err)
	}
	h.host.Paths[h.root+`\events`] = plan.FakePath{Dir: true}
	h.host.Paths[h.root+`\events\cli`] = plan.FakePath{Dir: true}
}

// TestCLIJSONLRefusesAnUntrustedFolder: a folder a gMSA can write, or a
// reparse point, could redirect the administrator's write. JSON lines are
// skipped with a note; the action and the other outputs go on.
func TestCLIJSONLRefusesAnUntrustedFolder(t *testing.T) {
	cases := map[string]plan.FakePath{
		"writable by a gMSA": {Dir: true, Writers: []string{"S-1-5-21-1000-2000-3000-1105"}},
		"reparse point":      {Dir: true, Reparse: true},
		"untrusted owner":    {Dir: true, Owner: "S-1-5-21-1000-2000-3000-1105"},
	}
	for name, fp := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.writeConfig(nil)
			h.newLedger().Close()
			h.trustedCLIEvents()
			h.host.Paths[h.root+`\events\cli`] = fp
			h.e.emit = h.e.deliverEvent
			if code := runEnforce(h.sargs("on", "-m", "cutover"), h.e); code != 0 {
				t.Fatalf("exit %d: %s", code, h.err.String())
			}
			if files, _ := filepath.Glob(filepath.Join(h.paths().CLIEvents(), "*")); len(files) != 0 {
				t.Fatalf("JSON lines written to an untrusted folder: %v", files)
			}
			if !strings.Contains(h.err.String(), "JSON lines skipped") {
				t.Fatalf("no note on stderr: %q", h.err.String())
			}
		})
	}
}

// TestCLIEventDeliveryNeverBlocksTheAction: an unreachable syslog target
// costs at most the bounded close; the action still succeeds and the event
// waits in the CLI spool.
func TestCLIEventDeliveryNeverBlocksTheAction(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close() // nothing listens here now
	h.withOutputs("tcp://"+dead, filepath.Join(t.TempDir(), "events"))
	h.e.emit = h.e.deliverEvent

	start := time.Now()
	if code := runEnforce(h.sargs("on", "-m", "cutover"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if d := time.Since(start); d > 2*(cliCloseWait+time.Second)+time.Second {
		t.Fatalf("the action waited %s for delivery", d)
	}
	spool, _ := filepath.Glob(filepath.Join(h.paths().Spool("cli"), "*.spool"))
	if len(spool) != 1 {
		t.Fatalf("spool files %v", spool)
	}
}

// TestCLIEventsWithoutConfig: a command run before init (no config) still
// records its event through the platform channel. (enforce exits 1 here
// because snapshot.json cannot be refreshed without the config; the ledger
// change and its events stand.)
func TestCLIEventsWithoutConfig(t *testing.T) {
	h := newHarness(t)
	h.newLedger().Close()
	h.e.emit = h.e.deliverEvent
	if code := runEnforce(h.sargs("on", "-m", "cutover"), h.e); code != 1 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.err.String(), "1910") {
		t.Fatalf("stderr %q", h.err.String())
	}
}
