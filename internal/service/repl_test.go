package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/drsr"
	"github.com/litobro/ad-hibp-audit/internal/hashstore"
)

// writeTinyStore writes a real 4-bit store under root/hashes and points
// current at it. It returns the manifest (Finished is the wall clock).
func writeTinyStore(t *testing.T, root string) hashstore.Manifest {
	t.Helper()
	w, err := hashstore.NewWriterBits(filepath.Join(root, "hashes", "20261203T001500Z"), 4)
	if err != nil {
		t.Fatal(err)
	}
	for p := uint32(0); p < 16; p++ {
		body := ""
		if p == 0 {
			body = "0000000000000000000000000000000:1" // 31 hex: the prefix nibble is implied
		}
		if err := w.AddRange(p, strings.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}
	m, err := w.Finish("test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "hashes", "current"), []byte("20261203T001500Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return m
}

// withStore gives the env a real (tiny) store so RunOnce opens replicators,
// and a readable own gMSA password.
func (e *auditEnv) withStore(t *testing.T) {
	t.Helper()
	writeTinyStore(t, e.svc.Paths.Root)
	e.svc.OpenStore = hashstore.Open
	pw := make([]byte, 256)
	for i := range pw {
		pw[i] = byte(i*7 + 3)
	}
	e.dir.SetManagedPassword("gmsa-hibp-aud$", managedBlob(pw))
}

type replLog struct {
	mu      sync.Mutex
	servers []string
	lines   []string
}

func (l *replLog) open(fail map[string]int) func(context.Context, string, string, string, [32]byte) (drsr.Replicator, error) {
	return func(_ context.Context, server, _, _ string, _ [32]byte) (drsr.Replicator, error) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.servers = append(l.servers, server)
		if n, ok := fail[server]; ok {
			if n == 0 {
				return nil, errors.New("rpc refused")
			}
			fail[server] = n - 1
		}
		return drsr.NewFake(nil), nil
	}
}

func (l *replLog) logf(f string, a ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}

// dc.replicate nearest: N connections to the nearest DC, writes stay on the
// write DC, and the audit must check pwdLastSet against it.
func TestAuditReplicatesFromNearestDC(t *testing.T) {
	e := newAuditEnv(t)
	e.withStore(t)
	var l replLog
	e.svc.Logf = l.logf
	e.svc.ReplDC = func(_ context.Context, realm, replicate, writeDC string) (string, error) {
		if writeDC != "dc1.corp.contoso.com" {
			t.Errorf("write DC %q", writeDC)
		}
		return "dc7.corp.contoso.com", nil
	}
	e.svc.OpenRepl = l.open(nil)
	e.svc.Cfg.Domain().Audit.ReplicationConcurrency = 4
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(l.servers, ",") != strings.Repeat("dc7.corp.contoso.com,", 3)+"dc7.corp.contoso.com" {
		t.Fatalf("opened %v", l.servers)
	}
	d := e.deps[0]
	if d.Concurrency != 4 || !d.RequireReplPwdLastSet || d.Repl == nil {
		t.Fatalf("deps concurrency %d require %v", d.Concurrency, d.RequireReplPwdLastSet)
	}
	if !strings.Contains(strings.Join(l.lines, "\n"), "dc7.corp.contoso.com") {
		t.Fatalf("replication DC not logged: %v", l.lines)
	}
}

// The DC locator failed: ReplicationDC hands back the write DC; no lag
// check is required (one DC for both).
func TestAuditNearestFallsBackToPrefer(t *testing.T) {
	e := newAuditEnv(t)
	e.withStore(t)
	var l replLog
	e.svc.Logf = l.logf
	e.svc.ReplDC = func(_ context.Context, _, _, writeDC string) (string, error) {
		return writeDC, errors.New("ad: locate nearest DC: no site")
	}
	e.svc.OpenRepl = l.open(nil)
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, s := range l.servers {
		if s != "dc1.corp.contoso.com" {
			t.Fatalf("opened %v", l.servers)
		}
	}
	if d := e.deps[0]; d.RequireReplPwdLastSet {
		t.Fatal("lag check required on the write DC")
	}
	if !strings.Contains(strings.Join(l.lines, "\n"), "no site") {
		t.Fatalf("fallback not logged: %v", l.lines)
	}
}

// DRSR to the nearest DC fails: the audit retries on the write DC.
func TestAuditDRSRFailureOnNearestUsesWriteDC(t *testing.T) {
	e := newAuditEnv(t)
	e.withStore(t)
	var l replLog
	e.svc.Logf = l.logf
	e.svc.ReplDC = func(context.Context, string, string, string) (string, error) { return "dc7.corp.contoso.com", nil }
	e.svc.OpenRepl = l.open(map[string]int{"dc7.corp.contoso.com": 0})
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.servers[0] != "dc7.corp.contoso.com" || l.servers[len(l.servers)-1] != "dc1.corp.contoso.com" {
		t.Fatalf("opened %v", l.servers)
	}
	if d := e.deps[0]; d.RequireReplPwdLastSet || d.Repl == nil {
		t.Fatalf("deps %+v", d)
	}
}

// Some extra connections fail: the run goes on with those that opened.
func TestAuditPartialPoolStillRuns(t *testing.T) {
	e := newAuditEnv(t)
	e.withStore(t)
	var l replLog
	e.svc.Logf = l.logf
	e.svc.ReplDC = func(_ context.Context, _, _, w string) (string, error) { return w, nil }
	e.svc.OpenRepl = l.open(map[string]int{"dc1.corp.contoso.com": 2})
	e.svc.Cfg.Domain().Audit.ReplicationConcurrency = 4
	if err := e.svc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := e.deps[0]; d.Concurrency != 2 {
		t.Fatalf("concurrency %d, want the 2 that opened", d.Concurrency)
	}
}

type brokenRepl struct{}

func (brokenRepl) NTHash(context.Context, ad.GUID, *[16]byte) (drsr.Result, error) {
	return drsr.Result{}, fmt.Errorf("drsr: GetNCChanges: %w", net.ErrClosed)
}
func (brokenRepl) Close() error { return nil }

// A connection that breaks mid-scan is replaced through the same open path
// (keys derived again), and the call is retried on the new connection.
func TestAuditReplacesBrokenReplicationConnection(t *testing.T) {
	e := newAuditEnv(t)
	e.withStore(t)
	opens := 0
	e.svc.OpenRepl = func(context.Context, string, string, string, [32]byte) (drsr.Replicator, error) {
		opens++
		if opens == 1 {
			return brokenRepl{}, nil
		}
		return drsr.NewFake(map[ad.GUID][16]byte{{7}: {1}}), nil
	}
	p, err := e.svc.openReplicator(context.Background(), e.dir, "dc1.corp.contoso.com", e.svc.Cfg.Domain(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var out [16]byte
	res, err := p.NTHash(context.Background(), ad.GUID{7}, &out)
	if err != nil || !res.HasPwd || opens != 2 {
		t.Fatalf("res %+v err %v opens %d", res, err, opens)
	}
}
