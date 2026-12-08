package drsr

import (
	"context"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/oiweiwei/go-msrpc/midl/uuid"
	"github.com/oiweiwei/go-msrpc/msrpc/dtyp"
)

func TestFakeNTHashWritesIntoBuffer(t *testing.T) {
	g := ad.GUID{1, 2, 3}
	want := [16]byte{0xAA, 0xBB, 0xCC}
	r := NewFake(map[ad.GUID][16]byte{g: want})
	var out [16]byte
	res, err := r.NTHash(context.Background(), g, &out)
	if err != nil || !res.HasPwd || res.HavePwdLastSet {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if out != want {
		t.Fatal("hash not written into caller buffer")
	}
}

func TestFakeNoPassword(t *testing.T) {
	r := NewFake(map[ad.GUID][16]byte{})
	out := [16]byte{9}
	res, err := r.NTHash(context.Background(), ad.GUID{7}, &out)
	if err != nil || res.HasPwd {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestToDTYPGUIDWireOrder(t *testing.T) {
	// {9b908e19-0e38-43f2-ade9-c9e676ce4658} in AD wire (mixed-endian) order.
	wire := ad.GUID{0x19, 0x8e, 0x90, 0x9b, 0x38, 0x0e, 0xf2, 0x43, 0xad, 0xe9, 0xc9, 0xe6, 0x76, 0xce, 0x46, 0x58}
	g := toDTYPGUID(wire)
	if g.Data1 != 0x9b908e19 || g.Data2 != 0x0e38 || g.Data3 != 0x43f2 {
		t.Fatalf("fields: %x %x %x", g.Data1, g.Data2, g.Data3)
	}
	want := dtyp.GUIDFromUUID(uuid.MustParse("9b908e19-0e38-43f2-ade9-c9e676ce4658"))
	if g.String() != want.String() {
		t.Fatalf("got %s want %s", g.String(), want.String())
	}
	if string(g.Data4) != string(want.Data4) {
		t.Fatal("Data4 mismatch")
	}
}

func TestKRB5ConfigInMemory(t *testing.T) {
	c, err := newKRB5Config("dc1.corp.contoso.com", "corp.contoso.com")
	if err != nil {
		t.Fatal(err)
	}
	if c.LibDefaults.DefaultRealm != "CORP.CONTOSO.COM" {
		t.Fatalf("realm %q", c.LibDefaults.DefaultRealm)
	}
	if c.LibDefaults.DNSLookupKDC {
		t.Fatal("dns_lookup_kdc must be false")
	}
	if len(c.Realms) != 1 || len(c.Realms[0].KDC) != 1 || c.Realms[0].KDC[0] != "dc1.corp.contoso.com:88" {
		t.Fatalf("realms %+v", c.Realms)
	}
}

type ctxKey struct{}

func TestMergeCancel(t *testing.T) {
	base := context.WithValue(context.Background(), ctxKey{}, "sec")
	call, cancelCall := context.WithCancel(context.Background())
	c, stop := mergeCancel(base, call)
	defer stop()
	if c.Value(ctxKey{}) != "sec" {
		t.Fatal("base values lost")
	}
	if c.Err() != nil {
		t.Fatal("premature cancel")
	}
	cancelCall()
	select {
	case <-c.Done():
	case <-time.After(time.Second):
		t.Fatal("per-call cancel not propagated")
	}
}

func TestMergeCancelDeadlineAndBaseIndependent(t *testing.T) {
	base, cancelBase := context.WithCancel(context.Background())
	call, cc := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cc()
	c, stop := mergeCancel(base, call)
	defer stop()
	if _, ok := c.Deadline(); !ok {
		t.Fatal("deadline not inherited")
	}
	<-c.Done()
	// A finished call must not cancel the replicator-owned base.
	if base.Err() != nil {
		t.Fatal("base cancelled by call")
	}
	cancelBase()
}
