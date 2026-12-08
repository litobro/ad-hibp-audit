package ad

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func stubNearest(t *testing.T, host string, err error) { stubNearestW(t, host, true, err) }

func stubNearestW(t *testing.T, host string, writable bool, err error) {
	old := locateNearestDC
	t.Cleanup(func() { locateNearestDC = old })
	locateNearestDC = func(context.Context, string) (LocatedDC, error) {
		return LocatedDC{Name: host, Writable: writable}, err
	}
}

// A located DC whose reply does not flag it writable (an RODC) is never
// used: replication falls back to the write DC, with the reason.
func TestReplicationDCNearestRefusesRODC(t *testing.T) {
	stubNearestW(t, "rodc1.corp.contoso.com", false, nil)
	got, err := ReplicationDC(context.Background(), "corp.contoso.com", "nearest", "pdc.corp.contoso.com")
	if got != "pdc.corp.contoso.com" || err == nil || !strings.Contains(err.Error(), "RODC") {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestReplicationDCNearest(t *testing.T) {
	stubNearest(t, "dc07.corp.contoso.com.", nil)
	got, err := ReplicationDC(context.Background(), "corp.contoso.com", "nearest", "pdc.corp.contoso.com")
	if err != nil || got != "dc07.corp.contoso.com" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// When the DC locator fails, replication uses the write DC (dc.prefer with
// dc.fallbacks, already picked) and the reason is returned for the log.
func TestReplicationDCNearestFallsBackToPrefer(t *testing.T) {
	stubNearest(t, "", errors.New("ERROR_NO_SUCH_DOMAIN"))
	got, err := ReplicationDC(context.Background(), "corp.contoso.com", "nearest", "pdc.corp.contoso.com")
	if got != "pdc.corp.contoso.com" || err == nil {
		t.Fatalf("got %q, %v; want the write DC and the locator error", got, err)
	}
}

func TestReplicationDCPDCAndHost(t *testing.T) {
	stub(t, "pdc.corp.contoso.com", nil)
	got, err := ReplicationDC(context.Background(), "corp.contoso.com", "PDC", "dc02.corp.contoso.com")
	if err != nil || got != "pdc.corp.contoso.com" {
		t.Fatalf("pdc: got %q, %v", got, err)
	}
	stub(t, "", nil)
	got, err = ReplicationDC(context.Background(), "corp.contoso.com", "pdc", "dc02.corp.contoso.com")
	if err == nil || got != "dc02.corp.contoso.com" {
		t.Fatalf("pdc lookup failure: got %q, %v", got, err)
	}
	got, err = ReplicationDC(context.Background(), "corp.contoso.com", "dc05.corp.contoso.com", "pdc.corp.contoso.com")
	if err != nil || got != "dc05.corp.contoso.com" {
		t.Fatalf("host: got %q, %v", got, err)
	}
}
