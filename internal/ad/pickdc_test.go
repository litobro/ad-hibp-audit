package ad

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func stub(t *testing.T, pdc string, up map[string]bool) {
	oldL, oldP := lookupPDC, probeDC
	t.Cleanup(func() { lookupPDC, probeDC = oldL, oldP })
	lookupPDC = func(context.Context, string) (string, error) {
		if pdc == "" {
			return "", errors.New("nxdomain")
		}
		return pdc, nil
	}
	probeDC = func(_ context.Context, h string) error {
		if up[h] {
			return nil
		}
		return errors.New("down")
	}
}

func TestPickDCPrefersPDC(t *testing.T) {
	stub(t, "pdc.corp.contoso.com", map[string]bool{"pdc.corp.contoso.com": true, "dc2": true})
	got, err := PickDC(context.Background(), "corp.contoso.com", "pdc", []string{"dc2"})
	if err != nil || got != "pdc.corp.contoso.com" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestPickDCFallsBackInOrder(t *testing.T) {
	stub(t, "pdc.corp.contoso.com", map[string]bool{"dc3": true, "dc2": true})
	got, err := PickDC(context.Background(), "corp.contoso.com", "pdc", []string{"dc1", "dc2", "dc3"})
	if err != nil || got != "dc2" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestPickDCNoneAnswer(t *testing.T) {
	stub(t, "", nil)
	if _, err := PickDC(context.Background(), "corp.contoso.com", "pdc", []string{"dc1"}); err == nil {
		t.Fatal("want error")
	}
}

func TestProbeUsesLDAPSAddress(t *testing.T) {
	if _, addr := hostPort("dc1.corp.contoso.com"); !strings.HasSuffix(addr, ":636") {
		t.Fatalf("probe/Open transport is %s", addr)
	}
}
