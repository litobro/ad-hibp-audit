//go:build integration

package ad

import (
	"context"
	"os"
	"testing"
	"time"
)

// Read-only smoke test against a real directory. Needs a Kerberos identity
// (KRB5CCNAME on Linux, the logon on Windows) and:
//
//	ADHIBP_IT_SERVER=dc1.corp.contoso.com ADHIBP_IT_REALM=corp.contoso.com ADHIBP_IT_BASEDN=DC=corp,DC=contoso,DC=com
func TestIntegrationReadOnly(t *testing.T) {
	server, realm, base := os.Getenv("ADHIBP_IT_SERVER"), os.Getenv("ADHIBP_IT_REALM"), os.Getenv("ADHIBP_IT_BASEDN")
	if server == "" || realm == "" || base == "" {
		t.Skip("ADHIBP_IT_SERVER, ADHIBP_IT_REALM and ADHIBP_IT_BASEDN not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	d, err := Open(ctx, server, realm)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	pdc, err := d.PDC(ctx)
	if err != nil || pdc == "" {
		t.Fatalf("PDC: %q, %v", pdc, err)
	}
	users, err := d.SearchUsers(ctx, base, "(&(objectCategory=person)(objectClass=user)(adminCount=1))", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("pdc=%s enabled adminCount=1 users=%d", pdc, len(users))
	if len(users) == 0 {
		return
	}
	u := users[0]
	dn, err := d.ResolveGUID(ctx, u.GUID)
	if err != nil || dn != u.DN {
		t.Fatalf("ResolveGUID: %v", err)
	}
	g, err := d.GUIDOf(ctx, u.DN)
	if err != nil || g != u.GUID {
		t.Fatalf("GUIDOf: %v", err)
	}
	if _, err := d.ReadUser(ctx, u.GUID); err != nil {
		t.Fatal(err)
	}
}
