package ad

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// LocatedDC is what the DC locator returned.
type LocatedDC struct {
	Name string
	// Writable is DS_WRITABLE_FLAG in the locator's reply: not an RODC.
	Writable bool
}

// locateNearestDC asks the DC locator for a writable domain controller in
// this host's own site (or the next closest). It is Windows-only;
// elsewhere it fails, and ReplicationDC falls back to the write DC.
var locateNearestDC = locateNearest

// ReplicationDC returns the domain controller the audit replicates hashes
// from (dc.replicate, test-run fix item 1):
//
//   - "nearest": the DC locator's DC for this host's site;
//   - "pdc": the PDC emulator (the _ldap._tcp.pdc._msdcs SRV record);
//   - anything else: that host name.
//
// writeDC is the DC already picked from dc.prefer and dc.fallbacks for
// LDAP. When nearest or pdc cannot be resolved, ReplicationDC returns
// writeDC together with the reason, which the caller logs.
func ReplicationDC(ctx context.Context, realm, replicate, writeDC string) (string, error) {
	switch {
	case replicate == "" || strings.EqualFold(replicate, "nearest"):
		dc, err := locateNearestDC(ctx, realm)
		switch {
		case err != nil:
		case strings.TrimSuffix(dc.Name, ".") == "":
			err = errors.New("empty DC name")
		case !dc.Writable:
			// Never replicate from a read-only DC: it holds the passwords
			// of only some accounts, so the rest would read as "no
			// password" or fail.
			err = fmt.Errorf("%s is not a writable DC (RODC)", dc.Name)
		}
		if err != nil {
			return writeDC, fmt.Errorf("ad: locate nearest DC: %w; using %s", err, writeDC)
		}
		return strings.TrimSuffix(dc.Name, "."), nil
	case strings.EqualFold(replicate, "pdc"):
		h, err := lookupPDC(ctx, realm)
		if err != nil {
			return writeDC, fmt.Errorf("ad: PDC lookup: %w; using %s", err, writeDC)
		}
		return strings.TrimSuffix(h, "."), nil
	default:
		return strings.TrimSuffix(replicate, "."), nil
	}
}

// SameDC reports whether two DC host names name the same host. A short
// name matches the first label of a full name.
func SameDC(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSuffix(a, ".")), strings.ToLower(strings.TrimSuffix(b, "."))
	if a == b {
		return true
	}
	ha, _, _ := strings.Cut(a, ".")
	hb, _, _ := strings.Cut(b, ".")
	return (ha == b || hb == a) && ha == hb
}
