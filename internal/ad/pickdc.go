package ad

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Seams for tests.
var (
	lookupPDC = func(ctx context.Context, realm string) (string, error) {
		_, addrs, err := net.DefaultResolver.LookupSRV(ctx, "ldap", "tcp", "pdc._msdcs."+realm)
		if err != nil {
			return "", err
		}
		if len(addrs) == 0 {
			return "", errors.New("no PDC SRV record")
		}
		return strings.TrimSuffix(addrs[0].Target, "."), nil
	}
	// probeDC reads the anonymous rootDSE over LDAPS, the transport Open uses.
	probeDC = func(ctx context.Context, host string) error {
		h, addr := hostPort(host)
		d := &net.Dialer{Timeout: dialTimeout}
		conn, err := ldap.DialURL("ldaps://"+addr, ldap.DialWithDialer(d), ldap.DialWithTLSConfig(&tls.Config{ServerName: h, MinVersion: tls.VersionTLS12}))
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.SetTimeout(dialTimeout)
		res, err := conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
			"(objectClass=*)", []string{"defaultNamingContext"}, nil))
		if err != nil {
			return err
		}
		if len(res.Entries) != 1 {
			return errors.New("empty rootDSE")
		}
		return nil
	}
)

// PickDC returns the first domain controller that answers an LDAP rootDSE
// read: the PDC emulator (found through the _ldap._tcp.pdc._msdcs SRV record)
// when prefer is "pdc", then the fallbacks in order.
func PickDC(ctx context.Context, realm, prefer string, fallbacks []string) (string, error) {
	var cands []string
	var errs []string
	if strings.EqualFold(prefer, "pdc") {
		if h, err := lookupPDC(ctx, realm); err != nil {
			errs = append(errs, "pdc lookup: "+err.Error())
		} else {
			cands = append(cands, h)
		}
	}
	cands = append(cands, fallbacks...)
	for _, c := range cands {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		err := probeDC(ctx, c)
		if err == nil {
			return c, nil
		}
		errs = append(errs, c+": "+err.Error())
	}
	return "", fmt.Errorf("ad: no domain controller answered: %s", strings.Join(errs, "; "))
}
