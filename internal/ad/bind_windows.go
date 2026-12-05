//go:build windows

package ad

import (
	"errors"

	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
)

// bind authenticates as the current logon (service identity) via SSPI. When
// the connection is TLS it sends LDAP channel binding so domain controllers
// that require it accept the bind.
func bind(conn *ldap.Conn, host, _ string) (func(), error) {
	var (
		c   *gssapi.SSPIClient
		err error
	)
	if st, ok := conn.TLSConnectionState(); ok && len(st.PeerCertificates) > 0 {
		c, err = gssapi.NewSSPIClientWithChannelBinding(st.PeerCertificates[0])
	} else {
		c, err = gssapi.NewSSPIClient()
	}
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("sspi: no client")
	}
	if err := conn.GSSAPIBind(c, "ldap/"+host, ""); err != nil {
		c.Close()
		return nil, err
	}
	return func() { c.Close() }, nil
}
