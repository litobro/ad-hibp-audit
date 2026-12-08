//go:build !windows

package ad

import (
	"errors"
	"os"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
)

// bind authenticates with Kerberos using the credential cache named by
// KRB5CCNAME and the configuration at KRB5_CONFIG (default /etc/krb5.conf).
// This is the Linux development path; no channel binding is sent.
func bind(conn *ldap.Conn, host, realm string) (func(), error) {
	cc := os.Getenv("KRB5CCNAME")
	cc = strings.TrimPrefix(cc, "FILE:")
	if cc == "" {
		return nil, errors.New("KRB5CCNAME is not set")
	}
	conf := os.Getenv("KRB5_CONFIG")
	if conf == "" {
		conf = "/etc/krb5.conf"
	}
	c, err := gssapi.NewClientFromCCache(cc, conf)
	if err != nil {
		return nil, err
	}
	if err := conn.GSSAPIBind(c, "ldap/"+host, ""); err != nil {
		c.Close()
		return nil, err
	}
	return func() { c.Close() }, nil
}
