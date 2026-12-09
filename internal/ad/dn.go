package ad

import (
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// CanonicalDN returns dn in one spelling for comparison: attribute types
// and values lower-cased, spaces around separators dropped, and every
// escape (\, or \2C) decoded and written back one way. A DN that does not
// parse comes back lower-cased.
func CanonicalDN(dn string) string {
	p, err := ldap.ParseDN(dn)
	if err != nil {
		return strings.ToLower(dn)
	}
	rdns := make([]string, 0, len(p.RDNs))
	for _, r := range p.RDNs {
		parts := make([]string, 0, len(r.Attributes))
		for _, a := range r.Attributes {
			parts = append(parts, strings.ToLower(a.Type)+"="+escapeDNValue(strings.ToLower(a.Value)))
		}
		rdns = append(rdns, strings.Join(parts, "+"))
	}
	return strings.Join(rdns, ",")
}

func escapeDNValue(v string) string {
	var b strings.Builder
	for i, c := range v {
		switch {
		case strings.ContainsRune(`,+"\<>;=`, c),
			i == 0 && (c == ' ' || c == '#'),
			i == len(v)-1 && c == ' ':
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}
