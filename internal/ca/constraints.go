package ca

import (
	"crypto/x509"
	"errors"
	"net"
	"strings"

	"github.com/kubescape/sandbox-gateway/internal/nosni"
)

// ErrNameConstrained is returned for a name the intermediate's or root's name constraints forbid.
var ErrNameConstrained = errors.New("ca: the intermediate's name constraints forbid this name")

// subject returns the SAN a leaf for name carries: an IP for an IP literal or a no-SNI name, else the DNS name.
func subject(name string) (dns string, ip net.IP) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if ip := net.ParseIP(name); ip != nil {
		return "", ip
	}
	if dst, ok := nosni.Parse(name); ok {
		return "", dst.Addr().AsSlice()
	}
	return name, nil
}

// permits reports whether a leaf for name passes c's name constraints, as crypto/x509 checks them.
func permits(c *x509.Certificate, name string) bool {
	dns, ip := subject(name)
	if ip != nil {
		if v4 := ip.To4(); v4 != nil {
			ip = v4 // the SAN is encoded in 4 bytes
		}
		return !anyNet(c.ExcludedIPRanges, ip) && (len(c.PermittedIPRanges) == 0 || anyNet(c.PermittedIPRanges, ip))
	}
	return !anyDomain(c.ExcludedDNSDomains, dns) && (len(c.PermittedDNSDomains) == 0 || anyDomain(c.PermittedDNSDomains, dns))
}

func anyNet(nets []*net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if len(n.IP) == len(ip) && n.Contains(ip) {
			return true
		}
	}
	return false
}

func anyDomain(constraints []string, name string) bool {
	for _, c := range constraints {
		if domainMatch(name, c) {
			return true
		}
	}
	return false
}

// domainMatch reports whether constraint covers name: empty covers all, ".d" only names under d, "d" d and names under it.
func domainMatch(name, constraint string) bool {
	c := strings.ToLower(constraint)
	switch {
	case c == "":
		return true
	case c[0] == '.':
		return strings.HasSuffix(name, c)
	default:
		return name == c || strings.HasSuffix(name, "."+c)
	}
}
