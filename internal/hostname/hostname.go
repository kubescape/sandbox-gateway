// Package hostname holds the IP-literal rule every host comparison shares.
package hostname

import (
	"net/netip"
	"strings"
)

// CanonicalIP returns an IP literal, bracketed or not, in canonical form, IPv4-mapped as IPv4; ok is false for anything else.
func CanonicalIP(h string) (ip string, ok bool) {
	a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(h), "[]"))
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}
