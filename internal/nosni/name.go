// Package nosni gives a TLS connection with no SNI a chain of its own.
//
// Envoy's on-demand certificate picks a leaf by SNI, so a ClientHello with
// none has nothing to pick by. The module's sniff listener filter names such a
// connection after its original destination, in a namespace no SNI can reach
// (Name), and asks the node controller for a chain matching that name
// (POST /v1/nosni-chains). The node controller adds the chain over LDS, waits
// for Envoy to accept it, and answers; the held connection then matches the new
// chain, whose leaf carries an IP SAN for the destination.
//
// Chains holds those chains: a cap, the node's mint rate limit for new ones,
// coalesced pushes (each push re-sends the whole listener), and idle release.
package nosni

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Suffix ends every made-up name. The SNI path never mints a name under .invalid.
const Suffix = ".nosni.invalid"

// Name is the made-up server name of a destination: ip-a-b-c-d-pPORT.nosni.invalid,
// or ip6-<RFC 5952 address, ':' as '-'>-pPORT.nosni.invalid. modules/wire makes the same names.
func Name(dst netip.AddrPort) string {
	a := dst.Addr().Unmap().WithZone("")
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("ip-%d-%d-%d-%d-p%d%s", b[0], b[1], b[2], b[3], dst.Port(), Suffix)
	}
	return "ip6-" + strings.ReplaceAll(a.String(), ":", "-") + "-p" + strconv.Itoa(int(dst.Port())) + Suffix
}

// IsName reports whether a server name is in the made-up namespace, in any case.
func IsName(name string) bool {
	n := strings.ToLower(name)
	return n == Suffix[1:] || strings.HasSuffix(n, Suffix)
}

// Parse returns the destination of a made-up name. Only the exact spelling Name gives is taken.
func Parse(name string) (netip.AddrPort, bool) {
	rest, ok := strings.CutSuffix(name, Suffix)
	if !ok {
		return netip.AddrPort{}, false
	}
	i := strings.LastIndex(rest, "-p")
	if i < 0 {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(rest[i+2:], 10, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	var text string
	switch {
	case strings.HasPrefix(rest[:i], "ip-"):
		text = strings.ReplaceAll(rest[3:i], "-", ".")
	case strings.HasPrefix(rest[:i], "ip6-"):
		text = strings.ReplaceAll(rest[4:i], "-", ":")
	default:
		return netip.AddrPort{}, false
	}
	a, err := netip.ParseAddr(text)
	if err != nil {
		return netip.AddrPort{}, false
	}
	dst := netip.AddrPortFrom(a, uint16(port))
	if Name(dst) != name {
		return netip.AddrPort{}, false
	}
	return dst, true
}

// Usable reports whether a chain can be made for dst: a unicast address with a port.
func Usable(dst netip.AddrPort) bool {
	a := dst.Addr()
	return a.IsValid() && a.Zone() == "" && dst.Port() != 0 && !a.Unmap().IsUnspecified() &&
		!a.IsMulticast() && a.Unmap() != broadcast
}

var broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})
