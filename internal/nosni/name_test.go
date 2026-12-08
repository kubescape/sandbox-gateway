package nosni

import (
	"bufio"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The vectors modules/wire checks too: the filter and the node controller must make the same names.
const vectors = "../../modules/wire/testdata/nosni-names.txt"

func TestNamesMatchTheSharedVectors(t *testing.T) {
	f, err := os.Open(vectors)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			t.Fatalf("bad vector %q", line)
		}
		port, err := strconv.ParseUint(fields[1], 10, 16)
		if err != nil {
			t.Fatal(err)
		}
		dst := netip.AddrPortFrom(netip.MustParseAddr(fields[0]), uint16(port))
		if got := Name(dst); got != fields[2] {
			t.Errorf("Name(%v) = %q, want %q", dst, got, fields[2])
		}
		back, ok := Parse(fields[2])
		if !ok || back != netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port()) {
			t.Errorf("Parse(%q) = %v, %v", fields[2], back, ok)
		}
		if !IsName(fields[2]) {
			t.Errorf("IsName(%q) = false", fields[2])
		}
		n++
	}
	if n < 6 {
		t.Fatalf("only %d vectors", n)
	}
}

func TestParseTakesOnlyTheCanonicalSpelling(t *testing.T) {
	for _, name := range []string{
		"",
		"nosni.invalid",
		"ip-1-2-3-4.nosni.invalid",                    // no port
		"ip-1-2-3-4-p.nosni.invalid",                  // empty port
		"ip-1-2-3-4-p0443.nosni.invalid",              // leading zero
		"ip-1-2-3-4-p65536.nosni.invalid",             // port out of range
		"ip-01-2-3-4-p443.nosni.invalid",              // leading zero in an octet
		"ip-1-2-3-p443.nosni.invalid",                 // three octets
		"IP-1-2-3-4-P443.NOSNI.INVALID",               // upper case
		"ip-1-2-3-4-p443.nosni.invalid.",              // trailing dot
		"ip6-2001-db8-0-0-0-0-0-1-p443.nosni.invalid", // not RFC 5952
		"ip6-1-2-3-4-p443.nosni.invalid",              // not an IPv6 address
		"ip-2001-db8--1-p443.nosni.invalid",           // IPv6 in the IPv4 form
		"ip6-192.0.2.1-p443.nosni.invalid",            // dots
		"x-1-2-3-4-p443.nosni.invalid",
		"ip-1-2-3-4-p443.refused.invalid",
		"ip-1-2-3-4-p443",
	} {
		if dst, ok := Parse(name); ok {
			t.Errorf("Parse(%q) = %v, want refused", name, dst)
		}
	}
}

func TestIsNameMatchesTheNamespaceInAnyCase(t *testing.T) {
	for name, want := range map[string]bool{
		"ip-1-2-3-4-p443.nosni.invalid":  true,
		"X.NoSNI.Invalid":                true,
		"nosni.invalid":                  true,
		"ip-1-2-3-4-p443.nosni.invalid.": true,
		"X.NOSNI.INVALID.":               true,
		"nosni.invalid.":                 true,
		"no-sni.refused.invalid":         false,
		"xnosni.invalid":                 false,
		"nosni.invalid.example.com":      false,
		"":                               false,
	} {
		if got := IsName(name); got != want {
			t.Errorf("IsName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestUsable(t *testing.T) {
	for s, want := range map[string]bool{
		"172.30.0.30:443":       true,
		"10.0.0.1:1":            true,
		"[2001:db8::1]:443":     true,
		"[::ffff:10.0.0.1]:443": true,
		"0.0.0.0:443":           false,
		"[::]:443":              false,
		"224.0.0.1:443":         false,
		"[ff02::1]:443":         false,
		"255.255.255.255:443":   false,
		"10.0.0.1:0":            false,
		"[fe80::1%eth0]:443":    false,
	} {
		if got := Usable(netip.MustParseAddrPort(s)); got != want {
			t.Errorf("Usable(%s) = %v, want %v", s, got, want)
		}
	}
	if Usable(netip.AddrPort{}) {
		t.Error("the zero AddrPort is usable")
	}
}

func TestParseRequest(t *testing.T) {
	good := map[string]string{
		`{"destination":"172.30.0.30:443"}`:      "172.30.0.30:443",
		`{"destination":"[2001:db8::7]:8443"}`:   "[2001:db8::7]:8443",
		` {"destination":"10.0.0.1:80"} ` + "\n": "10.0.0.1:80",
	}
	for body, want := range good {
		req, err := ParseRequest([]byte(body))
		if err != nil || req.Destination.String() != want || req.Source.IsValid() || req.Timeout != 0 {
			t.Errorf("ParseRequest(%s) = %+v, %v; want %s", body, req, err, want)
		}
	}
	req, err := ParseRequest([]byte(`{"destination":"10.0.0.1:443","source":"::ffff:172.30.0.21","timeout_ms":500}`))
	if err != nil || req.Source != netip.MustParseAddr("172.30.0.21") || req.Timeout != 500*time.Millisecond {
		t.Errorf("with source and timeout: %+v, %v", req, err)
	}
	for _, body := range []string{
		``, `{}`, `null`, `[]`, `{"destination":""}`,
		`{"destination":"172.30.0.30"}`,
		`{"destination":"example.com:443"}`,
		`{"destination":"0.0.0.0:443"}`,
		`{"destination":"10.0.0.1:443","extra":1}`,
		`{"destination":"10.0.0.1:443"}{"destination":"10.0.0.2:443"}`,
		`{"destination":"10.0.0.1:443"} x`,
		`{"destination":"10.0.0.1:443"}}`,
		`{"destination":"10.0.0.1:443"}]`,
		`{"destination":10}`,
		`{"destination":"10.0.0.1:443","source":"pod-a"}`,
		`{"destination":"10.0.0.1:443","source":"fe80::1%eth0"}`,
		`{"destination":"10.0.0.1:443","timeout_ms":-1}`,
		`{"destination":"10.0.0.1:443","timeout_ms":60001}`,
	} {
		if dst, err := ParseRequest([]byte(body)); err == nil {
			t.Errorf("ParseRequest(%s) = %v, want an error", body, dst)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"ip-172-30-0-30-p443.nosni.invalid", "ip6-2001-db8--1-p443.nosni.invalid", "ip6---2-p1.nosni.invalid", "x.nosni.invalid"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		dst, ok := Parse(name)
		if !ok {
			return
		}
		if Name(dst) != name || !IsName(name) {
			t.Fatalf("Parse(%q) = %v, which names %q", name, dst, Name(dst))
		}
		if dst.Addr().Is4In6() || dst.Addr().Zone() != "" {
			t.Fatalf("Parse(%q) = %v: not canonical", name, dst)
		}
	})
}

func FuzzName(f *testing.F) {
	f.Add([]byte{172, 30, 0, 30}, uint16(443))
	f.Add([]byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, uint16(443))
	f.Fuzz(func(t *testing.T, b []byte, port uint16) {
		a, ok := netip.AddrFromSlice(b)
		if !ok {
			return
		}
		dst := netip.AddrPortFrom(a, port)
		name := Name(dst)
		back, ok := Parse(name)
		if !ok || back != netip.AddrPortFrom(a.Unmap(), port) {
			t.Fatalf("Name(%v) = %q, which parses to %v, %v", dst, name, back, ok)
		}
		if len(name) > 253 {
			t.Fatalf("Name(%v) = %q: too long", dst, name)
		}
		for _, label := range strings.Split(name, ".") {
			if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") ||
				strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
				t.Fatalf("Name(%v) = %q: label %q", dst, name, label)
			}
		}
	})
}

func FuzzParseRequest(f *testing.F) {
	f.Add([]byte(`{"destination":"172.30.0.30:443"}`))
	f.Add([]byte(`{"destination":"[2001:db8::1]:443"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		req, err := ParseRequest(body)
		if err != nil {
			return
		}
		if !Usable(req.Destination) || req.Timeout < 0 || req.Source.Is4In6() {
			t.Fatalf("ParseRequest(%q) = %+v", body, req)
		}
	})
}
