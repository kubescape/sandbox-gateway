package hostname

import "testing"

func TestCanonicalIP(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1": "10.0.0.1", "::ffff:10.0.0.1": "10.0.0.1", "[::ffff:10.0.0.1]": "10.0.0.1",
		"[2001:DB8:0::1]": "2001:db8::1", " 2001:db8::1 ": "2001:db8::1",
	} {
		if got, ok := CanonicalIP(in); !ok || got != want {
			t.Errorf("CanonicalIP(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "example.com", "[example.com]", "fe80::1%eth0", "10.0.0.1:80", "[2001:db8::1]:443"} {
		if got, ok := CanonicalIP(in); ok {
			t.Errorf("CanonicalIP(%q) = %q, want not an IP", in, got)
		}
	}
}
