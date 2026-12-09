package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/nosni"
)

// constrainedChain signs a root from rootTmpl and an intermediate from inter, both CAs.
func constrainedChain(t *testing.T, at time.Time, inter, rootTmpl x509.Certificate) (root, in *x509.Certificate, inKey *ecdsa.PrivateKey) {
	t.Helper()
	mk := func(tmpl *x509.Certificate, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, pathLen int, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.SerialNumber, tmpl.Subject = big.NewInt(int64(pathLen+1)), pkix.Name{CommonName: cn}
		tmpl.NotBefore, tmpl.NotAfter = at.Add(-time.Hour), at.Add(48*time.Hour)
		tmpl.KeyUsage, tmpl.BasicConstraintsValid, tmpl.IsCA = x509.KeyUsageCertSign, true, true
		tmpl.MaxPathLen, tmpl.MaxPathLenZero = pathLen, pathLen == 0
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, key
	}
	root, rootKey := mk(&rootTmpl, nil, nil, 1, "test root")
	in, inKey = mk(&inter, root, rootKey, 0, "test intermediate")
	return root, in, inKey
}

// TestPermitsMatchesGoVerify checks permits against crypto/x509 itself over a grid of constraints and names.
func TestPermitsMatchesGoVerify(t *testing.T) {
	at := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	cidr := func(s string) *net.IPNet {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	domains := [][]string{
		nil, {"svc", "cluster.local"}, {"operator.kubescape.svc", "operator.kubescape.svc.cluster.local"},
		{".svc"}, {"Operator.Kubescape.SVC"}, {"example.com"}, {".example.com"}, {"a-b.com", "b.com"},
	}
	names := []string{
		"svc", "api.default.svc", "API.Default.Svc", "api.default.svc.", "xsvc", "svc.example.com", "cluster.local",
		"kubernetes.default.svc.cluster.local", "operator.kubescape.svc", "x.operator.kubescape.svc", "operator.kubescape.svc.cluster.local",
		"example.com", "www.example.com", "wwwexample.com", "a-b.com", "x.a-b.com", "b.com", "x.b.com", "ab.com",
		"10.0.0.1", "2001:db8::1", nosni.Name(netip.MustParseAddrPort("10.0.0.1:443")), nosni.Name(netip.MustParseAddrPort("[2001:db8::1]:443")),
	}
	ipSets := [][]*net.IPNet{nil, {cidr("10.0.0.0/8")}, {cidr("2001:db8::/32")}}
	cases, refusals := 0, 0
	check := func(tmpl x509.Certificate, rootTmpl x509.Certificate, what string) {
		root, inter, interKey := constrainedChain(t, at, tmpl, rootTmpl)
		for _, name := range names {
			dns, ip := subject(name)
			leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: at.Add(-time.Minute), NotAfter: at.Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			if ip != nil {
				leafTmpl.IPAddresses = []net.IP{ip}
			} else {
				leafTmpl.DNSNames = []string{dns}
			}
			key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der, err := x509.CreateCertificate(rand.Reader, leafTmpl, inter, key.Public(), interKey)
			if err != nil {
				t.Fatal(err)
			}
			leaf, _ := x509.ParseCertificate(der)
			roots, inters := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(root)
			inters.AddCert(inter)
			_, verr := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, CurrentTime: at})
			var cie x509.CertificateInvalidError
			if verr != nil && (!errors.As(verr, &cie) || cie.Reason != x509.CANotAuthorizedForThisName) {
				t.Fatalf("%s, %q: unexpected verify error %v", what, name, verr)
			}
			got := permits(inter, name) && permits(root, name)
			if got != (verr == nil) {
				t.Errorf("%s, %q: permits %v, crypto/x509 %v", what, name, got, verr)
			}
			cases++
			if verr != nil {
				refusals++
			}
		}
	}
	for _, d := range domains {
		check(x509.Certificate{ExcludedDNSDomains: d}, x509.Certificate{}, "excluded")
		check(x509.Certificate{PermittedDNSDomains: d}, x509.Certificate{}, "permitted")
		check(x509.Certificate{}, x509.Certificate{ExcludedDNSDomains: d}, "root excluded")
	}
	for _, n := range ipSets {
		check(x509.Certificate{ExcludedIPRanges: n}, x509.Certificate{}, "excluded ip")
		check(x509.Certificate{PermittedIPRanges: n}, x509.Certificate{}, "permitted ip")
	}
	// Negative control: the grid has both outcomes, so agreement is not trivial.
	if refusals == 0 || refusals == cases {
		t.Fatalf("%d refusals of %d cases", refusals, cases)
	}
	t.Logf("%d cases, %d refused by crypto/x509", cases, refusals)
}

func TestLeafRefusesWhatTheIntermediateMayNotSign(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	a := NewAuthority(time.Hour, clk.now)
	if !a.Signable("api.default.svc") {
		t.Fatal("no intermediate yet should not refuse")
	}
	root, inter, key := constrainedChain(t, clk.t, x509.Certificate{ExcludedDNSDomains: []string{"svc"}}, x509.Certificate{})
	a.Replace(inter, key, root)
	for _, name := range []string{"api.default.svc", "API.default.SVC.", "svc"} {
		if a.Signable(name) {
			t.Errorf("%q signable", name)
		}
		if _, err := a.Leaf(name); !errors.Is(err, ErrNameConstrained) {
			t.Errorf("%q: err = %v", name, err)
		}
	}
	if len(a.Held()) != 0 {
		t.Fatalf("held %v", a.Held())
	}
	// Negative control: an allowed name mints and verifies.
	l, err := a.Leaf("svc.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, l, "svc.example.com", root, clk.t); err != nil {
		t.Fatal(err)
	}
	// A new intermediate without the exclusion re-derives the check.
	root2, inter2, key2 := constrainedChain(t, clk.t, x509.Certificate{ExcludedDNSDomains: []string{"operator.kubescape.svc"}}, x509.Certificate{})
	a.Replace(inter2, key2, root2)
	l, err = a.Leaf("api.default.svc")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, l, "api.default.svc", root2, clk.t); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Leaf("operator.kubescape.svc"); !errors.Is(err, ErrNameConstrained) {
		t.Fatalf("issuer name: %v", err)
	}
	// The root's constraints count too.
	root3, inter3, key3 := constrainedChain(t, clk.t, x509.Certificate{}, x509.Certificate{ExcludedDNSDomains: []string{"svc"}})
	a.Replace(inter3, key3, root3)
	if _, err := a.Leaf("api.default.svc"); !errors.Is(err, ErrNameConstrained) {
		t.Fatalf("root exclusion: %v", err)
	}
}

// TestIPLeavesPassOpenSSLUnderDNSConstraints checks that OpenSSL, which checks a hostname-like CN against DNS constraints, accepts IP leaves.
func TestIPLeavesPassOpenSSLUnderDNSConstraints(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	now := time.Now()
	dir := t.TempDir()
	write := func(name string, certs ...*x509.Certificate) string {
		var out []byte
		for _, c := range certs {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, out, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	verify := func(root, inter, leaf *x509.Certificate) error {
		out, err := exec.Command(bin, "verify", "-CAfile", write("root.pem", root), "-untrusted", write("inter.pem", inter), write("leaf.pem", leaf)).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, out)
		}
		return nil
	}
	for what, tmpl := range map[string]x509.Certificate{
		"permitted example.com": {PermittedDNSDomains: []string{"example.com"}},
		"excluded invalid":      {ExcludedDNSDomains: []string{"invalid"}},
	} {
		root, inter, key := constrainedChain(t, now, tmpl, x509.Certificate{})
		a := NewAuthority(time.Hour, nil)
		a.Replace(inter, key, root)
		names := []string{nosni.Name(netip.MustParseAddrPort("10.0.0.1:443")), nosni.Name(netip.MustParseAddrPort("[2001:db8::1]:443")), "10.0.0.2"}
		for _, name := range names {
			if !a.Signable(name) {
				t.Fatalf("%s: %q not signable", what, name)
			}
			l, err := a.Leaf(name)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := pem.Decode(l.CertPEM)
			leaf, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if err := verify(root, inter, leaf); err != nil {
				t.Errorf("%s, %q: openssl refused: %v", what, name, err)
			}
			if !nosni.IsName(name) {
				continue
			}
			// Negative control: the same no-SNI leaf with the name as its CN is refused by OpenSSL.
			withCN := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: name}, IPAddresses: leaf.IPAddresses,
				NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der, err := x509.CreateCertificate(rand.Reader, withCN, inter, k.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			bad, _ := x509.ParseCertificate(der)
			if err := verify(root, inter, bad); err == nil || !strings.Contains(err.Error(), "subtree violation") {
				t.Errorf("%s, %q: openssl on a forbidden CN: %v, want a subtree violation", what, name, err)
			}
		}
	}
}
