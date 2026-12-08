package ca

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newIssuer(t *testing.T, leafTTL, interTTL time.Duration, clk *fakeClock) (*Authority, *SelfSigned) {
	t.Helper()
	a := NewAuthority(leafTTL, clk.now)
	s, err := NewSelfSigned(a, nil, nil, interTTL)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Issue(); err != nil {
		t.Fatal(err)
	}
	return a, s
}

// verify checks leaf for name the way a client that trusts only root would.
func verify(t *testing.T, leaf Leaf, name string, root *x509.Certificate, at time.Time) error {
	t.Helper()
	var certs []*x509.Certificate
	rest := leaf.CertPEM
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
	}
	if len(certs) != 2 {
		t.Fatalf("chain has %d certificates, want the leaf and the intermediate", len(certs))
	}
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inters.AddCert(certs[1])
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: inters, CurrentTime: at})
	return err
}

func TestNoIntermediateNoLeaf(t *testing.T) {
	a := NewAuthority(time.Hour, nil)
	if _, err := a.Leaf("api.anthropic.com"); !errors.Is(err, ErrNoIntermediate) {
		t.Fatalf("err = %v", err)
	}
	if s := a.State(); s.CanDecrypt || !s.ValidUntil.IsZero() || s.RootFingerprint != "" {
		t.Fatalf("state = %+v", s)
	}
}

func TestLeafVerifiesThroughTheNodeIntermediate(t *testing.T) {
	clk := &fakeClock{t: time.Now()}
	a, issuer := newIssuer(t, time.Hour, 24*time.Hour, clk)
	leaf, err := a.Leaf("API.Anthropic.com.")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, leaf, "api.anthropic.com", issuer.Root(), clk.t); err != nil {
		t.Fatalf("a client trusting only the root must accept the leaf: %v", err)
	}
	if err := verify(t, leaf, "api.openai.com", issuer.Root(), clk.t); err == nil {
		t.Fatal("the leaf is for one name only")
	}
	// Another node's root does not accept it.
	_, other := newIssuer(t, time.Hour, 24*time.Hour, clk)
	if err := verify(t, leaf, "api.anthropic.com", other.Root(), clk.t); err == nil {
		t.Fatal("a leaf must not verify against another root")
	}
	if got := leaf.NotAfter.Sub(clk.t); got != time.Hour {
		t.Fatalf("leaf lives %v, want 1h", got)
	}
}

func TestLeafIsRenewedAtHalfLife(t *testing.T) {
	clk := &fakeClock{t: time.Now()}
	a, _ := newIssuer(t, time.Hour, 24*time.Hour, clk)
	first, _ := a.Leaf("api.anthropic.com")
	clk.t = clk.t.Add(29 * time.Minute)
	if again, _ := a.Leaf("api.anthropic.com"); again.Serial != first.Serial {
		t.Fatal("before half its life the same leaf is served")
	}
	clk.t = clk.t.Add(2 * time.Minute)
	renewed, _ := a.Leaf("api.anthropic.com")
	if renewed.Serial == first.Serial || !renewed.NotAfter.After(first.NotAfter) {
		t.Fatal("past half its life the leaf is re-minted")
	}
}

func TestValidUntilMovesWithRenewals(t *testing.T) {
	clk := &fakeClock{t: time.Now()}
	a, _ := newIssuer(t, time.Hour, 24*time.Hour, clk)
	start := clk.t
	if s := a.State(); !s.ValidUntil.After(start.Add(23*time.Hour)) || !s.CanDecrypt {
		t.Fatalf("with no leaf the intermediate decides: %+v", s)
	}
	_, _ = a.Leaf("api.anthropic.com")
	clk.t = start.Add(10 * time.Minute)
	_, _ = a.Leaf("api.openai.com")
	if got := a.State().ValidUntil; !got.Equal(start.Add(time.Hour)) {
		t.Fatalf("valid until %v, want the older leaf's expiry %v", got, start.Add(time.Hour))
	}
	// Renewing the older leaf moves the time to the next earliest one.
	clk.t = start.Add(35 * time.Minute)
	_, _ = a.Leaf("api.anthropic.com")
	if got := a.State().ValidUntil; !got.Equal(start.Add(70 * time.Minute)) {
		t.Fatalf("valid until %v, want %v", got, start.Add(70*time.Minute))
	}
	a.Forget("api.openai.com")
	if got := a.State().ValidUntil; !got.Equal(start.Add(95 * time.Minute)) {
		t.Fatalf("after forgetting a name: %v", got)
	}
}

func TestReplacedIntermediateRemintsEverything(t *testing.T) {
	clk := &fakeClock{t: time.Now()}
	a, issuer := newIssuer(t, time.Hour, 24*time.Hour, clk)
	before, _ := a.Leaf("api.anthropic.com")
	fp := a.State().RootFingerprint
	replaced := a.Replaced()

	// Same root, new intermediate: every leaf changes, the fingerprint does not.
	if err := issuer.Issue(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-replaced:
	default:
		t.Fatal("Replaced must fire")
	}
	if len(a.Held()) != 0 {
		t.Fatal("a new intermediate drops every leaf")
	}
	after, _ := a.Leaf("api.anthropic.com")
	if after.Serial == before.Serial {
		t.Fatal("the leaf must be re-minted")
	}
	if err := verify(t, after, "api.anthropic.com", issuer.Root(), clk.t); err != nil {
		t.Fatal(err)
	}
	if a.State().RootFingerprint != fp {
		t.Fatal("the root did not change")
	}

	// A new root: the fingerprint changes with it.
	other, err := NewSelfSigned(a, nil, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Issue(); err != nil {
		t.Fatal(err)
	}
	if got := a.State().RootFingerprint; got == fp || got != Fingerprint(other.Root()) {
		t.Fatalf("fingerprint = %s", got)
	}
	moved, _ := a.Leaf("api.anthropic.com")
	if verify(t, moved, "api.anthropic.com", issuer.Root(), clk.t) == nil {
		t.Fatal("a leaf under the new root must not verify against the old one")
	}
}

func TestCanDecryptTurnsFalseWhenTheIntermediateIsNotRenewed(t *testing.T) {
	clk := &fakeClock{t: time.Now()}
	a, issuer := newIssuer(t, time.Hour, 24*time.Hour, clk)
	clk.t = clk.t.Add(22*time.Hour + 30*time.Minute)
	if !a.State().CanDecrypt {
		t.Fatal("more than one leaf lifetime left")
	}
	clk.t = clk.t.Add(time.Hour)
	if a.State().CanDecrypt {
		t.Fatal("under one leaf lifetime left and no renewal: cannot decrypt")
	}
	// A leaf minted now ends with the intermediate, not an hour out.
	leaf, _ := a.Leaf("api.anthropic.com")
	if leaf.NotAfter.After(clk.t.Add(31 * time.Minute)) {
		t.Fatalf("leaf outlives its intermediate: %v", leaf.NotAfter.Sub(clk.t))
	}
	if err := issuer.Issue(); err != nil {
		t.Fatal(err)
	}
	if !a.State().CanDecrypt {
		t.Fatal("a renewal restores it")
	}
}

func TestNoLeafFromAnExpiredIntermediate(t *testing.T) {
	clk := &fakeClock{t: time.Now()}
	a, s := newIssuer(t, time.Hour, 2*time.Hour, clk)
	if _, err := a.Leaf("cached.example.com"); err != nil {
		t.Fatal(err)
	}
	inter := a.inter.NotAfter
	// Negative control: a second before expiry both names still get a leaf.
	clk.t = inter.Add(-time.Second)
	for _, n := range []string{"cached.example.com", "new.example.com"} {
		if _, err := a.Leaf(n); err != nil {
			t.Fatalf("%s before expiry: %v", n, err)
		}
	}
	for _, at := range []time.Time{inter, inter.Add(time.Hour)} {
		clk.t = at
		for _, n := range []string{"cached.example.com", "new.example.com", "other.example.com"} {
			if l, err := a.Leaf(n); !errors.Is(err, ErrIntermediateExpired) || l.CertPEM != nil {
				t.Fatalf("%s at %s past expiry: err = %v", n, at.Sub(inter), err)
			}
		}
	}
	// A new intermediate mints again.
	if err := s.Issue(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Leaf("cached.example.com"); err != nil {
		t.Fatalf("after a new intermediate: %v", err)
	}
}

func TestALeafCappedAtTheIntermediatesExpiryIsNotReminted(t *testing.T) {
	clk := &fakeClock{t: time.Now()}
	a, _ := newIssuer(t, time.Hour, 2*time.Hour, clk)
	end := a.inter.NotAfter
	// Negative control: an uncapped leaf past half its life is minted again.
	first, _ := a.Leaf("a.example.com")
	clk.t = clk.t.Add(31 * time.Minute)
	second, _ := a.Leaf("a.example.com")
	if second.Serial == first.Serial {
		t.Fatal("an uncapped leaf past half its life was not renewed")
	}
	clk.t = end.Add(-20 * time.Minute)
	capped, err := a.Leaf("a.example.com")
	if err != nil || !capped.NotAfter.Equal(end) {
		t.Fatalf("leaf %v, err %v; want one capped at %s", capped.NotAfter, err, end)
	}
	clk.t = end.Add(-time.Minute)
	if again, _ := a.Leaf("a.example.com"); again.Serial != capped.Serial {
		t.Fatal("a leaf capped at the intermediate's expiry was minted again")
	}
}

func TestANoSNINameGetsItsDestinationsIPSAN(t *testing.T) {
	a := NewAuthority(time.Hour, nil)
	issuer, err := NewSelfSigned(a, nil, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := issuer.Issue(); err != nil {
		t.Fatal(err)
	}
	for name, ip := range map[string]string{
		"ip-172-30-0-30-p443.nosni.invalid":  "172.30.0.30",
		"ip6-2001-db8--1-p443.nosni.invalid": "2001:db8::1",
	} {
		l, err := a.Leaf(name)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode(l.CertPEM)
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if len(c.IPAddresses) != 1 || c.IPAddresses[0].String() != ip || len(c.DNSNames) != 0 || c.Subject.CommonName != name {
			t.Fatalf("%s: IP SANs %v, DNS SANs %v, CN %q", name, c.IPAddresses, c.DNSNames, c.Subject.CommonName)
		}
	}
	// Negative control: a name in the namespace that is not a made-up one gets a DNS SAN, as any name would.
	l, err := a.Leaf("x.nosni.invalid")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(l.CertPEM)
	c, _ := x509.ParseCertificate(b.Bytes)
	if len(c.IPAddresses) != 0 || len(c.DNSNames) != 1 {
		t.Fatalf("x.nosni.invalid: IP SANs %v, DNS SANs %v", c.IPAddresses, c.DNSNames)
	}
}
