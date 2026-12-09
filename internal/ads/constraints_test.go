package ads

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/ca"
)

// The operator's intermediate exclusions: before, all in-cluster names; after, only the issuer's own service.
var (
	oldExclusion = []string{"svc", "cluster.local"}
	newExclusion = []string{"operator.kubescape.svc", "operator.kubescape.svc.cluster.local"}
	issuerNames  = []string{"operator.kubescape.svc", "operator.kubescape.svc.cluster.local", "Operator.Kubescape.SVC", "x.operator.kubescape.svc"}
)

// operatorCA stands in for the operator: a root that issues node intermediates with name constraints.
type operatorCA struct {
	t       *testing.T
	clk     *clock
	root    *x509.Certificate
	rootKey crypto.Signer
	inter   *x509.Certificate
	interK  crypto.Signer
	a       *ca.Authority
}

func newOperatorCA(t *testing.T, clk *clock) *operatorCA {
	t.Helper()
	o := &operatorCA{t: t, clk: clk, a: ca.NewAuthority(time.Hour, clk.now)}
	o.root, o.rootKey = o.cert(&x509.Certificate{Subject: pkix.Name{CommonName: "test root"}, MaxPathLen: 1}, nil, nil)
	return o
}

func (o *operatorCA) cert(tmpl, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
	o.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		o.t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore, tmpl.NotAfter = o.clk.now().Add(-time.Hour), o.clk.now().Add(48*time.Hour)
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	if tmpl.ExtKeyUsage == nil {
		tmpl.KeyUsage, tmpl.BasicConstraintsValid, tmpl.IsCA = x509.KeyUsageCertSign, true, true
		tmpl.MaxPathLenZero = tmpl.MaxPathLen == 0
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	if err != nil {
		o.t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		o.t.Fatal(err)
	}
	return c, key
}

// issue installs a new intermediate with the given constraints.
func (o *operatorCA) issue(excluded, permitted []string) {
	o.t.Helper()
	o.inter, o.interK = o.cert(&x509.Certificate{Subject: pkix.Name{CommonName: "node intermediate"},
		ExcludedDNSDomains: excluded, PermittedDNSDomains: permitted}, o.root, o.rootKey)
	o.a.Replace(o.inter, o.interK, o.root)
}

// verify checks a served chain for name the way a client trusting only the root does.
func (o *operatorCA) verify(l ca.Leaf, name string) error {
	o.t.Helper()
	var certs []*x509.Certificate
	for rest := l.CertPEM; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			o.t.Fatal(err)
		}
		certs = append(certs, c)
	}
	if len(certs) != 2 {
		o.t.Fatalf("chain has %d certificates", len(certs))
	}
	return verifyChain(certs[0], certs[1], o.root, name, o.clk.now())
}

func verifyChain(leaf, inter, root *x509.Certificate, name string, at time.Time) error {
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inters.AddCert(inter)
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: inters, CurrentTime: at})
	return err
}

// forge signs a leaf for name with the intermediate, skipping the authority's check.
func (o *operatorCA) forge(name string) *x509.Certificate {
	o.t.Helper()
	c, _ := o.cert(&x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, o.inter, o.interK)
	return c
}

func newConstrainedMinter(t *testing.T, excluded, permitted []string) (*Minter, *operatorCA) {
	t.Helper()
	clk := newClock()
	o := newOperatorCA(t, clk)
	o.issue(excluded, permitted)
	return NewMinter(o.a, MinterConfig{Rate: -1, IdleJitter: -1, Now: clk.now, Sleep: clk.sleep}), o
}

func TestAnOldOperatorIntermediateRefusesInClusterNames(t *testing.T) {
	m, o := newConstrainedMinter(t, oldExclusion, nil)
	refused := []string{"svc", "api.default.svc", "X.Default.SVC", "cluster.local", "kubernetes.default.svc.cluster.local", "operator.kubescape.svc"}
	for _, name := range refused {
		if _, err := m.Get(context.Background(), name); !errors.Is(err, ca.ErrNameConstrained) {
			t.Errorf("%q: err = %v, want a refusal by the name constraints", name, err)
		}
	}
	// Negative control: look-alikes and short names mint and verify.
	for _, name := range []string{"svc.example.com", "mysvc", "api.notsvc", "my-svc.ns", "xcluster.local", "cluster.local.example.com"} {
		l, err := m.Get(context.Background(), name)
		if err != nil {
			t.Errorf("%q: %v", name, err)
			continue
		}
		if err := o.verify(l, name); err != nil {
			t.Errorf("%q does not verify: %v", name, err)
		}
	}
	if c := m.Counts(); c.RefusedInCluster != int64(len(refused)) || c.RefusedName != 0 || c.Cached != 6 {
		t.Fatalf("counts = %+v", c)
	}
	if len(o.a.Held()) != 6 {
		t.Fatalf("held %v", o.a.Held())
	}
}

func TestANarrowedIntermediateMintsInClusterNamesButNotTheIssuers(t *testing.T) {
	m, o := newConstrainedMinter(t, newExclusion, nil)
	for _, name := range []string{"api.default.svc", "kubernetes.default.svc.cluster.local", "svc", "cluster.local", "kubescape.svc", "other.kubescape.svc"} {
		l, err := m.Get(context.Background(), name)
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if err := o.verify(l, name); err != nil {
			t.Fatalf("%q does not verify through the intermediate: %v", name, err)
		}
	}
	for _, name := range issuerNames {
		if _, err := m.Get(context.Background(), name); !errors.Is(err, ca.ErrNameConstrained) {
			t.Errorf("%q: err = %v, want a refusal", name, err)
		}
		// The refusal is what clients would enforce: a leaf forged past it fails verification.
		lc := strings.ToLower(name)
		if err := verifyChain(o.forge(lc), o.inter, o.root, lc, o.clk.now()); err == nil {
			t.Errorf("a forged leaf for %q verified", name)
		}
	}
	// Negative control: a forged leaf for an allowed name verifies.
	if err := verifyChain(o.forge("api.default.svc"), o.inter, o.root, "api.default.svc", o.clk.now()); err != nil {
		t.Fatal(err)
	}
	if c := m.Counts(); c.RefusedInCluster != int64(len(issuerNames)) || c.Minted != 6 {
		t.Fatalf("counts = %+v", c)
	}
}

func TestPermittedDomainsBoundWhatIsMinted(t *testing.T) {
	m, o := newConstrainedMinter(t, []string{"secret.example.com"}, []string{"example.com", ".svc"})
	for _, name := range []string{"example.com", "api.example.com", "api.default.svc"} {
		l, err := m.Get(context.Background(), name)
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if err := o.verify(l, name); err != nil {
			t.Fatalf("%q: %v", name, err)
		}
	}
	for _, name := range []string{"example.org", "notexample.com", "svc", "secret.example.com", "a.secret.example.com"} {
		if _, err := m.Get(context.Background(), name); !errors.Is(err, ca.ErrNameConstrained) {
			t.Errorf("%q: err = %v, want a refusal", name, err)
		}
	}
}

func TestMalformedNamesGetTheGenericRefusalUnderConstraints(t *testing.T) {
	m, _ := newConstrainedMinter(t, oldExclusion, nil)
	malformed := []string{".svc", "has space.svc", "a..b.cluster.local", "-x.ns.svc", "x/y.cluster.local", strings.Repeat("a.", 125) + "x.svc", "x.refused.invalid"}
	for _, name := range malformed {
		if _, err := m.Get(context.Background(), name); !errors.Is(err, ErrRefusedName) {
			t.Errorf("%q: err = %v, want the generic refusal", name, err)
		}
	}
	// Negative control: a well-formed in-cluster name gets the constraint refusal.
	if _, err := m.Get(context.Background(), "ok.ns.svc"); !errors.Is(err, ca.ErrNameConstrained) {
		t.Fatalf("ok.ns.svc: err = %v", err)
	}
	if c := m.Counts(); c.RefusedName != int64(len(malformed)) || c.RefusedInCluster != 1 {
		t.Fatalf("counts = %+v", c)
	}
}

func TestAnUnconstrainedIntermediateMintsInvalidNamesNever(t *testing.T) {
	m, _ := newConstrainedMinter(t, nil, nil)
	for _, name := range []string{DefaultName, "x.invalid", "invalid", "ip-10-0-0-1-p443.nosni.invalid"} {
		if _, err := m.Get(context.Background(), name); !errors.Is(err, ErrRefusedName) {
			t.Errorf("%q: err = %v, want a refusal", name, err)
		}
	}
	if _, err := m.Get(context.Background(), "api.default.svc"); err != nil {
		t.Fatal(err)
	}
}

func TestRotationReDerivesTheConstraints(t *testing.T) {
	m, o := newConstrainedMinter(t, oldExclusion, nil)
	ctx := context.Background()
	if _, err := m.Get(ctx, "api.default.svc"); !errors.Is(err, ca.ErrNameConstrained) {
		t.Fatalf("old intermediate: err = %v", err)
	}
	o.issue(newExclusion, nil)
	l, err := m.Get(ctx, "api.default.svc")
	if err != nil {
		t.Fatalf("after narrowing: %v", err)
	}
	if err := o.verify(l, "api.default.svc"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(ctx, "operator.kubescape.svc"); !errors.Is(err, ca.ErrNameConstrained) {
		t.Fatalf("issuer name after narrowing: %v", err)
	}
	// Back to a wide exclusion: the cached name is refused at renewal and released.
	o.issue(oldExclusion, nil)
	if _, ok, err := m.Current("api.default.svc"); !ok || !errors.Is(err, ca.ErrNameConstrained) {
		t.Fatalf("Current after widening: ok %v, err %v", ok, err)
	}
	if len(m.Names()) != 0 || len(o.a.Held()) != 0 {
		t.Fatalf("names %v, held %v", m.Names(), o.a.Held())
	}
	if _, err := m.Get(ctx, "api.default.svc"); !errors.Is(err, ca.ErrNameConstrained) {
		t.Fatalf("Get after widening: %v", err)
	}
	if c := m.Counts(); c.RefusedInCluster != 4 || c.Released != 0 {
		t.Fatalf("counts = %+v", c)
	}
}

func TestANarrowerIntermediateRefusesHeldNamesToEnvoy(t *testing.T) {
	clk := newClock()
	o := newOperatorCA(t, clk)
	o.issue(newExclusion, nil)
	r := newRigOn(t, MinterConfig{IdleAfter: -1}, clk, o.a, nil)
	e := r.connect(t)
	e.ask("api.default.svc", "a.example.com")
	if got := e.answers(time.Second, "api.default.svc", "a.example.com"); got["api.default.svc"].leaf == nil || got["a.example.com"].leaf == nil {
		t.Fatalf("first answers = %+v", got)
	}
	o.issue(oldExclusion, nil)
	r.srv.Maintain()
	// renew sends its refusals first, then the renewed leaves.
	removed := e.next(SecretTypeURL, time.Second).GetRemovedResources()
	if len(removed) != 1 || removed[0] != "api.default.svc" {
		t.Fatalf("removed %v, want api.default.svc", removed)
	}
	renewed := e.next(SecretTypeURL, time.Second).GetResources()
	// Negative control: the allowed name is renewed, not refused.
	if len(renewed) == 0 || renewed[0].GetName() != "a.example.com" {
		t.Fatalf("renewed %v", renewed)
	}
}

func TestAConstraintRefusalTakesNoRateToken(t *testing.T) {
	clk := newClock()
	o := newOperatorCA(t, clk)
	o.issue(oldExclusion, nil)
	m := NewMinter(o.a, MinterConfig{Rate: 0.001, Burst: 1, MaxDelay: time.Millisecond, IdleJitter: -1, Now: clk.now, Sleep: clk.sleep})
	if _, err := m.Get(context.Background(), "api.default.svc"); !errors.Is(err, ca.ErrNameConstrained) {
		t.Fatalf("err = %v", err)
	}
	// The one token is still there for an allowed name.
	if _, err := m.Get(context.Background(), "a.example.com"); err != nil {
		t.Fatal(err)
	}
	// Negative control: the token is spent now.
	if _, err := m.Get(context.Background(), "b.example.com"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v, want the rate limit", err)
	}
}
