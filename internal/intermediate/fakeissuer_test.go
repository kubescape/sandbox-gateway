package intermediate

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/ca"
)

// caPair is a CA certificate and its key.
type caPair struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newRoot(t *testing.T, cn string) caPair {
	t.Helper()
	cert, key, err := ca.NewRootCA(cn, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return caPair{cert, key}
}

// fakeIssuer signs node intermediates the way the operator does, over TLS served from a root-signed leaf.
type fakeIssuer struct {
	t   *testing.T
	srv *httptest.Server
	now func() time.Time
	ttl time.Duration

	mu         sync.Mutex
	signer     caPair // the root that signs
	status     int    // non-200 answers with this status
	retryAfter string
	tamper     func(tmpl *x509.Certificate) // edits the intermediate's profile
	signPub    crypto.PublicKey             // signs this key, not the CSR's
	signWith   *caPair                      // signs with this CA but still reports signer as the root
	reportFP   string                       // reports this fingerprint
	tokens     []string
	nodes      []string
	csrKeys    []*ecdsa.PublicKey
}

func newFakeIssuer(t *testing.T, serving, signer caPair, now func() time.Time) *fakeIssuer {
	t.Helper()
	f := &fakeIssuer{t: t, now: now, ttl: 24 * time.Hour, signer: signer}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{servingLeaf(t, serving)}}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

// servingLeaf is a 127.0.0.1 server certificate signed by root.
func servingLeaf(t *testing.T, root caPair) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "operator.kubescape.svc"},
		DNSNames: []string{"operator.kubescape.svc"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.cert, key.Public(), root.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (f *fakeIssuer) set(fn func(f *fakeIssuer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeIssuer) requests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.tokens)
}

func (f *fakeIssuer) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != Path || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if scheme != "Bearer" {
		token = ""
	}
	f.tokens = append(f.tokens, token)
	var req struct{ CSR, Node string }
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	f.nodes = append(f.nodes, req.Node)
	if f.status != 0 && f.status != http.StatusOK {
		if f.retryAfter != "" {
			w.Header().Set("Retry-After", f.retryAfter)
		}
		http.Error(w, "refused by the fake", f.status)
		return
	}
	block, _ := pem.Decode([]byte(req.CSR))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		http.Error(w, "no csr", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		http.Error(w, "bad csr", http.StatusBadRequest)
		return
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || (pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384()) {
		http.Error(w, "key must be ECDSA P-256 or P-384", http.StatusBadRequest)
		return
	}
	f.csrKeys = append(f.csrKeys, pub)

	now := f.now()
	notAfter := now.Add(f.ttl)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: req.Node, OrganizationalUnit: []string{"node intermediate"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		ExcludedDNSDomains:    []string{"svc", "cluster.local"},
	}
	if f.tamper != nil {
		f.tamper(tmpl)
	}
	signPub := crypto.PublicKey(pub)
	if f.signPub != nil {
		signPub = f.signPub
	}
	by := f.signer
	if f.signWith != nil {
		by = *f.signWith
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, by.cert, signPub, by.key)
	if err != nil {
		f.t.Errorf("fake issuer: sign: %v", err)
		http.Error(w, "sign", http.StatusInternalServerError)
		return
	}
	fp := ca.Fingerprint(f.signer.cert)
	if f.reportFP != "" {
		fp = f.reportFP
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response{
		Certificate:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Root:            string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.signer.cert.Raw})),
		RootFingerprint: fp,
		NotAfter:        notAfter,
	})
}

// newFakeIssuerWith serves TLS with the given certificate.
func newFakeIssuerWith(t *testing.T, serving tls.Certificate, signer caPair, now func() time.Time) *fakeIssuer {
	t.Helper()
	f := &fakeIssuer{t: t, now: now, ttl: 24 * time.Hour, signer: signer}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{serving}}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

// newIntermediateCA is a path-length-0 CA signed by root, like a node intermediate.
func newIntermediateCA(t *testing.T, root caPair) caPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "node intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.cert, key.Public(), root.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return caPair{cert, key}
}
