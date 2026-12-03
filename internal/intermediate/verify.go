package intermediate

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/ca"
)

// response is the issuer's 200 body.
type response struct {
	Certificate     string    `json:"certificate"`
	Root            string    `json:"root"`
	RootFingerprint string    `json:"rootFingerprint"`
	NotAfter        time.Time `json:"notAfter"`
}

// ErrInvalidResponse marks a 200 answer the client refuses to install.
var ErrInvalidResponse = errors.New("intermediate: invalid issuer response")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidResponse, fmt.Sprintf(format, args...))
}

// verify checks a response against our key and the trusted roots; it returns the intermediate and its root.
func verify(resp response, key *ecdsa.PrivateKey, trusted []*x509.Certificate, now time.Time) (*x509.Certificate, *x509.Certificate, error) {
	inter, err := onePEMCert(resp.Certificate)
	if err != nil {
		return nil, nil, invalid("certificate: %v", err)
	}
	root, err := onePEMCert(resp.Root)
	if err != nil {
		return nil, nil, invalid("root: %v", err)
	}
	pub, ok := inter.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(key.Public()) {
		return nil, nil, invalid("certificate is not for our key")
	}
	if !inter.BasicConstraintsValid || !inter.IsCA || inter.MaxPathLen != 0 || !inter.MaxPathLenZero {
		return nil, nil, invalid("certificate is not a CA with path length 0")
	}
	if inter.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, invalid("certificate may not sign certificates")
	}
	fp := ca.Fingerprint(root)
	if !strings.EqualFold(fp, strings.TrimSpace(resp.RootFingerprint)) {
		return nil, nil, invalid("root fingerprint %s, response says %s", fp, resp.RootFingerprint)
	}
	if !contains(trusted, root) {
		return nil, nil, invalid("root %s is not in the trust bundle", fp)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := inter.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, nil, invalid("certificate does not chain to root %s: %v", fp, err)
	}
	return inter, root, nil
}

func onePEMCert(s string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM CERTIFICATE")
	}
	return x509.ParseCertificate(block.Bytes)
}

func contains(certs []*x509.Certificate, c *x509.Certificate) bool {
	for _, t := range certs {
		if t.Equal(c) {
			return true
		}
	}
	return false
}

// readBundle reads the PEM roots in path; an empty bundle is an error.
func readBundle(path string) ([]*x509.Certificate, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var out []*x509.Certificate
	for rest := raw; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("trust bundle %s: %w", path, err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("trust bundle %s: no certificates", path)
	}
	return out, raw, nil
}
