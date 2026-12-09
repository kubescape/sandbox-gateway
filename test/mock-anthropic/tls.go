package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// serveTLS answers HTTPS as "mock-internal", with certFile's leaf or a self-signed one, so a client can tell the mock from the gateway.
func serveTLS(addr, certFile, keyFile string, log *slog.Logger) {
	srv := &http.Server{Addr: addr}
	if certFile == "" {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mock-internal"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"mock-internal"}}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	}
	log.Info("mock-anthropic tls listening", "addr", addr, "cert", certFile)
	if err := srv.ListenAndServeTLS(certFile, keyFile); err != nil {
		log.Error("tls serve", "error", err)
	}
}

// serveMTLS answers HTTPS only to a client with a certificate; the gateway sends none, so its upstream TLS fails.
func serveMTLS(addr, certFile, keyFile string, log *slog.Logger) {
	srv := &http.Server{Addr: addr, TLSConfig: &tls.Config{ClientAuth: tls.RequireAnyClientCert}}
	log.Info("mock-anthropic mtls listening", "addr", addr)
	if err := srv.ListenAndServeTLS(certFile, keyFile); err != nil {
		log.Error("mtls serve", "error", err)
	}
}

// writeUpstreamCert writes a CA (ca-certificates.crt, for Envoy's trust) and its leaf for mock-internal and the comma-separated ips (tls.crt, tls.key).
func writeUpstreamCert(dir, ips string) error {
	// Kept once written: compose re-runs this, and the mock already serves the first leaf.
	if _, err := os.Stat(filepath.Join(dir, "tls.key")); err == nil {
		return nil
	}
	var sans []net.IP
	for ip := range strings.SplitSeq(ips, ",") {
		a := net.ParseIP(strings.TrimSpace(ip))
		if a == nil {
			return fmt.Errorf("upstream ip %q", ip)
		}
		sans = append(sans, a)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mock upstream CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "mock-internal"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), DNSNames: []string{"mock-internal"},
		IPAddresses: sans, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	for name, b := range map[string]*pem.Block{
		"ca-certificates.crt": {Type: "CERTIFICATE", Bytes: caDER},
		"tls.crt":             {Type: "CERTIFICATE", Bytes: der},
		"tls.key":             {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		// Readable by the mock's and Envoy's users; a test key only.
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o644); err != nil { //nolint:gosec // test fixture
			return err
		}
	}
	return nil
}
