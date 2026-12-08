// Command tlshold opens TLS connections through the gateway, keeps them open
// and idle for a while, then sends a request on each. It prints one line per
// connection: "alive <status> <leaf serial> <leaf names>" when the connection
// still answered, "dead <error>" when it did not. The names are the leaf's
// DNS SANs then its IP SANs. It sends -host as the SNI exactly as given:
// net/http would lowercase it. An IP literal as -host sends no SNI, and the
// leaf is checked against the IP.
//
// The integration test uses it to keep filter chains busy while the
// listener is updated: a connection that Envoy drained answers nothing.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

func main() {
	addr := flag.String("addr", "envoy:18443", "gateway address")
	host := flag.String("host", "api.anthropic.com", "SNI and Host; an IP literal sends no SNI")
	hostHeader := flag.String("host-header", "", "send this Host header instead of -host")
	caPath := flag.String("ca", "/certs/ca.crt", "the only CA to trust (PEM)")
	hold := flag.Duration("hold", 10*time.Second, "how long to keep the connections idle before the request")
	count := flag.Int("count", 1, "connections to open and hold at once")
	flag.Parse()

	pem, err := os.ReadFile(*caPath)
	if err != nil {
		fmt.Println("dead", err)
		os.Exit(1)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	hdr := *host
	if *hostHeader != "" {
		hdr = *hostHeader
	}
	// HTTP/1.1 only, so the request below is one plain exchange on this connection.
	cfg := &tls.Config{RootCAs: pool, ServerName: *host, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}
	conns := make([]*tls.Conn, *count)
	for i := range conns {
		if conns[i], err = tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", *addr, cfg); err != nil {
			fmt.Println("dead", err)
			os.Exit(1)
		}
	}
	fmt.Fprintln(os.Stderr, "tlshold: connected", *count, "holding", *hold)
	time.Sleep(*hold)

	lines := make([]string, *count)
	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lines[i] = request(c, hdr)
		}()
	}
	wg.Wait()
	failed := false
	for _, l := range lines {
		fmt.Println(l)
		failed = failed || strings.HasPrefix(l, "dead")
	}
	if failed {
		os.Exit(1)
	}
}

func request(conn *tls.Conn, host string) string {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET /held HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		return "dead " + err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return "dead " + err.Error()
	}
	_ = resp.Body.Close()
	leaf := conn.ConnectionState().PeerCertificates[0]
	names := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return fmt.Sprintf("alive %d %s %s", resp.StatusCode, leaf.SerialNumber.Text(16), strings.Join(names, ","))
}
