// Command tlsclient opens TLS connections through the gateway and does one thing on each:
// closes it at once, sends raw bytes, or sends an HTTP request. It prints one line per connection.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	addr := flag.String("addr", "envoy:18443", "gateway address")
	host := flag.String("host", "api.example.com", "SNI and the name checked; an IP literal sends no SNI")
	caPath := flag.String("ca", "/certs/ca.crt", "the only CA to trust (PEM); none trusts nothing, as a client pinning another CA")
	closeNow := flag.Bool("close", false, "close each connection right after the handshake, sending nothing")
	send := flag.String("send", "", "send these bytes after the handshake (\\r\\n escapes allowed) and print the first line back")
	reset := flag.Bool("reset", false, "after the first line back, close with a TCP reset, as a client cancelling a stream does")
	count := flag.Int("count", 1, "connections, one after another")
	timeout := flag.Duration("timeout", 5*time.Second, "bound on each connection")
	flag.Parse()
	roots := x509.NewCertPool()
	if *caPath != "none" {
		pem, err := os.ReadFile(*caPath)
		if err != nil {
			fmt.Println("error", err)
			os.Exit(2)
		}
		if !roots.AppendCertsFromPEM(pem) {
			fmt.Println("error no certificate in", *caPath)
			os.Exit(2)
		}
	}
	payload := strings.NewReplacer(`\r`, "\r", `\n`, "\n").Replace(*send)
	if payload == "" && !*closeNow {
		payload = "GET / HTTP/1.1\r\nHost: " + *host + "\r\nConnection: close\r\n\r\n"
	}
	for range *count {
		fmt.Println(once(*addr, *host, roots, payload, *timeout, *reset))
	}
}

// once is one connection's outcome: handshake_failed, closed, response <first line> or error.
func once(addr, host string, roots *x509.CertPool, payload string, timeout time.Duration, reset bool) string {
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp", addr)
	if err != nil {
		return "error " + err.Error()
	}
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(timeout))
	c := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: roots})
	if err := c.Handshake(); err != nil {
		return "handshake_failed " + err.Error()
	}
	if payload == "" {
		_ = c.Close()
		return "closed"
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		return "error " + err.Error()
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if line == "" && err != nil {
		return "error " + err.Error()
	}
	if reset {
		if tc, ok := raw.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = raw.Close()
		return "reset after " + strings.TrimSpace(line)
	}
	return "response " + strings.TrimSpace(line)
}
