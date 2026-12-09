// Command netnsecho checks which address a destination sees for connections the gateway opens.
//
// serve listens on one port for three protocols and answers each with the peer's IP: a TLS
// ClientHello (then HTTP/1.1 inside), a plain HTTP/1.1 request, or a line of anything else
// (the L4 chain). It counts connections per peer IP; a line "STATS" answers those counts as JSON.
//
// client opens -n connections, -c at a time, each sending one request, and prints a JSON summary
// of which IPs answered. With -expect ok every answer must name -want; with -expect fail every
// connection must fail (reset, closed, or a 5xx) and none may be answered with an IP.
//
// stats prints a server's connection counts.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: netnsecho serve|client [flags]")
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "client":
		os.Exit(client(os.Args[2:]))
	case "stats":
		stats(os.Args[2:])
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}
}

type server struct {
	tls   *tls.Config
	mu    sync.Mutex
	conns map[string]int
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", ":8443", "comma-separated addresses to listen on")
	cert := fs.String("cert", "", "TLS certificate (PEM)")
	key := fs.String("key", "", "TLS key (PEM)")
	_ = fs.Parse(args)
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	s := &server{conns: map[string]int{}, tls: &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}}
	var wg sync.WaitGroup
	for _, addr := range strings.Split(*listen, ",") {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("listening on %s", addr)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					log.Print(err)
					return
				}
				go s.handle(c)
			}
		}()
	}
	wg.Wait()
}

// peeked is a connection whose first bytes were read into r.
type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (p peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

func (s *server) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	ip := c.RemoteAddr().(*net.TCPAddr).IP.String()
	r := bufio.NewReader(c)
	first, err := r.Peek(1)
	if err != nil {
		return
	}
	switch {
	case first[0] == 0x16:
		s.count(ip)
		tc := tls.Server(peeked{c, r}, s.tls)
		s.http(tc, bufio.NewReader(tc), ip)
	case first[0] >= 'A' && first[0] <= 'Z' && !s.isStats(r):
		s.count(ip)
		s.http(c, r, ip)
	default:
		line, _ := r.ReadString('\n')
		if strings.TrimSpace(line) == "STATS" {
			s.mu.Lock()
			_ = json.NewEncoder(c).Encode(s.conns)
			s.mu.Unlock()
			return
		}
		s.count(ip)
		_, _ = fmt.Fprintf(c, "%s\n", ip)
	}
}

func (s *server) isStats(r *bufio.Reader) bool {
	b, _ := r.Peek(5)
	return string(b) == "STATS"
}

func (s *server) count(ip string) {
	s.mu.Lock()
	s.conns[ip]++
	s.mu.Unlock()
}

// http answers every request on the connection with the peer's IP, keeping it alive for pools.
func (s *server) http(w io.Writer, r *bufio.Reader, ip string) {
	for {
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		if _, err := fmt.Fprintf(w, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s\n", len(ip)+1, ip); err != nil {
			return
		}
	}
}

func stats(args []string) {
	fs := flag.NewFlagSet("stats", flag.ExitOnError)
	addr := fs.String("addr", "", "the server")
	_ = fs.Parse(args)
	c, err := net.DialTimeout("tcp", *addr, 5*time.Second)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "STATS\n"); err != nil {
		log.Fatal(err)
	}
	if _, err := io.Copy(os.Stdout, c); err != nil {
		log.Fatal(err)
	}
}

type summary struct {
	Proto  string         `json:"proto"`
	Want   string         `json:"want"`
	OK     int            `json:"ok"`
	Wrong  int            `json:"wrong"`
	Failed int            `json:"failed"`
	Seen   map[string]int `json:"seen"`
	Errors []string       `json:"errors,omitempty"`
}

func client(args []string) int {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	proto := fs.String("proto", "l4", "l4, http or tls")
	addr := fs.String("addr", "", "address to dial (the gateway)")
	host := fs.String("host", "", "Host header for http and tls")
	sni := fs.String("sni", "", "SNI for tls")
	caFile := fs.String("ca", "/certs/ca.crt", "root the gateway's leaves chain to, for tls")
	n := fs.Int("n", 1, "connections")
	conc := fs.Int("c", 1, "connections at once")
	want := fs.String("want", "", "the IP every answer must name")
	expect := fs.String("expect", "ok", "ok: every answer names -want; fail: every connection fails")
	timeout := fs.Duration("timeout", 5*time.Second, "bound on one connection")
	_ = fs.Parse(args)

	var tlsCfg *tls.Config
	if *proto == "tls" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			log.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		tlsCfg = &tls.Config{RootCAs: pool, ServerName: *sni, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}
	}
	sum := summary{Proto: *proto, Want: *want, Seen: map[string]int{}}
	var mu sync.Mutex
	work := make(chan struct{})
	var wg sync.WaitGroup
	for range *conc {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range work {
				ip, err := once(*proto, *addr, *host, tlsCfg, *timeout)
				mu.Lock()
				switch {
				case err != nil:
					sum.Failed++
					if len(sum.Errors) < 5 {
						sum.Errors = append(sum.Errors, err.Error())
					}
				case ip == *want:
					sum.OK++
				default:
					sum.Wrong++
				}
				if err == nil {
					sum.Seen[ip]++
				}
				mu.Unlock()
			}
		}()
	}
	for range *n {
		work <- struct{}{}
	}
	close(work)
	wg.Wait()
	_ = json.NewEncoder(os.Stdout).Encode(sum)
	pass := sum.OK == *n
	if *expect == "fail" {
		pass = sum.Failed == *n && len(sum.Seen) == 0
	}
	if !pass {
		return 1
	}
	return 0
}

// once opens one connection and returns the IP the destination saw.
func once(proto, addr, host string, tlsCfg *tls.Config, timeout time.Duration) (string, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(timeout))
	switch proto {
	case "l4":
		if _, err := io.WriteString(c, "who\n"); err != nil {
			return "", err
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("no answer: %w", err)
		}
		return strings.TrimSpace(line), nil
	case "tls":
		tc := tls.Client(c, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return "", err
		}
		return request(tc, host)
	case "http":
		return request(c, host)
	}
	return "", fmt.Errorf("unknown proto %q", proto)
}

func request(c net.Conn, host string) (string, error) {
	if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		return "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", errors.New(resp.Status + ": " + strings.TrimSpace(string(body)))
	}
	return strings.TrimSpace(string(body)), nil
}
