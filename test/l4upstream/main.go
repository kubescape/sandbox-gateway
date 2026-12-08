// Command l4upstream is the integration test's L4 destination: a server-first service and an echo.
// Each connection logs the bytes it received when it closes.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
)

var out = struct {
	sync.Mutex
	enc *json.Encoder
}{enc: json.NewEncoder(os.Stdout)}

func record(service, peer string, received int64) {
	out.Lock()
	defer out.Unlock()
	_ = out.enc.Encode(map[string]any{"service": service, "peer": peer, "received": received})
}

// counter counts the bytes read through it.
type counter struct {
	r io.Reader
	n int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func serve(addr, service string, handle func(net.Conn, *counter)) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("%s listening on %s", service, addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer func() { _ = c.Close() }()
			r := &counter{r: c}
			handle(c, r)
			record(service, c.RemoteAddr().String(), r.n)
		}()
	}
}

// greet speaks first, answers SMTP-like lines, and after STARTTLS only counts bytes.
func greet(c net.Conn, r *counter) {
	if _, err := io.WriteString(c, "220 l4upstream ESMTP\r\n"); err != nil {
		return
	}
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		switch strings.ToUpper(strings.TrimSpace(line)) {
		case "STARTTLS":
			if _, err := io.WriteString(c, "220 2.0.0 Ready to start TLS\r\n"); err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, br)
			return
		case "QUIT":
			_, _ = io.WriteString(c, "221 bye\r\n")
			return
		default:
			if _, err := io.WriteString(c, "250 ok\r\n"); err != nil {
				return
			}
		}
	}
}

func echo(c net.Conn, r *counter) { _, _ = io.Copy(c, r) }

func main() {
	serverFirst := flag.String("server-first", ":25", "address of the server-first service")
	echoAddr := flag.String("echo", ":6379", "address of the echo service")
	flag.Parse()
	go serve(*serverFirst, "server-first", greet)
	serve(*echoAddr, "echo", echo)
}
