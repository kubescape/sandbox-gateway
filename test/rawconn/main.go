// Command rawconn writes raw bytes to the gateway and reports how it answered.
// With -hello it sends a hand-built TLS ClientHello carrying any SNI, an IP
// literal included, which Go's TLS client never sends. With -send it writes
// bytes that are neither TLS nor HTTP, after -delay.
//
// It prints one line: "<outcome> <elapsed ms> <bytes read>", where outcome is
// serverhello, alert:<code> or closed.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	addr := flag.String("addr", "envoy:18443", "gateway address")
	hello := flag.Bool("hello", false, "send a TLS ClientHello")
	sni := flag.String("sni", "", "SNI in the ClientHello; empty sends no server_name extension")
	count := flag.Int("count", 1, "with -hello, send this many, -sni formatted with the index (%d)")
	send := flag.String("send", "", "bytes to send (\\r\\n escapes allowed)")
	delay := flag.Duration("delay", 0, "wait this long after connecting before sending")
	timeout := flag.Duration("timeout", 15*time.Second, "give up reading after this long")
	flag.Parse()
	if *hello {
		for i := 0; i < *count; i++ {
			name := *sni
			if strings.Contains(name, "%d") {
				name = fmt.Sprintf(name, i)
			}
			fmt.Println(probe(*addr, clientHello(name), 0, *timeout))
		}
		return
	}
	payload := strings.NewReplacer(`\r`, "\r", `\n`, "\n").Replace(*send)
	fmt.Println(probe(*addr, []byte(payload), *delay, *timeout))
}

func probe(addr string, payload []byte, delay, timeout time.Duration) string {
	start := time.Now()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer func() { _ = c.Close() }()
	time.Sleep(delay)
	if len(payload) > 0 {
		if _, err := c.Write(payload); err != nil {
			return fmt.Sprintf("closed %d 0", time.Since(start).Milliseconds())
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, err := io.ReadAtLeast(c, buf, 6)
	ms := time.Since(start).Milliseconds()
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Sprintf("timeout %d %d", ms, n)
	}
	if n >= 6 && buf[0] == 0x16 && buf[5] == 0x02 {
		return fmt.Sprintf("serverhello %d %d", ms, n)
	}
	if n >= 7 && buf[0] == 0x15 {
		return fmt.Sprintf("alert:%d %d %d", buf[6], ms, n)
	}
	return fmt.Sprintf("closed %d %d", ms, n)
}

// clientHello builds a TLS 1.2 ClientHello with ECDHE-ECDSA and ECDHE-RSA
// suites, enough for Envoy to pick a certificate.
func clientHello(sni string) []byte {
	var ext []byte
	if sni != "" {
		name := append([]byte{0}, u16(len(sni))...)
		name = append(name, sni...)
		list := append(u16(len(name)), name...)
		ext = append(ext, extension(0x0000, list)...)
	}
	ext = append(ext, extension(0x000a, append(u16(4), 0x00, 0x1d, 0x00, 0x17))...)             // groups: x25519, P-256
	ext = append(ext, extension(0x000b, []byte{1, 0})...)                                       // point formats
	ext = append(ext, extension(0x000d, append(u16(6), 0x04, 0x03, 0x08, 0x04, 0x04, 0x01))...) // signature algorithms
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body := []byte{0x03, 0x03}
	body = append(body, random...)
	body = append(body, 0)                      // session id
	body = append(body, u16(4)...)              // cipher suites
	body = append(body, 0xc0, 0x2b, 0xc0, 0x2f) // ECDHE-ECDSA/RSA-AES128-GCM-SHA256
	body = append(body, 1, 0)                   // compression: null
	body = append(body, u16(len(ext))...)
	body = append(body, ext...)
	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append(append([]byte{0x16, 0x03, 0x01}, u16(len(hs))...), hs...)
}

func extension(typ uint16, data []byte) []byte {
	return append(append(u16(int(typ)), u16(len(data))...), data...)
}

func u16(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }
