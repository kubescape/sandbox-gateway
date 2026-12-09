// Command rawconn writes raw bytes to the gateway and reports how it answered.
// With -hello it sends a hand-built TLS ClientHello carrying any SNI, an IP
// literal included, which Go's TLS client never sends; -pad and -split make it
// large and spread it over several records and writes; -prefix puts bytes (a
// PROXY header) in front of it. With -send or -hex it
// writes other bytes, after -delay. -starttls reads a greeting, asks for
// STARTTLS and sends the ClientHello after the answer. -hold keeps an echo
// connection open, checking each ping comes back.
//
// It prints one line: "<outcome> <elapsed ms> <bytes read>", where outcome is
// serverhello, alert:<code> or closed; with -starttls, starttls; with -hold,
// alive or broken, and the pings echoed in place of the bytes. With -micros the times are in µs.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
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
	hexBytes := flag.String("hex", "", "bytes to send, in hex (instead of -send)")
	pad := flag.Int("pad", 0, "with -hello, add a padding extension of this many bytes")
	split := flag.Int("split", 0, "with -hello, split the handshake into records of at most this many bytes, one write each")
	gap := flag.Duration("gap", 20*time.Millisecond, "with -split or -then, wait this long between writes")
	then := flag.String("then", "", "with -send, bytes to send in a second write after -gap (\\r\\n escapes allowed)")
	delay := flag.Duration("delay", 0, "wait this long after connecting before sending")
	timeout := flag.Duration("timeout", 15*time.Second, "give up reading after this long")
	flag.BoolVar(&micros, "micros", false, "print the elapsed time in microseconds, not milliseconds")
	starttls := flag.Bool("starttls", false, "read a greeting, send STARTTLS, read the answer, then send a ClientHello")
	hold := flag.Duration("hold", 0, "keep the connection this long, sending a ping every -ping-every that must be echoed")
	pingEvery := flag.Duration("ping-every", 500*time.Millisecond, "with -hold, how often to ping")
	prefix := flag.String("prefix", "", "with -hello, bytes to send in front of the ClientHello, in its first write (\\r\\n escapes allowed)")
	flag.Parse()
	unescape := strings.NewReplacer(`\r`, "\r", `\n`, "\n").Replace
	if *starttls {
		fmt.Println(startTLS(*addr, records(clientHello(*sni, *pad), *split), *timeout))
		return
	}
	if *hold > 0 {
		fmt.Println(holdEcho(*addr, *hold, *pingEvery))
		return
	}
	if *hello {
		for i := 0; i < *count; i++ {
			name := *sni
			if strings.Contains(name, "%d") {
				name = fmt.Sprintf(name, i)
			}
			writes := records(clientHello(name, *pad), *split)
			writes[0] = append([]byte(unescape(*prefix)), writes[0]...)
			fmt.Println(probe(*addr, writes, *delay, *gap, *timeout))
		}
		return
	}
	payload := []byte(unescape(*send))
	if *hexBytes != "" {
		var err error
		if payload, err = hex.DecodeString(*hexBytes); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	writes := [][]byte{payload}
	if *then != "" {
		writes = append(writes, []byte(unescape(*then)))
	}
	fmt.Println(probe(*addr, writes, *delay, *gap, *timeout))
}

// micros prints elapsed times in µs.
var micros bool

func elapsed(start time.Time) int64 {
	if micros {
		return time.Since(start).Microseconds()
	}
	return time.Since(start).Milliseconds()
}

func probe(addr string, writes [][]byte, delay, gap, timeout time.Duration) string {
	start := time.Now()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer func() { _ = c.Close() }()
	time.Sleep(delay)
	for i, w := range writes {
		if i > 0 {
			time.Sleep(gap)
		}
		if len(w) == 0 {
			continue
		}
		if _, err := c.Write(w); err != nil {
			return fmt.Sprintf("closed %d 0", elapsed(start))
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, err := io.ReadAtLeast(c, buf, 6)
	ms := elapsed(start)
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

func dial(addr string) net.Conn {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return c
}

// startTLS plays an SMTP client up to the TLS handshake: the server's greeting, STARTTLS, its answer, a ClientHello.
func startTLS(addr string, hello [][]byte, timeout time.Duration) string {
	start := time.Now()
	c := dial(addr)
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(timeout))
	r := bufio.NewReader(c)
	n := 0
	readLine := func() bool {
		line, err := r.ReadString('\n')
		n += len(line)
		return err == nil
	}
	if !readLine() {
		return fmt.Sprintf("closed %d %d", elapsed(start), n)
	}
	if _, err := io.WriteString(c, "STARTTLS\r\n"); err != nil || !readLine() {
		return fmt.Sprintf("closed %d %d", elapsed(start), n)
	}
	for _, w := range hello {
		if _, err := c.Write(w); err != nil {
			return fmt.Sprintf("closed %d %d", elapsed(start), n)
		}
	}
	// The stand-in server does no TLS: it only counts the bytes. Give them time to land.
	time.Sleep(300 * time.Millisecond)
	return fmt.Sprintf("starttls %d %d", elapsed(start), n)
}

// holdEcho keeps one connection for d, pinging every interval; every ping must come back.
func holdEcho(addr string, d, interval time.Duration) string {
	start := time.Now()
	c := dial(addr)
	defer func() { _ = c.Close() }()
	ping := []byte("PING\r\n")
	buf := make([]byte, len(ping))
	pings := 0
	for time.Since(start) < d {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(ping); err != nil {
			return fmt.Sprintf("broken %d %d", elapsed(start), pings)
		}
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != string(ping) {
			return fmt.Sprintf("broken %d %d", elapsed(start), pings)
		}
		pings++
		time.Sleep(interval)
	}
	return fmt.Sprintf("alive %d %d", elapsed(start), pings)
}

// clientHello builds a TLS 1.2 ClientHello handshake message with ECDHE-ECDSA
// and ECDHE-RSA suites, enough for Envoy to pick a certificate.
func clientHello(sni string, pad int) []byte {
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
	if pad > 0 {
		ext = append(ext, extension(0x0015, make([]byte, pad))...) // padding
	}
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
	return append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

// records wraps a handshake message in TLS records of at most size bytes (0: one record), one write each.
func records(hs []byte, size int) [][]byte {
	if size <= 0 {
		size = len(hs)
	}
	var out [][]byte
	for len(hs) > 0 {
		n := min(size, len(hs))
		out = append(out, append(append([]byte{0x16, 0x03, 0x01}, u16(n)...), hs[:n]...))
		hs = hs[n:]
	}
	return out
}

func extension(typ uint16, data []byte) []byte {
	return append(append(u16(int(typ)), u16(len(data))...), data...)
}

func u16(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }
