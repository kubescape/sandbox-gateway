// Command httpget makes one plain HTTP request and prints the status code and
// the body on one line. It exits 1 when there is no HTTP answer at all, which
// is how the integration test tells a refused connection from a status.
//
//	httpget http://host:port/path
//	httpget -unix /path/to.sock http://name/path     over a unix socket
//	httpget -post '{"json":true}' ...                POST that body
//	httpget -host api.anthropic.com ...              send this Host header
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	unix := flag.String("unix", "", "connect to this unix socket instead of the URL's host")
	post := flag.String("post", "", "POST this body as application/json instead of a GET")
	host := flag.String("host", "", "send this Host header instead of the URL's")
	timeout := flag.Duration("timeout", 3*time.Second, "give up on the whole request after this long")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: httpget [-unix socket] [-post body] <url>")
		os.Exit(2)
	}
	c := http.Client{Timeout: *timeout}
	if *unix != "" {
		c.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", *unix)
		}}
	}
	method, body := http.MethodGet, io.Reader(nil)
	if *post != "" {
		method, body = http.MethodPost, strings.NewReader(*post)
	}
	req, err := http.NewRequest(method, flag.Arg(0), body)
	if err != nil {
		fmt.Println("000", err)
		os.Exit(1)
	}
	if *post != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if *host != "" {
		req.Host = *host
	}
	resp, err := c.Do(req)
	if err != nil {
		fmt.Println("000", err)
		os.Exit(1)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	fmt.Println(resp.StatusCode, strings.TrimSpace(string(b)))
}
