// Command loadgen drives the rollout-drain spike.
//
//	loadgen upstream   the decrypted requests' upstream: SSE streams of a length the model names ("dur-20s")
//	loadgen client     new connections at a fixed rate, held SSE streams, a node-agent-like prober, socket checks
//	loadgen summarize  per-rollout counts from the client's events and the drain log
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: loadgen upstream|client|summarize [flags]")
	}
	switch os.Args[1] {
	case "upstream":
		upstream(os.Args[2:])
	case "client":
		client(os.Args[2:])
	case "summarize":
		summarize(os.Args[2:])
	default:
		log.Fatalf("unknown mode %q", os.Args[1])
	}
}

// Event is one line of the client's output.
type Event struct {
	T      time.Time `json:"t"`
	Kind   string    `json:"kind"` // conn, probe, sock, stream
	Name   string    `json:"name,omitempty"`
	OK     bool      `json:"ok"`
	Err    string    `json:"err,omitempty"`
	Start  time.Time `json:"start,omitzero"`
	Events int       `json:"events,omitempty"`
	Want   string    `json:"want,omitempty"`
}

type recorder struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func (r *recorder) add(e Event) {
	if e.T.IsZero() {
		e.T = time.Now()
	}
	r.mu.Lock()
	_ = r.enc.Encode(e)
	r.mu.Unlock()
}

func upstream(args []string) {
	fs := flag.NewFlagSet("upstream", flag.ExitOnError)
	addr := fs.String("listen", ":8080", "listen address")
	every := fs.Duration("every", 250*time.Millisecond, "time between text deltas")
	_ = fs.Parse(args)
	http.HandleFunc("/v1/messages", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if !req.Stream {
			w.Header().Set("content-type", "application/json")
			fmt.Fprintf(w, `{"id":"msg_spike","type":"message","role":"assistant","model":%q,"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`, req.Model)
			return
		}
		d, err := time.ParseDuration(strings.TrimPrefix(req.Model, "dur-"))
		if err != nil {
			d = 10 * time.Second
		}
		w.Header().Set("content-type", "text/event-stream")
		fl := w.(http.Flusher)
		send := func(ev, data string) {
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev, data)
			fl.Flush()
		}
		send("message_start", fmt.Sprintf(`{"type":"message_start","message":{"id":"msg_spike","type":"message","role":"assistant","model":%q,"content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":0}}}`, req.Model))
		send("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`)
		end := time.Now().Add(d)
		n := 0
		for time.Now().Before(end) {
			select {
			case <-r.Context().Done():
				log.Printf("stream %s cut by the client after %d deltas", req.Model, n)
				return
			case <-time.After(*every):
			}
			send("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"x "}}`)
			n++
		}
		send("content_block_stop", `{"type":"content_block_stop","index":0}`)
		send("message_delta", fmt.Sprintf(`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":%d}}`, n))
		send("message_stop", `{"type":"message_stop"}`)
	})
	log.Fatal(http.ListenAndServe(*addr, nil))
}

type clientCfg struct {
	target, health, sni, sockDir string
	tls                          *tls.Config
}

func client(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	target := fs.String("target", "", "the redirect listener, node:18443")
	health := fs.String("health", "", "the health listener, node:18444")
	sni := fs.String("sni", "api.anthropic.com", "SNI and Host of every request")
	caFile := fs.String("ca", "/certs/ca.crt", "root the gateway's leaves chain to")
	rate := fs.Int("rate", 50, "new connections per second")
	short := fs.Int("short-streams", 4, "streams held open at all times, each -short-dur long")
	shortDur := fs.Duration("short-dur", 20*time.Second, "length of a short stream")
	long := fs.Int("long-streams", 4, "streams held open at all times, each -long-dur long")
	longDur := fs.Duration("long-dur", 120*time.Second, "length of a long stream")
	sockDir := fs.String("sockets", "", "socket directory to check every 500 ms; empty skips")
	out := fs.String("out", "", "events file (JSON lines); default stdout")
	_ = fs.Parse(args)

	pem, err := os.ReadFile(*caFile)
	if err != nil {
		log.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		log.Fatal("no certificate in ", *caFile)
	}
	w := io.Writer(os.Stdout)
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		w = f
	}
	rec := &recorder{enc: json.NewEncoder(w)}
	c := clientCfg{target: *target, health: *health, sni: *sni, sockDir: *sockDir,
		tls: &tls.Config{RootCAs: pool, ServerName: *sni, MinVersion: tls.VersionTLS12}}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	var wg sync.WaitGroup
	run := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }
	run(func() { c.newConns(ctx, rec, *rate) })
	run(func() { c.probe(ctx, rec) })
	if c.sockDir != "" {
		run(func() { c.sockets(ctx, rec) })
	}
	for i := range *short {
		run(func() { c.streams(ctx, rec, fmt.Sprintf("short-%d", i), *shortDur, i%2 == 1) })
	}
	for i := range *long {
		run(func() { c.streams(ctx, rec, fmt.Sprintf("long-%d", i), *longDur, i%2 == 1) })
	}
	wg.Wait()
}

func (c clientCfg) dial(ctx context.Context, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", c.target)
}

// newConns opens rate fresh TLS connections a second, one request on each.
func (c clientCfg) newConns(ctx context.Context, rec *recorder, rate int) {
	t := time.NewTicker(time.Second / time.Duration(rate))
	defer t.Stop()
	body := `{"model":"spike","max_tokens":1,"stream":false,"messages":[{"role":"user","content":"hi"}]}`
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		go func() {
			start := time.Now()
			err := c.oneShot(body)
			e := Event{Kind: "conn", OK: err == nil, Start: start}
			if err != nil {
				e.Err = err.Error()
			}
			rec.add(e)
		}()
	}
}

func (c clientCfg) oneShot(body string) error {
	conn, err := c.dial(context.Background(), 2*time.Second)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	tc := tls.Client(conn, c.tls)
	if err := tc.Handshake(); err != nil {
		return fmt.Errorf("tls: %w", err)
	}
	req := fmt.Sprintf("POST /v1/messages HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nanthropic-version: 2023-06-01\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", c.sni, len(body), body)
	if _, err := io.WriteString(tc, req); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d: %.80s", resp.StatusCode, b)
	}
	return nil
}

// probe imitates node-agent's gate: every 500 ms, each path on a new connection, 400 ms timeout.
func (c clientCfg) probe(ctx context.Context, rec *recorder) {
	hc := &http.Client{Timeout: 400 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}}
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for _, p := range []string{"/healthz/envoy", "/healthz/processor", "/healthz/certs"} {
			go func() {
				start := time.Now()
				err := get(hc, "http://"+c.health+p)
				e := Event{Kind: "probe", Name: p, OK: err == nil, Start: start}
				if err != nil {
					e.Err = err.Error()
				}
				rec.add(e)
			}()
		}
	}
}

func get(hc *http.Client, url string) error {
	resp, err := hc.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d: %.80s", resp.StatusCode, bytes.TrimSpace(b))
	}
	return nil
}

// sockets checks the shared socket directory: each socket must exist, and the health ones answer.
func (c clientCfg) sockets(ctx context.Context, rec *recorder) {
	checks := map[string]string{
		"xds.sock": "", "extproc.sock": "", "extproc-maps.sock": "",
		"gateway.sock":               "/healthz/certs",
		"processor-health.sock":      "/healthz/processor",
		"processor-maps-health.sock": "/healthz/processor",
	}
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for name, path := range checks {
			go func() {
				full := filepath.Join(c.sockDir, name)
				var err error
				if path == "" {
					var conn net.Conn
					if conn, err = net.DialTimeout("unix", full, 400*time.Millisecond); err == nil {
						conn.Close()
					}
				} else {
					hc := &http.Client{Timeout: 400 * time.Millisecond, Transport: &http.Transport{
						DisableKeepAlives: true,
						DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
							return (&net.Dialer{}).DialContext(ctx, "unix", full)
						}}}
					err = get(hc, "http://sock"+path)
				}
				e := Event{Kind: "sock", Name: name, OK: err == nil}
				if err != nil {
					e.Err = err.Error()
				}
				rec.add(e)
			}()
		}
	}
}

// streams keeps one SSE stream of length d open, opening the next as soon as one ends.
func (c clientCfg) streams(ctx context.Context, rec *recorder, name string, d time.Duration, h2 bool) {
	proto := "h1"
	if h2 {
		proto = "h2"
	}
	body := fmt.Sprintf(`{"model":"dur-%s","max_tokens":1,"stream":true,"messages":[{"role":"user","content":"hi"}]}`, d)
	for ctx.Err() == nil {
		tr := &http.Transport{
			TLSClientConfig:   c.tls.Clone(),
			ForceAttemptHTTP2: h2,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return c.dial(ctx, 2*time.Second)
			},
		}
		if !h2 {
			tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
		start := time.Now()
		n, done, err := oneStream(ctx, tr, c.sni, body)
		tr.CloseIdleConnections()
		if ctx.Err() != nil {
			return
		}
		e := Event{Kind: "stream", Name: name + "/" + proto, OK: done, Start: start, Events: n, Want: d.String()}
		if err != nil {
			e.Err = err.Error()
		} else if !done {
			e.Err = "ended without message_stop"
		}
		rec.add(e)
		if !done {
			time.Sleep(200 * time.Millisecond)
		}
	}
}

func oneStream(ctx context.Context, tr *http.Transport, host, body string) (int, bool, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/v1/messages", strings.NewReader(body))
	req.Header.Set("content-type", "application/json")
	req.Header.Set("anthropic-version", "2023-06-01")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return 0, false, fmt.Errorf("status %d: %.80s", resp.StatusCode, b)
	}
	sc := bufio.NewScanner(resp.Body)
	n := 0
	for sc.Scan() {
		if ev, ok := strings.CutPrefix(sc.Text(), "event: "); ok {
			n++
			if ev == "message_stop" {
				return n, true, nil
			}
		}
	}
	return n, false, sc.Err()
}

// Window is one rollout, from run.sh.
type Window struct {
	Name  string    `json:"name"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Drain is one line of drainctl's log.
type Drain struct {
	T     time.Time `json:"t"`
	Pod   string    `json:"pod"`
	Event string    `json:"event"`
	Wait  string    `json:"wait,omitempty"`
}

func readLines[T any](path string) []T {
	f, err := os.Open(path)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	var out []T
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var v T
		if json.Unmarshal(sc.Bytes(), &v) == nil {
			out = append(out, v)
		}
	}
	return out
}

func summarize(args []string) {
	fs := flag.NewFlagSet("summarize", flag.ExitOnError)
	events := fs.String("events", "", "client events")
	windows := fs.String("windows", "", "rollout windows")
	drains := fs.String("drains", "", "drainctl log; optional")
	_ = fs.Parse(args)
	evs := readLines[Event](*events)
	wins := readLines[Window](*windows)
	var dr []Drain
	if *drains != "" {
		dr = readLines[Drain](*drains)
	}
	for _, w := range wins {
		fmt.Printf("== %s  %s .. %s (%.1fs)\n", w.Name, w.Start.Format("15:04:05.000"), w.End.Format("15:04:05.000"), w.End.Sub(w.Start).Seconds())
		var deadlines []time.Time
		for _, d := range dr {
			if d.T.Before(w.Start) || d.T.After(w.End) {
				continue
			}
			fmt.Printf("   drain %-10s %s %s\n", d.Event, d.T.Format("15:04:05.000"), d.Pod)
			if d.Event == "deadline" {
				deadlines = append(deadlines, d.T)
			}
		}
		total := map[string]int{}
		fails := map[string]map[string]int{}
		var firstFail, lastFail = map[string]time.Time{}, map[string]time.Time{}
		for _, e := range evs {
			t := e.T // a stream's event is written when it ends
			if t.Before(w.Start) || t.After(w.End) {
				continue
			}
			key := e.Kind
			if e.Kind == "probe" || e.Kind == "sock" {
				key += " " + e.Name
			}
			if e.Kind == "stream" {
				key = "stream " + e.Want
			}
			total[key]++
			if e.OK {
				continue
			}
			if fails[key] == nil {
				fails[key] = map[string]int{}
			}
			fails[key][shortErr(e.Err)]++
			if firstFail[key].IsZero() {
				firstFail[key] = t
			}
			lastFail[key] = t
			if e.Kind == "stream" {
				rel := ""
				for _, d := range deadlines {
					rel = fmt.Sprintf(" (%+.2fs vs drain deadline)", t.Sub(d).Seconds())
				}
				fmt.Printf("   cut   %s started %s ended %s after %d events%s: %s\n", e.Name, e.Start.Format("15:04:05.000"), t.Format("15:04:05.000"), e.Events, rel, shortErr(e.Err))
			}
		}
		keys := make([]string, 0, len(total))
		for k := range total {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			n := 0
			for _, v := range fails[k] {
				n += v
			}
			line := fmt.Sprintf("   %-40s %6d total %5d failed", k, total[k], n)
			if n > 0 {
				line += fmt.Sprintf("  [%s .. %s, %.1fs]", firstFail[k].Format("15:04:05.000"), lastFail[k].Format("15:04:05.000"), lastFail[k].Sub(firstFail[k]).Seconds())
				for err, c := range fails[k] {
					line += fmt.Sprintf("\n        %4d x %s", c, err)
				}
			}
			fmt.Println(line)
		}
	}
}

func shortErr(s string) string {
	for _, k := range []string{"connection refused", "connection reset by peer", "i/o timeout", "Client.Timeout", "EOF", "no such file or directory", "broken pipe"} {
		if strings.Contains(s, k) {
			pre, _, _ := strings.Cut(s, ":")
			return pre + ": " + k
		}
	}
	if len(s) > 100 {
		return s[:100]
	}
	return s
}
