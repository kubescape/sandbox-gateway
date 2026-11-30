// Command drainctl talks to Envoy's admin unix socket for the rollout-drain spike.
//
//	drainctl install -to /spike-bin/drainctl   copy this binary (the Envoy image has no curl)
//	drainctl ready                             exit 0 when this pod's Envoy is LIVE with its listeners bound
//	drainctl drain -wait 30s                   stop accepting, drain the open connections, hold for -wait
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: drainctl install|ready|drain [flags]")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	admin := fs.String("admin", "/run/sandbox-gateway/envoy-admin.sock", "Envoy's admin socket")
	to := fs.String("to", "/spike-bin/drainctl", "install: destination")
	listeners := fs.Int("listeners", 2, "ready: active listeners required")
	wait := fs.Duration("wait", 30*time.Second, "drain: how long to hold before Envoy gets SIGTERM")
	graceful := fs.Bool("graceful", false, "drain: keep accepting during the drain period (?graceful) instead of stopping the listeners now")
	logFile := fs.String("log", "", "drain: append timestamped events here (JSON lines)")
	_ = fs.Parse(os.Args[2:])

	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", *admin)
		}}}
	switch os.Args[1] {
	case "install":
		if err := install(*to); err != nil {
			log.Fatal(err)
		}
	case "ready":
		if err := ready(hc, *listeners); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	case "drain":
		drain(hc, *wait, *graceful, *logFile)
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}
}

func install(to string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o755)
}

func call(hc *http.Client, method, path string) (string, error) {
	req, _ := http.NewRequest(method, "http://admin"+path, nil)
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return string(b), fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}

// ready reads this pod's own Envoy; a probe of the node port could be answered by the other generation.
func ready(hc *http.Client, want int) error {
	if _, err := call(hc, http.MethodGet, "/ready"); err != nil {
		return err
	}
	stats, err := call(hc, http.MethodGet, "/stats?filter=^listener_manager.total_listeners_active$")
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(strings.NewReader(stats))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "listener_manager.total_listeners_active: "); ok {
			n, _ := strconv.Atoi(v)
			if n >= want {
				return nil
			}
			return fmt.Errorf("%d listeners active, want %d", n, want)
		}
	}
	return fmt.Errorf("no listener count in stats")
}

func drain(hc *http.Client, wait time.Duration, graceful bool, logFile string) {
	pod, _ := os.Hostname()
	if p := os.Getenv("POD_NAME"); p != "" {
		pod = p
	}
	note := func(event string) {
		line, _ := json.Marshal(map[string]string{"t": time.Now().Format(time.RFC3339Nano), "pod": pod, "event": event, "wait": wait.String()})
		log.Print(string(line))
		if logFile == "" {
			return
		}
		if f, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o666); err == nil {
			_, _ = f.Write(append(line, '\n'))
			_ = f.Close()
		}
	}
	path := "/drain_listeners"
	if graceful {
		path += "?graceful"
	}
	note("start")
	deadline := time.Now().Add(wait)
	if _, err := call(hc, http.MethodPost, path); err != nil {
		note("drain-error: " + err.Error())
	} else {
		note("stopped")
	}
	time.Sleep(time.Until(deadline))
	note("deadline")
}
