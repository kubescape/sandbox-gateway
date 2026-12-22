// Command drainctl is the gateway pod's upgrade helper. It talks to Envoy's admin unix socket (the Envoy image has no
// curl) and takes part in the blue/green handoff with node-agent.
//
//	drainctl install -to /sandbox-gateway-bin/drainctl  copy this binary into a shared volume
//	drainctl color -ports ports.json [port flags]        take the color node-agent does not redirect to (once per pod)
//	drainctl ready [-ports ports.json | -listener-port N] exit 0 when this pod's Envoy is LIVE with its listeners bound
//	                                                     and node-agent redirects to this pod's listener (no
//	                                                     active file: it does)
//	drainctl drain -wait 30s                             stop accepting, drain the open connections, hold for -wait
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

	"github.com/kubescape/sandbox-gateway/internal/handoff"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: drainctl install|color|ready|drain [flags]")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	admin := fs.String("admin", "/run/sandbox-gateway/envoy-admin.sock", "Envoy's admin socket")
	to := fs.String("to", "/sandbox-gateway-bin/drainctl", "install: destination")
	listeners := fs.Int("listeners", 2, "ready: active listeners required")
	ports := fs.String("ports", "", "color: where the pod's color is written; ready: the pod's color (empty: no handoff check)")
	active := fs.String("active", "/run/kubescape-sandbox-handoff/active-port", "color, ready: node-agent's file with the listener port it redirects to (a directory no gateway pod keeps sockets in)")
	listenerPort := fs.Uint("listener-port", 18443, "color: listener port of color A; ready without -ports: this pod's listener port")
	healthPort := fs.Uint("health-port", 18444, "color: health port of color A")
	handoffPort := fs.Uint("handoff-port", 18445, "color: listener port of color B (with -handoff-health-port 0 too: always A)")
	handoffHealthPort := fs.Uint("handoff-health-port", 18446, "color: health port of color B")
	podUID := fs.String("pod-uid", os.Getenv("POD_UID"), "color: this pod's UID, reported to node-agent (default $POD_UID)")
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
	case "color":
		p, err := color(*ports, *active, *listenerPort, *healthPort, *handoffPort, *handoffHealthPort, *podUID)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("listener port %d, health port %d, started %s", p.Listener, p.Health, p.StartedAt.Format(time.RFC3339Nano))
	case "ready":
		if err := ready(hc, *listeners, *ports, *active, *listenerPort); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	case "drain":
		drain(hc, *wait, *graceful, *logFile)
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}
}

func color(out, active string, listener, health, handoffListener, handoffHealth uint, podUID string) (handoff.Ports, error) {
	if out == "" {
		return handoff.Ports{}, fmt.Errorf("color: -ports is required")
	}
	a, err := pair(listener, health)
	if err != nil {
		return handoff.Ports{}, err
	}
	var b handoff.Pair
	if handoffListener != 0 || handoffHealth != 0 {
		if b, err = pair(handoffListener, handoffHealth); err != nil {
			return handoff.Ports{}, err
		}
	}
	return handoff.Claim(out, active, a, b, podUID, time.Now())
}

func pair(listener, health uint) (handoff.Pair, error) {
	if listener > 65535 || health > 65535 {
		return handoff.Pair{}, fmt.Errorf("ports %d and %d: out of range", listener, health)
	}
	p := handoff.Pair{Listener: uint16(listener), Health: uint16(health)}
	if !p.Valid() {
		return handoff.Pair{}, fmt.Errorf("ports %d and %d: zero or equal", listener, health)
	}
	return p, nil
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

// ready reads this pod's own Envoy (a probe of the node port could be answered by the other generation), then
// whether node-agent has moved its redirect here.
func ready(hc *http.Client, want int, portsFile, activeFile string, listenerPort uint) error {
	if _, err := call(hc, http.MethodGet, "/ready"); err != nil {
		return err
	}
	stats, err := call(hc, http.MethodGet, "/stats?filter=^listener_manager.total_listeners_active$")
	if err != nil {
		return err
	}
	if err := listenersActive(stats, want); err != nil {
		return err
	}
	var p handoff.Ports
	if portsFile == "" {
		// The shared-port pod: not ready while node-agent still redirects to the other pair (a handoff being turned
		// off), so the pod it replaces keeps serving until the redirect is back on this port.
		if listenerPort == 0 || listenerPort > 65535 {
			return fmt.Errorf("listener port %d: out of range", listenerPort)
		}
		p.Listener = uint16(listenerPort)
	} else if p, err = handoff.Load(portsFile); err != nil {
		return err
	}
	ok, why, err := handoff.Serving(p, activeFile)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("waiting for the handoff: %s", why)
	}
	return nil
}

func listenersActive(stats string, want int) error {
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
