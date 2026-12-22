package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeAdmin serves Envoy's /ready and listener count on a unix socket.
func fakeAdmin(t *testing.T, listeners string) *http.Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "admin.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("LIVE\n")) })
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("listener_manager.total_listeners_active: " + listeners + "\n"))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return &http.Client{Timeout: time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
}

func TestReadyWaitsForTheHandoff(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "active-port")
	ports := filepath.Join(dir, "ports.json")
	if err := os.WriteFile(active, []byte("18443\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := color(ports, active, 18443, 18444, 18445, 18446, "pod-1")
	if err != nil || p.Listener != 18445 || p.Health != 18446 {
		t.Fatalf("color = %+v, %v", p, err)
	}
	hc := fakeAdmin(t, "2")
	if err := ready(hc, 2, ports, active, 18443); err == nil || !strings.Contains(err.Error(), "waiting for the handoff") {
		t.Fatalf("before the flip: %v", err)
	}
	if err := ready(hc, 2, "", active, 18443); err != nil {
		t.Fatalf("no handoff check: %v", err)
	}
	if err := os.WriteFile(active, []byte("18445\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ready(hc, 2, ports, active, 18443); err != nil {
		t.Fatalf("after the flip: %v", err)
	}
	if err := ready(fakeAdmin(t, "1"), 2, ports, active, 18443); err == nil {
		t.Fatal("one listener: want not ready")
	}
}

func TestColorWithoutHandoffPortsStaysOnA(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "active-port")
	if err := os.WriteFile(active, []byte("18443"), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := color(filepath.Join(dir, "ports.json"), active, 18443, 18444, 0, 0, "")
	if err != nil || p.Listener != 18443 {
		t.Fatalf("color = %+v, %v", p, err)
	}
	if _, err := color(filepath.Join(dir, "x.json"), active, 18443, 18444, 18445, 0, ""); err == nil {
		t.Fatal("half a handoff pair: want an error")
	}
}

// A shared-port pod (no ports file) is not ready while node-agent still redirects to the other pair: a handoff being
// turned off keeps the old pod serving until the redirect is back on this pod's port.
func TestReadyShared(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "active-port")
	hc := fakeAdmin(t, "2")
	if err := ready(hc, 2, "", active, 18443); err != nil {
		t.Fatalf("no active file: %v", err)
	}
	if err := os.WriteFile(active, []byte("18445\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ready(hc, 2, "", active, 18443); err == nil || !strings.Contains(err.Error(), "waiting for the handoff") {
		t.Fatalf("redirect still on 18445: %v", err)
	}
	if err := os.WriteFile(active, []byte("18443\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ready(hc, 2, "", active, 18443); err != nil {
		t.Fatalf("redirect back on 18443: %v", err)
	}
}

// A pod that took the handoff pair beside a serving pod is not ready while node-agent's active port is missing: the
// redirect may still be on the other pod. 18443, then missing, then 18445.
func TestReadyPending(t *testing.T) {
	dir := t.TempDir()
	active, ports := filepath.Join(dir, "active-port"), filepath.Join(dir, "ports.json")
	if err := os.WriteFile(active, []byte("18443\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, err := color(ports, active, 18443, 18444, 18445, 18446, "pod-2"); err != nil || p.Listener != 18445 {
		t.Fatalf("color = %+v, %v", p, err)
	}
	hc := fakeAdmin(t, "2")
	if err := ready(hc, 2, ports, active, 18443); err == nil {
		t.Fatal("ready while node-agent redirects to 18443")
	}
	if err := os.Remove(active); err != nil {
		t.Fatal(err)
	}
	if err := ready(hc, 2, ports, active, 18443); err == nil || !strings.Contains(err.Error(), "waiting for node-agent's active port") {
		t.Fatalf("ready with the active port missing: %v", err)
	}
	if err := os.WriteFile(active, []byte("18445\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ready(hc, 2, ports, active, 18443); err != nil {
		t.Fatalf("after the move: %v", err)
	}
	// First install: no active file when the pod took its pair, so a missing file is ready.
	first := filepath.Join(dir, "first.json")
	if _, err := color(first, filepath.Join(dir, "none"), 18443, 18444, 18445, 18446, "pod-1"); err != nil {
		t.Fatal(err)
	}
	if err := ready(hc, 2, first, filepath.Join(dir, "none"), 18443); err != nil {
		t.Fatalf("first install: %v", err)
	}
}
