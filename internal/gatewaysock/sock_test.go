package gatewaysock

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/envoyadmin"
)

func TestCerts(t *testing.T) {
	until := time.Date(2026, 11, 24, 15, 0, 0, 0, time.UTC)
	state := Certs{CanDecrypt: true, DecryptValidUntil: &until, RootFingerprint: "ab12"}
	h := &Handler{Certs: func() Certs { return state }}
	srv := httptest.NewServer(h.Mux())
	defer srv.Close()
	get := func() string {
		resp, err := http.Get(srv.URL + "/healthz/certs")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		b := make([]byte, 512)
		n, _ := resp.Body.Read(b)
		return strings.TrimSpace(string(b[:n]))
	}
	if got, want := get(), `{"canDecrypt":true,"decryptValidUntil":"2026-11-24T15:00:00Z","rootFingerprint":"ab12"}`; got != want {
		t.Fatalf("body = %s\nwant   %s", got, want)
	}
	// No intermediate: still 200, and the body says the node cannot decrypt.
	started := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	state = Certs{CanDecrypt: true, RootFingerprint: "ab12", StartedAt: &started, PodUID: "pod-1"}
	if got, want := get(), `{"canDecrypt":true,"rootFingerprint":"ab12","startedAt":"2026-12-21T09:00:00Z","podUID":"pod-1"}`; got != want {
		t.Fatalf("body = %s\nwant   %s", got, want)
	}
	// node-agent binds a pod with only policies without an http section when this is set.
	state = Certs{CanDecrypt: true, RootFingerprint: "ab12", PolicyWithoutHTTP: true}
	if got, want := get(), `{"canDecrypt":true,"rootFingerprint":"ab12","policyWithoutHTTP":true}`; got != want {
		t.Fatalf("body = %s\nwant   %s", got, want)
	}
	state = Certs{}
	if got, want := get(), `{"canDecrypt":false,"rootFingerprint":""}`; got != want {
		t.Fatalf("body = %s\nwant   %s", got, want)
	}
	resp, err := http.Post(srv.URL+"/healthz/certs", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: status %d", resp.StatusCode)
	}
}

func TestNoSNIChainsAreRoutedOnlyWhenSet(t *testing.T) {
	posted := 0
	h := &Handler{NoSNIChains: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { posted++ })}
	srv := httptest.NewServer(h.Mux())
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/v1/nosni-chains", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || posted != 1 {
		t.Fatalf("status %d, handler called %d times", resp.StatusCode, posted)
	}
	if resp, err = http.Get(srv.URL + "/v1/nosni-chains"); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET: status %d", resp.StatusCode)
	}
	// Negative control: with no handler there is no route.
	off := httptest.NewServer((&Handler{}).Mux())
	defer off.Close()
	if resp, err = http.Post(off.URL+"/v1/nosni-chains", "application/json", strings.NewReader("{}")); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("without a handler: status %d", resp.StatusCode)
	}
}

// A redirect listener Envoy did not bind makes /healthz/certs answer 503, so node-agent never takes the pod as healthy.
func TestCertsNotReady(t *testing.T) {
	ready := errors.New("listener egress is not active")
	h := &Handler{Certs: func() Certs { return Certs{CanDecrypt: true} }, Ready: func(context.Context) error { return ready }}
	srv := httptest.NewServer(h.Mux())
	defer srv.Close()
	status := func() int {
		resp, err := http.Get(srv.URL + "/healthz/certs")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := status(); got != http.StatusServiceUnavailable {
		t.Fatalf("not ready: status %d, want 503", got)
	}
	ready = nil
	if got := status(); got != http.StatusOK {
		t.Fatalf("ready: status %d, want 200", got)
	}
}

// TestCertsAfterEnvoyRestart: once egress is gone from Envoy's admin answer (a replacement Envoy that serves only
// health), the very next probe fails; no earlier success is reused.
func TestCertsAfterEnvoyRestart(t *testing.T) {
	health := `{"name":"health","local_address":{"socket_address":{"port_value":18444}}}`
	egress := `,{"name":"egress","local_address":{"socket_address":{"port_value":18443}}}`
	var body atomic.Value
	body.Store(`{"listener_statuses":[` + health + egress + `]}`)
	mux := http.NewServeMux()
	mux.HandleFunc("/listeners", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body.Load().(string))) })
	sock := filepath.Join(t.TempDir(), "admin.sock")
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	admin := &http.Server{Handler: mux}
	go func() { _ = admin.Serve(lis) }()
	t.Cleanup(func() { _ = admin.Close() })
	check := &envoyadmin.ListenerCheck{Admin: envoyadmin.New(sock), Name: "egress", Port: 18443, Timeout: time.Second}
	srv := httptest.NewServer((&Handler{Ready: check.Check, Certs: func() Certs { return Certs{CanDecrypt: true} }}).Mux())
	defer srv.Close()
	status := func() int {
		resp, err := http.Get(srv.URL + "/healthz/certs")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := status(); got != http.StatusOK {
		t.Fatalf("egress active: status %d, want 200", got)
	}
	body.Store(`{"listener_statuses":[` + health + `]}`)
	if got := status(); got != http.StatusServiceUnavailable {
		t.Fatalf("next probe after egress went away: status %d, want 503", got)
	}
}
