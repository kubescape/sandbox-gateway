package handoff

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestListenerFromPortsFile(t *testing.T) {
	dir := t.TempDir()
	ports := filepath.Join(dir, "ports.json")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// No file: the configured port.
	l := NewListener(ports, 18443, log)
	if err := l.Load(); err != nil || l.Port() != 18443 {
		t.Fatalf("no file: %d %v", l.Port(), err)
	}
	// The pod took color B.
	if _, err := Claim(ports, writeActive(t, dir, "18443"), colorA, colorB, "uid", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := l.Load(); err != nil || l.Port() != 18445 {
		t.Fatalf("color B: %d %v", l.Port(), err)
	}
	// A broken file keeps the port.
	if err := os.WriteFile(ports, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := l.Load(); err == nil || l.Port() != 18445 {
		t.Fatalf("broken file: %d %v", l.Port(), err)
	}
	// No path: never reads.
	if l := NewListener("", 18443, log); l.Load() != nil || l.Port() != 18443 {
		t.Fatal("empty path")
	}
}

func TestListenerRunFollowsChange(t *testing.T) {
	dir := t.TempDir()
	ports := filepath.Join(dir, "ports.json")
	l := NewListener(ports, 18443, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.Run(ctx, time.Millisecond); close(done) }()
	defer func() { cancel(); <-done }()
	if _, err := Claim(ports, writeActive(t, dir, "18443"), colorA, colorB, "uid", time.Now()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for l.Port() != 18445 {
		if time.Now().After(deadline) {
			t.Fatalf("port %d, want 18445", l.Port())
		}
		time.Sleep(time.Millisecond)
	}
}
