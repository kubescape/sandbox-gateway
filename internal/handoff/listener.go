package handoff

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"sync/atomic"
	"time"
)

// Listener is the listener port of this pod for the processor: the one in its
// ports file, or the configured port while there is no file (no handoff).
type Listener struct {
	path     string
	fallback uint16
	log      *slog.Logger
	port     atomic.Uint32
	failing  bool
}

// NewListener follows path; an empty path is always fallback.
func NewListener(path string, fallback uint16, log *slog.Logger) *Listener {
	l := &Listener{path: path, fallback: fallback, log: log}
	l.port.Store(uint32(fallback))
	return l
}

// Port is the listener port the pod's connections arrive on.
func (l *Listener) Port() uint16 { return uint16(l.port.Load()) }

// Load reads the file once. A missing file keeps the current port; an
// unreadable one returns the error and keeps it too.
func (l *Listener) Load() error {
	if l.path == "" {
		return nil
	}
	p, err := Load(l.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if old := l.Port(); old != p.Listener {
		l.port.Store(uint32(p.Listener))
		l.log.Info("listener port from the ports file", "path", l.path, "port", p.Listener, "was", old)
	}
	return nil
}

// LoadInitial is Load at start: a configured file must be there and readable, since the processor serves the
// listener the node controller claimed (an empty path keeps the configured port).
func (l *Listener) LoadInitial() error {
	if l.path == "" {
		return nil
	}
	p, err := Load(l.path) // read once: a file gone between two reads must not keep the fallback
	if err != nil {
		return err
	}
	if p.Listener != l.Port() {
		l.port.Store(uint32(p.Listener))
		l.log.Info("listener port from the ports file", "path", l.path, "port", p.Listener)
	}
	return nil
}

// Run reloads the file every interval until ctx ends.
func (l *Listener) Run(ctx context.Context, every time.Duration) {
	if l.path == "" {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := l.Load(); err != nil {
			if !l.failing {
				l.log.Warn("cannot read the ports file; keeping the listener port", "error", err, "port", l.Port())
			}
			l.failing = true
		} else {
			l.failing = false
		}
	}
}
