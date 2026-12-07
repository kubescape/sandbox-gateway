package captureconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/kubescape/sandbox-gateway/pkg/capture"
)

// DefaultCheckEvery is how often the processor looks at the file.
const DefaultCheckEvery = 5 * time.Second

// WriteFile writes c to path atomically: a reader sees the old file or the new one, never part of one.
func WriteFile(path string, c capture.Config) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".capture-config-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }() // a no-op once renamed
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Watcher keeps Target at the policy built from the capture config file at
// Path. A missing file records nothing until it appears; a file that does not
// parse keeps the last good policy. A transaction keeps the policy it began with.
type Watcher struct {
	Path   string
	Every  time.Duration                        // 0 is DefaultCheckEvery
	Build  func(capture.Config) *capture.Policy // nil is capture.NewPolicy with the default mask
	Target *atomic.Pointer[capture.Policy]
	Log    *slog.Logger

	last              *capture.Config
	reloads, failures atomic.Int64
	lastErr           lastError
}

// Load reads the file once. Only a file that exists and does not parse is an error.
func (w *Watcher) Load() error {
	changed, err := w.check()
	if err != nil {
		return err
	}
	if !changed {
		logger(w.Log).Warn("no capture config yet; recording nothing until it appears", "path", w.Path)
	}
	return nil
}

// Run checks the file every Every until ctx ends.
func (w *Watcher) Run(ctx context.Context) {
	every := w.Every
	if every <= 0 {
		every = DefaultCheckEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		changed, err := w.check()
		if w.lastErr.set(err) && err != nil { // logged once per distinct error
			logger(w.Log).Warn("capture config not reloaded; keeping the last good one", "path", w.Path, "error", err)
		}
		if err != nil {
			w.failures.Add(1)
		}
		if changed {
			w.reloads.Add(1)
			logger(w.Log).Info("capture config reloaded", "path", w.Path)
		}
	}
}

// check reads the file and swaps the policy when the config changed.
func (w *Watcher) check() (bool, error) {
	f, err := os.Open(w.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	c, err := capture.ParseConfig(io.LimitReader(f, MaxBodyBytes))
	if err != nil {
		return false, fmt.Errorf("%s: %w", w.Path, err)
	}
	if w.last != nil && reflect.DeepEqual(*w.last, c) {
		return false, nil
	}
	if w.Build != nil {
		w.Target.Store(w.Build(c))
	} else {
		w.Target.Store(capture.NewPolicy(c, nil))
	}
	w.last = &c
	return true, nil
}

// Stats is the watcher's state for the debug server.
func (w *Watcher) Stats() map[string]any {
	return map[string]any{"path": w.Path, "loaded": w.Target.Load() != nil, "reloads": w.reloads.Load(), "failures": w.failures.Load(), "last_error": w.lastErr.get()}
}
