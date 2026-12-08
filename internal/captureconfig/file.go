package captureconfig

import (
	"bytes"
	"cmp"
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

// Defaults for the Watcher.
const (
	DefaultCheckEvery  = 5 * time.Second
	DefaultMissingWarn = 5 * time.Minute
)

// WriteFile writes c to path atomically, refusing one the Watcher could not read.
func WriteFile(path string, c capture.Config) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(c); err != nil {
		return err
	}
	b := buf.Bytes()
	if len(b) > MaxBodyBytes {
		return fmt.Errorf("capture config encodes to %d bytes, over %d", len(b), MaxBodyBytes)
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

// Watcher keeps Target at the policy from the file at Path, keeping the last good one on errors.
type Watcher struct {
	Path        string
	Every       time.Duration                        // 0 is DefaultCheckEvery
	MissingWarn time.Duration                        // re-warn while the file is missing; 0 is DefaultMissingWarn
	Build       func(capture.Config) *capture.Policy // nil is capture.NewPolicy with the default mask
	Target      *atomic.Pointer[capture.Policy]      // nil: no policy is built
	OnChange    func(capture.Config)                 // called after each change; may be nil
	Log         *slog.Logger

	last              *capture.Config
	loaded            atomic.Bool
	reloads, failures atomic.Int64
	lastErr           lastError
	warnedMissing     time.Time
}

// Load reads the file once. Only a file that exists and does not parse is an error.
func (w *Watcher) Load() error {
	_, err := w.check()
	return err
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
		w.warnMissing()
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	w.warnedMissing = time.Time{}
	b, err := io.ReadAll(io.LimitReader(f, MaxBodyBytes+1))
	if err != nil {
		return false, err
	}
	if len(b) > MaxBodyBytes {
		return false, fmt.Errorf("%s: over %d bytes", w.Path, MaxBodyBytes)
	}
	c, err := capture.ParseConfig(bytes.NewReader(b))
	if err != nil {
		return false, fmt.Errorf("%s: %w", w.Path, err)
	}
	if w.last != nil && reflect.DeepEqual(*w.last, c) {
		return false, nil
	}
	switch {
	case w.Target == nil:
	case w.Build != nil:
		w.Target.Store(w.Build(c))
	default:
		w.Target.Store(capture.NewPolicy(c, nil))
	}
	w.last = &c
	w.loaded.Store(true)
	if w.OnChange != nil {
		w.OnChange(c)
	}
	return true, nil
}

// warnMissing logs a missing file at most once per MissingWarn.
func (w *Watcher) warnMissing() {
	every := cmp.Or(max(w.MissingWarn, 0), DefaultMissingWarn)
	if !w.warnedMissing.IsZero() && time.Since(w.warnedMissing) < every {
		return
	}
	w.warnedMissing = time.Now()
	if w.last == nil {
		logger(w.Log).Warn("no capture config file yet; waiting for it", "path", w.Path)
	} else {
		logger(w.Log).Warn("capture config file missing; keeping the last good one", "path", w.Path)
	}
}

// Stats is the watcher's state for the debug server.
func (w *Watcher) Stats() map[string]any {
	return map[string]any{"path": w.Path, "loaded": w.loaded.Load(), "reloads": w.reloads.Load(), "failures": w.failures.Load(), "last_error": w.lastErr.get()}
}
