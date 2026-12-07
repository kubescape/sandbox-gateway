package captureconfig

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/sandbox-gateway/pkg/capture"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

func newWatcher(t *testing.T) *Watcher {
	return &Watcher{
		Path:   filepath.Join(t.TempDir(), "capture-config.json"),
		Every:  5 * time.Millisecond,
		Target: new(atomic.Pointer[capture.Policy]),
	}
}

func level(w *Watcher) capture.Level { return w.Target.Load().Level("https", "api.anthropic.com", "/") }

func TestWatcherLoad(t *testing.T) {
	w := newWatcher(t)
	if err := w.Load(); err != nil || w.Target.Load() != nil {
		t.Fatalf("missing file: %v, policy %v", err, w.Target.Load())
	}
	for _, bad := range []string{`{"default_level":"full"}`, `{"defaultLevel":"header"}`, `{`} {
		write(t, w.Path, bad)
		if err := w.Load(); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
	write(t, w.Path, `{"defaultLevel":"full"}`)
	if err := w.Load(); err != nil || level(w) != capture.LevelFull {
		t.Fatalf("good file: %v, level %q", err, level(w))
	}
}

func TestWatcherBuildsWithTheGivenMask(t *testing.T) {
	w := newWatcher(t)
	var got capture.Config
	w.Build = func(c capture.Config) *capture.Policy { got = c; return capture.NewPolicy(c, nil) }
	write(t, w.Path, `{"defaultLevel":"headers","extraCredentialHeaders":["x-team-key"]}`)
	if err := w.Load(); err != nil {
		t.Fatal(err)
	}
	if len(got.ExtraCredentialHeaders) != 1 {
		t.Fatalf("Build got %+v", got)
	}
}

func TestWatcherReloads(t *testing.T) {
	w := newWatcher(t)
	if err := w.Load(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)

	// The file appears.
	must(t, WriteFile(w.Path, capture.Config{DefaultLevel: capture.LevelFull}))
	waitFor(t, func() bool { return w.Target.Load() != nil && level(w) == capture.LevelFull })

	// A file that does not parse keeps the last good policy and is counted.
	write(t, w.Path, `{"defaultLevel":"everything"}`)
	waitFor(t, func() bool { return w.Stats()["failures"].(int64) > 0 })
	if level(w) != capture.LevelFull || w.Stats()["last_error"] == "" {
		t.Fatalf("after a bad file: level %q, stats %v", level(w), w.Stats())
	}

	// A change swaps the policy.
	must(t, WriteFile(w.Path, capture.Config{DefaultLevel: capture.LevelHeaders}))
	waitFor(t, func() bool { return level(w) == capture.LevelHeaders })
	if w.Stats()["last_error"] != "" {
		t.Errorf("last error kept after a good file: %v", w.Stats())
	}

	// The same config written again is not a reload.
	reloads := w.Stats()["reloads"].(int64)
	before := w.Target.Load()
	must(t, WriteFile(w.Path, capture.Config{DefaultLevel: capture.LevelHeaders}))
	time.Sleep(50 * time.Millisecond)
	if w.Stats()["reloads"].(int64) != reloads || w.Target.Load() != before {
		t.Fatal("an unchanged config was reloaded")
	}

	// A removed file keeps the policy.
	must(t, os.Remove(w.Path))
	time.Sleep(50 * time.Millisecond)
	if level(w) != capture.LevelHeaders {
		t.Fatal("a removed file dropped the policy")
	}
}

// The node controller watches with OnChange only; it fires once per change.
func TestWatcherOnChangeFiresOncePerChange(t *testing.T) {
	var mu sync.Mutex
	var got []capture.Level
	w := &Watcher{Path: filepath.Join(t.TempDir(), "c.json"), Every: 5 * time.Millisecond, OnChange: func(c capture.Config) {
		mu.Lock()
		got = append(got, c.DefaultLevel)
		mu.Unlock()
	}}
	seen := func() []capture.Level { mu.Lock(); defer mu.Unlock(); return append([]capture.Level(nil), got...) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	must(t, WriteFile(w.Path, capture.Config{DefaultLevel: capture.LevelFull}))
	waitFor(t, func() bool { return len(seen()) == 1 })
	// Negative control: the same config again, and a bad file, call nothing.
	must(t, WriteFile(w.Path, capture.Config{DefaultLevel: capture.LevelFull}))
	write(t, w.Path, `{"defaultLevel":"everything"}`)
	waitFor(t, func() bool { return w.Stats()["failures"].(int64) > 0 })
	must(t, WriteFile(w.Path, capture.Config{DefaultLevel: capture.LevelHeaders}))
	waitFor(t, func() bool { return len(seen()) == 2 })
	if s := seen(); s[0] != capture.LevelFull || s[1] != capture.LevelHeaders {
		t.Fatalf("OnChange saw %v", s)
	}
	if w.Stats()["loaded"] != true {
		t.Fatalf("stats %v", w.Stats())
	}
}

// Readers never see part of a file: each read parses, while the writer keeps replacing it.
func TestWriteFileIsAtomic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture-config.json")
	big := capture.Config{DefaultLevel: capture.LevelFull}
	for i := range 2000 {
		big.Rules = append(big.Rules, capture.Rule{Host: strings.Repeat("a", i%50) + ".example", Level: capture.LevelHeaders})
	}
	must(t, WriteFile(path, capture.Config{}))
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			c := capture.Config{}
			if i%2 == 0 {
				c = big
			}
			if err := WriteFile(path, c); err != nil {
				t.Error(err)
				return
			}
		}
	})
	for range 300 {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = capture.ParseConfig(f)
		f.Close()
		if err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("a reader saw part of a file: %v", err)
		}
	}
	close(stop)
	wg.Wait()
}

// Run with -race: transactions begin and record while the policy is swapped.
// Each keeps the level it began with.
func TestReloadRace(t *testing.T) {
	w := newWatcher(t)
	w.Every = time.Millisecond
	must(t, WriteFile(w.Path, capture.Config{DefaultLevel: capture.LevelFull}))
	must(t, w.Load())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		levels := []capture.Level{capture.LevelHeaders, capture.LevelFull, capture.LevelNone}
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if err := WriteFile(w.Path, capture.Config{DefaultLevel: levels[i%3]}); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(time.Millisecond)
		}
	})
	for g := range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				r := w.Target.Load().Begin("t", "https", "api.anthropic.com", "POST", "/", plugin.Workload{Pod: "p"})
				for range 3 {
					r.Body(capture.Request, []byte("chunk"), false)
				}
				r.Body(capture.Request, nil, true)
				tx, ok := r.Finish()
				if !ok {
					continue
				}
				bodies := 0
				for _, f := range tx.Fragments {
					if f.Part == capture.Body {
						bodies++
					}
				}
				if (tx.Level == capture.LevelFull) != (bodies == 4) {
					t.Errorf("goroutine %d: level %q recorded %d body fragments", g, tx.Level, bodies)
					return
				}
			}
		})
	}
	waitFor(t, func() bool { return w.Stats()["reloads"].(int64) >= 20 })
	close(stop)
	wg.Wait()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type countHandler struct {
	slog.Handler
	n *atomic.Int64
}

func (countHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h countHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelWarn && strings.Contains(r.Message, "no capture config file") {
		h.n.Add(1)
	}
	return nil
}

// A missing file is warned about again while it stays missing, but not on every check.
func TestWatcherRewarnsWhileMissing(t *testing.T) {
	var n atomic.Int64
	w := newWatcher(t)
	w.Every, w.MissingWarn = time.Millisecond, 40*time.Millisecond
	w.Log = slog.New(countHandler{slog.DiscardHandler, &n})
	must(t, w.Load())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	time.Sleep(400 * time.Millisecond)
	cancel()
	if got := n.Load(); got < 3 || got > 15 { // about 10; every 1ms check would be hundreds
		t.Fatalf("%d warnings in 400ms with one per 40ms", got)
	}
}
