package conntable

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// RecheckEvery is how often a lookup checks whether node-agent re-pinned the maps.
const RecheckEvery = time.Second

// RepinCounter is implemented by a Table that follows re-pinned maps.
type RepinCounter interface {
	// Repins is how many times the table moved to maps node-agent pinned again.
	Repins() uint64
}

// mapHandle is one open pinned map; the Linux build wraps *ebpf.Map.
type mapHandle interface {
	KeySize() uint32
	ValueSize() uint32
	// ID is the kernel's map id; a map pinned again has a new one.
	ID() (uint64, error)
	// Lookup returns the value of key; ok is false when there is none.
	Lookup(key []byte) (val []byte, ok bool, err error)
	Close() error
}

type loadFunc func(path string) (mapHandle, error)

// errLayout marks a pinned map this package would misread.
var errLayout = errors.New("conntable: unsupported map layout")

// pinned reads node-agent's maps and follows them when node-agent pins new ones.
type pinned struct {
	connsPath, bindingsPath string
	load                    loadFunc
	now                     func() time.Time
	log                     *slog.Logger

	mu                  sync.RWMutex
	conns, bindings     mapHandle
	connsID, bindingsID uint64
	refused             error // the pins now have a layout this package cannot read

	checkMu     sync.Mutex
	nextCheck   time.Time
	loadFailing bool

	repins atomic.Uint64
}

func openPinned(dir string, load loadFunc, now func() time.Time, log *slog.Logger) (*pinned, error) {
	p := &pinned{
		connsPath: filepath.Join(dir, "conns"), bindingsPath: filepath.Join(dir, "bindings"),
		load: load, now: now, log: log,
	}
	var err error
	if p.conns, p.bindings, p.connsID, p.bindingsID, err = p.loadPair(); err != nil {
		return nil, err
	}
	p.nextCheck = now().Add(RecheckEvery)
	return p, nil
}

// loadPair opens both pins and checks their layouts.
func (p *pinned) loadPair() (conns, bindings mapHandle, connsID, bindingsID uint64, err error) {
	conns, connsID, err = p.loadOne(p.connsPath, func(k, v uint32) bool {
		return (k == ConnKeySizeV1 || k == ConnKeySizeV2) && v == ConnValueSize
	})
	if err != nil {
		return nil, nil, 0, 0, err
	}
	bindings, bindingsID, err = p.loadOne(p.bindingsPath, func(k, v uint32) bool {
		return k == BindingKeySize && v == BindingValueSize
	})
	if err != nil {
		_ = conns.Close()
		return nil, nil, 0, 0, err
	}
	return conns, bindings, connsID, bindingsID, nil
}

func (p *pinned) loadOne(path string, fits func(key, value uint32) bool) (mapHandle, uint64, error) {
	m, err := p.load(path)
	if err != nil {
		return nil, 0, fmt.Errorf("conntable: open %s: %w", path, err)
	}
	if !fits(m.KeySize(), m.ValueSize()) {
		k, v := m.KeySize(), m.ValueSize()
		_ = m.Close()
		return nil, 0, fmt.Errorf("%w: %s has key %d and value %d bytes", errLayout, path, k, v)
	}
	id, err := m.ID()
	if err != nil {
		_ = m.Close()
		return nil, 0, fmt.Errorf("conntable: map id of %s: %w", path, err)
	}
	return m, id, nil
}

// maybeRecheck rechecks the pins at most once per RecheckEvery; other lookups do not wait for it.
func (p *pinned) maybeRecheck() {
	if !p.checkMu.TryLock() {
		return
	}
	defer p.checkMu.Unlock()
	now := p.now()
	if now.Before(p.nextCheck) {
		return
	}
	p.nextCheck = now.Add(RecheckEvery)
	p.recheck()
}

func (p *pinned) recheck() {
	conns, bindings, connsID, bindingsID, err := p.loadPair()
	if errors.Is(err, errLayout) {
		p.mu.Lock()
		first := p.refused == nil
		p.refused = err
		p.mu.Unlock()
		if first {
			p.log.Error("connection tables pinned again with a layout this processor cannot read; lookups fail until it can", "error", err)
		}
		return
	}
	if err != nil {
		// node-agent is between dropping and pinning; keep the open maps and try again.
		if !p.loadFailing {
			p.log.Warn("cannot reopen the connection tables; keeping the open ones", "error", err)
			p.loadFailing = true
		}
		return
	}
	p.loadFailing = false
	p.mu.Lock()
	moved := connsID != p.connsID || bindingsID != p.bindingsID
	stale := []mapHandle{conns, bindings}
	if moved {
		stale = []mapHandle{p.conns, p.bindings}
		p.conns, p.bindings, p.connsID, p.bindingsID = conns, bindings, connsID, bindingsID
	}
	wasRefused := p.refused != nil
	p.refused = nil
	p.mu.Unlock()
	// No lookup holds a stale handle once the lock is released.
	for _, m := range stale {
		_ = m.Close()
	}
	if moved {
		p.repins.Add(1)
		p.log.Warn("connection tables pinned again; reading the new maps",
			"conns_key_bytes", conns.KeySize(), "conns_map_id", connsID, "bindings_map_id", bindingsID)
	} else if wasRefused {
		p.log.Info("connection tables readable again")
	}
}

func (p *pinned) Repins() uint64 { return p.repins.Load() }

func (p *pinned) Conn(k Key) (Conn, bool, error) {
	p.maybeRecheck()
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.refused != nil {
		return Conn{}, false, p.refused
	}
	key, err := k.bytes(p.conns.KeySize())
	if err != nil {
		return Conn{}, false, err
	}
	val, ok, err := p.conns.Lookup(key)
	if err != nil {
		return Conn{}, false, fmt.Errorf("conntable: conns lookup: %w", err)
	}
	if !ok {
		return Conn{}, false, nil
	}
	c, err := decodeConn(val)
	return c, err == nil, err
}

func (p *pinned) Binding(cgroupID uint64) (Binding, bool, error) {
	p.maybeRecheck()
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.refused != nil {
		return Binding{}, false, p.refused
	}
	key := binary.NativeEndian.AppendUint64(nil, cgroupID)
	val, ok, err := p.bindings.Lookup(key)
	if err != nil {
		return Binding{}, false, fmt.Errorf("conntable: bindings lookup: %w", err)
	}
	if !ok {
		return Binding{}, false, nil
	}
	b, err := decodeBinding(val)
	return b, err == nil, err
}
