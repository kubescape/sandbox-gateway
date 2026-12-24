//go:build linux

package conntable

import (
	"errors"
	"log/slog"
	"time"

	"github.com/cilium/ebpf"
)

// Open opens the conns and bindings maps pinned under dir, read-only. It
// fails if either is missing or does not have this package's layout, so a
// processor never runs against tables it would misread. Lookups follow maps
// node-agent pins again; they log through slog's default logger.
func Open(dir string) (Table, error) {
	return openPinned(dir, loadEBPF, time.Now, slog.Default())
}

type ebpfMap struct{ m *ebpf.Map }

func loadEBPF(path string) (mapHandle, error) {
	m, err := ebpf.LoadPinnedMap(path, &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	return ebpfMap{m}, nil
}

func (e ebpfMap) KeySize() uint32   { return e.m.KeySize() }
func (e ebpfMap) ValueSize() uint32 { return e.m.ValueSize() }
func (e ebpfMap) Close() error      { return e.m.Close() }

func (e ebpfMap) ID() (uint64, error) {
	info, err := e.m.Info()
	if err != nil {
		return 0, err
	}
	id, ok := info.ID()
	if !ok {
		return 0, errors.New("the kernel does not report map ids")
	}
	return uint64(id), nil
}

func (e ebpfMap) Lookup(key []byte) ([]byte, bool, error) {
	val := make([]byte, e.m.ValueSize())
	if err := e.m.Lookup(key, &val); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return val, true, nil
}
