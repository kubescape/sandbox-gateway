package conntable

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// fakeMap is an in-memory pinned map.
type fakeMap struct {
	id         uint64
	key, value uint32
	entries    map[string][]byte
	closed     bool
}

func (m *fakeMap) KeySize() uint32     { return m.key }
func (m *fakeMap) ValueSize() uint32   { return m.value }
func (m *fakeMap) ID() (uint64, error) { return m.id, nil }
func (m *fakeMap) Close() error        { m.closed = true; return nil }

func (m *fakeMap) Lookup(key []byte) ([]byte, bool, error) {
	if len(key) != int(m.key) {
		return nil, false, errors.New("wrong key size")
	}
	v, ok := m.entries[string(key)]
	return v, ok, nil
}

// fakePins is a bpffs directory: each load returns a fresh handle to the map
// pinned at that path, as LoadPinnedMap does.
type fakePins struct {
	mu     sync.Mutex
	pins   map[string]*fakeMap
	loads  int
	opened []*fakeMap
}

func (f *fakePins) load(path string) (mapHandle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loads++
	m, ok := f.pins[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	h := &fakeMap{id: m.id, key: m.key, value: m.value, entries: m.entries}
	f.opened = append(f.opened, h)
	return h, nil
}

func (f *fakePins) pin(name string, m *fakeMap) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pins["/pins/"+name] = m
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

var (
	testConn    = Conn{CgroupID: 77, PID: 1234, BindingID: 3, OrigDst: netip.MustParseAddrPort("160.79.104.10:443")}
	testBinding = Binding{BindingID: 3, Posture: PostureDeny, Gate: GateRedirecting}
)

func connsMap(id uint64, keySize uint32, entries map[Key]Conn) *fakeMap {
	m := &fakeMap{id: id, key: keySize, value: ConnValueSize, entries: map[string][]byte{}}
	for k, c := range entries {
		kb, err := k.bytes(keySize)
		if err != nil {
			panic(err)
		}
		m.entries[string(kb)] = encodeConn(c)
	}
	return m
}

func bindingsMap(id uint64) *fakeMap {
	return &fakeMap{id: id, key: BindingKeySize, value: BindingValueSize, entries: map[string][]byte{
		string(binary.NativeEndian.AppendUint64(nil, testConn.CgroupID)): encodeBinding(testBinding),
	}}
}

func newFake(t *testing.T, conns *fakeMap) (*pinned, *fakePins, *fakeClock, *bytes.Buffer) {
	t.Helper()
	pins := &fakePins{pins: map[string]*fakeMap{}}
	pins.pin("conns", conns)
	pins.pin("bindings", bindingsMap(100))
	clock := &fakeClock{t: time.Unix(1000, 0)}
	var logs bytes.Buffer
	p, err := openPinned("/pins", pins.load, clock.now, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return p, pins, clock, &logs
}

func key(t *testing.T, src string, listener uint16) Key {
	t.Helper()
	k, err := ParseKey(src)
	if err != nil {
		t.Fatal(err)
	}
	k.Listener = listener
	return k
}

// Today's node-agent: an 18-byte key, the listener is not part of it.
func TestV1Lookup(t *testing.T) {
	p, _, _, _ := newFake(t, connsMap(1, ConnKeySizeV1, map[Key]Conn{key(t, "10.0.0.5:4242", 0): testConn}))
	for _, listener := range []uint16{0, 18443, 18445} {
		if got, ok, err := p.Conn(key(t, "10.0.0.5:4242", listener)); err != nil || !ok || got != testConn {
			t.Fatalf("listener %d: %+v %v %v, want %+v", listener, got, ok, err, testConn)
		}
	}
	if _, ok, err := p.Conn(key(t, "10.0.0.5:4243", 18443)); err != nil || ok {
		t.Fatalf("another port matched: %v %v", ok, err)
	}
	if got, ok, err := p.Binding(77); err != nil || !ok || got != testBinding {
		t.Fatalf("Binding = %+v %v %v", got, ok, err)
	}
}

// Review focus: one pod source port to both listeners keeps both destinations.
func TestV2LookupByListener(t *testing.T) {
	other := testConn
	other.OrigDst = netip.MustParseAddrPort("10.9.9.9:443")
	p, _, _, _ := newFake(t, connsMap(1, ConnKeySizeV2, map[Key]Conn{
		key(t, "10.0.0.5:4242", 18443): testConn,
		key(t, "10.0.0.5:4242", 18445): other,
	}))
	if got, ok, err := p.Conn(key(t, "10.0.0.5:4242", 18443)); err != nil || !ok || got != testConn {
		t.Fatalf("18443: %+v %v %v", got, ok, err)
	}
	if got, ok, err := p.Conn(key(t, "10.0.0.5:4242", 18445)); err != nil || !ok || got != other {
		t.Fatalf("18445: %+v %v %v", got, ok, err)
	}
	if _, ok, err := p.Conn(key(t, "10.0.0.5:4242", 0)); err != nil || ok {
		t.Fatalf("no listener matched: %v %v", ok, err)
	}
}

// node-agent drops the 18-byte map and pins a 20-byte one while the processor runs.
func TestRepinSwap(t *testing.T) {
	p, pins, clock, logs := newFake(t, connsMap(1, ConnKeySizeV1, map[Key]Conn{key(t, "10.0.0.5:4242", 0): testConn}))
	old := pins.opened[0]
	pins.pin("conns", connsMap(2, ConnKeySizeV2, map[Key]Conn{key(t, "10.0.0.5:5000", 18443): testConn}))

	// Within the second the old map is still read.
	clock.t = clock.t.Add(RecheckEvery - time.Millisecond)
	if _, ok, err := p.Conn(key(t, "10.0.0.5:4242", 18443)); err != nil || !ok {
		t.Fatalf("old map before the recheck: %v %v", ok, err)
	}
	clock.t = clock.t.Add(time.Millisecond)
	if got, ok, err := p.Conn(key(t, "10.0.0.5:5000", 18443)); err != nil || !ok || got != testConn {
		t.Fatalf("new map: %+v %v %v", got, ok, err)
	}
	if _, ok, _ := p.Conn(key(t, "10.0.0.5:4242", 18443)); ok {
		t.Fatal("still reading the old map")
	}
	if p.Repins() != 1 || !old.closed || !bytes.Contains(logs.Bytes(), []byte("pinned again")) {
		t.Fatalf("repins %d, old closed %v, logs %q", p.Repins(), old.closed, logs)
	}
	// The same pins again: no swap, the extra handles are closed.
	clock.t = clock.t.Add(RecheckEvery)
	if _, ok, err := p.Conn(key(t, "10.0.0.5:5000", 18443)); err != nil || !ok {
		t.Fatalf("after an unchanged recheck: %v %v", ok, err)
	}
	if p.Repins() != 1 {
		t.Fatalf("repins %d after an unchanged recheck, want 1", p.Repins())
	}
	for _, h := range pins.opened[len(pins.opened)-2:] {
		if !h.closed {
			t.Fatal("an unchanged recheck leaked a handle")
		}
	}
}

// A pin dropped and not yet pinned again keeps the open maps.
func TestRepinMissingKeepsMaps(t *testing.T) {
	p, pins, clock, _ := newFake(t, connsMap(1, ConnKeySizeV1, map[Key]Conn{key(t, "10.0.0.5:4242", 0): testConn}))
	delete(pins.pins, "/pins/conns")
	clock.t = clock.t.Add(RecheckEvery)
	if _, ok, err := p.Conn(key(t, "10.0.0.5:4242", 0)); err != nil || !ok {
		t.Fatalf("missing pin: %v %v", ok, err)
	}
	if p.Repins() != 0 {
		t.Fatal("counted a repin")
	}
}

// Review focus: a layout that is neither v1 nor v2 is never read.
func TestUnknownSizeRefused(t *testing.T) {
	pins := &fakePins{pins: map[string]*fakeMap{}}
	pins.pin("bindings", bindingsMap(100))
	for _, bad := range []*fakeMap{
		{id: 1, key: 24, value: ConnValueSize},
		{id: 1, key: ConnKeySizeV2, value: 48},
	} {
		pins.pin("conns", bad)
		if _, err := openPinned("/pins", pins.load, time.Now, slog.New(slog.NewTextHandler(io.Discard, nil))); !errors.Is(err, errLayout) {
			t.Fatalf("Open accepted key %d value %d: %v", bad.key, bad.value, err)
		}
	}

	p, pins, clock, logs := newFake(t, connsMap(1, ConnKeySizeV1, map[Key]Conn{key(t, "10.0.0.5:4242", 0): testConn}))
	old := pins.opened[0]
	pins.pin("conns", &fakeMap{id: 2, key: 24, value: ConnValueSize, entries: map[string][]byte{}})
	clock.t = clock.t.Add(RecheckEvery)
	for range 2 {
		if _, ok, err := p.Conn(key(t, "10.0.0.5:4242", 0)); !errors.Is(err, errLayout) || ok {
			t.Fatalf("Conn on a refused layout: %v %v", ok, err)
		}
		if _, _, err := p.Binding(77); !errors.Is(err, errLayout) {
			t.Fatalf("Binding on a refused layout: %v", err)
		}
	}
	if old.closed || p.Repins() != 0 || bytes.Count(logs.Bytes(), []byte("cannot read")) != 1 {
		t.Fatalf("old closed %v, repins %d, logs %q", old.closed, p.Repins(), logs)
	}
	// node-agent pins a readable map: lookups work again.
	pins.pin("conns", connsMap(3, ConnKeySizeV2, map[Key]Conn{key(t, "10.0.0.5:4242", 18443): testConn}))
	clock.t = clock.t.Add(RecheckEvery)
	if _, ok, err := p.Conn(key(t, "10.0.0.5:4242", 18443)); err != nil || !ok {
		t.Fatalf("after a readable map: %v %v", ok, err)
	}
}

func TestRecheckRateLimited(t *testing.T) {
	p, pins, clock, _ := newFake(t, connsMap(1, ConnKeySizeV1, nil))
	base := pins.loads
	for range 100 {
		_, _, _ = p.Conn(key(t, "10.0.0.5:4242", 0))
		_, _, _ = p.Binding(77)
		clock.t = clock.t.Add(5 * time.Millisecond)
	}
	// 500ms: no recheck yet.
	if pins.loads != base {
		t.Fatalf("%d loads within the first second", pins.loads-base)
	}
	for range 300 {
		_, _, _ = p.Conn(key(t, "10.0.0.5:4242", 0))
		clock.t = clock.t.Add(5 * time.Millisecond)
	}
	// Up to 1.995s: one recheck of both pins.
	if got := pins.loads - base; got != 2 {
		t.Fatalf("%d loads before two seconds, want 2", got)
	}
	_, _, _ = p.Conn(key(t, "10.0.0.5:4242", 0))
	if got := pins.loads - base; got != 4 {
		t.Fatalf("%d loads at two seconds, want 4", got)
	}
}

// Lookups from many goroutines while the maps are swapped.
func TestRepinConcurrent(t *testing.T) {
	pins := &fakePins{pins: map[string]*fakeMap{}}
	pins.pin("conns", connsMap(1, ConnKeySizeV1, map[Key]Conn{key(t, "10.0.0.5:4242", 0): testConn}))
	pins.pin("bindings", bindingsMap(100))
	var mu sync.Mutex
	now := time.Unix(1000, 0)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); now = now.Add(10 * time.Millisecond); return now }
	p, err := openPinned("/pins", pins.load, clock, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 500 {
				if g == 0 && i%50 == 0 {
					pins.pin("conns", connsMap(uint64(2+i), ConnKeySizeV2, map[Key]Conn{key(t, "10.0.0.5:4242", 18443): testConn}))
				}
				if _, _, err := p.Conn(key(t, "10.0.0.5:4242", 18443)); err != nil {
					t.Error(err)
					return
				}
				if _, _, err := p.Binding(77); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if p.Repins() == 0 {
		t.Fatal("no repin seen")
	}
}
