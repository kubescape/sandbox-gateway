package ads

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"

	"github.com/kubescape/sandbox-gateway/internal/ca"
)

// hookLeaves runs before once, inside the next Leaf call, before it mints.
type hookLeaves struct {
	*ca.Authority
	before func()
}

func (h *hookLeaves) Leaf(name string) (ca.Leaf, error) {
	if f := h.before; f != nil {
		h.before = nil
		f()
	}
	return h.Authority.Leaf(name)
}

// heldMatchesCached fails when the authority holds a leaf the minter does not track.
func heldMatchesCached(t *testing.T, m *Minter, a *ca.Authority) {
	t.Helper()
	var cached []string
	for _, n := range m.Names() {
		cached = append(cached, strings.ToLower(n))
	}
	held := a.Held()
	sort.Strings(held)
	if !slices.Equal(held, cached) {
		t.Fatalf("authority holds %v, minter caches %v", held, cached)
	}
}

func TestASweepDuringCurrentLeavesNoOrphan(t *testing.T) {
	clk := newClock()
	m, a := newTestMinter(t, clk, MinterConfig{IdleAfter: 10 * time.Minute})
	h := &hookLeaves{Authority: a}
	m.leaves = h
	if _, err := m.Get(context.Background(), "a.example.com"); err != nil {
		t.Fatal(err)
	}
	clk.add(10 * time.Minute)
	h.before = func() { m.Sweep() } // released between the check and the mint
	if _, ok, _ := m.Current("a.example.com"); ok {
		t.Fatal("Current answered for a name released under it")
	}
	heldMatchesCached(t, m, a)
	// Negative control: with no sweep in between the name stays, and is held.
	if _, err := m.Get(context.Background(), "b.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := m.Current("b.example.com"); !ok {
		t.Fatal("a cached name was lost")
	}
	heldMatchesCached(t, m, a)
}

func TestASweepDuringACachedGetLeavesNoOrphan(t *testing.T) {
	clk := newClock()
	m, a := newTestMinter(t, clk, MinterConfig{IdleAfter: 10 * time.Minute})
	h := &hookLeaves{Authority: a}
	m.leaves = h
	if _, err := m.Get(context.Background(), "a.example.com"); err != nil {
		t.Fatal(err)
	}
	// The cached branch marks the name used, so it goes idle only in the gap.
	h.before = func() {
		clk.add(10 * time.Minute)
		if gone := m.Sweep(); len(gone) != 1 {
			t.Errorf("swept %v", gone)
		}
	}
	if _, err := m.Get(context.Background(), "a.example.com"); err != nil {
		t.Fatal(err)
	}
	// The name came back as a new one, so the leaf it holds is tracked.
	if !slices.Equal(m.Names(), []string{"a.example.com"}) {
		t.Fatalf("names %v", m.Names())
	}
	heldMatchesCached(t, m, a)
}

func TestARemovalIsNeverOvertakenByAFreshLeaf(t *testing.T) {
	r := newRig(t, MinterConfig{IdleAfter: 10 * time.Minute})
	e := r.connect(t)
	const name = "a.example.com"
	e.ask(name)
	e.answers(time.Second, name)
	var wg sync.WaitGroup
	var got *stream
	onRemove = func(st *stream, names []string) {
		if !slices.Contains(names, name) {
			return
		}
		got = st
		leaf, err := r.minter.leaves.Leaf(name)
		if err != nil {
			t.Error(err)
			return
		}
		// A fresh leaf for the same name, sent from another goroutine while the
		// removal is being sent.
		wg.Add(1)
		go func() { defer wg.Done(); st.sendLeaves([]named{{name, leaf}}, false) }()
		time.Sleep(50 * time.Millisecond)
	}
	t.Cleanup(func() { onRemove = nil })
	r.clk.add(10 * time.Minute)
	r.srv.Maintain()
	wg.Wait()
	var order []string
	for len(order) < 2 {
		resp := e.next(SecretTypeURL, time.Second)
		if resp == nil {
			t.Fatalf("got %v", order)
		}
		if slices.Contains(resp.GetRemovedResources(), name) {
			order = append(order, "removed")
		}
		for _, res := range resp.GetResources() {
			if res.GetName() == name {
				order = append(order, "leaf")
			}
		}
	}
	got.mu.Lock()
	_, held := got.leaves[name]
	got.mu.Unlock()
	if !slices.Equal(order, []string{"removed", "leaf"}) || !held {
		t.Fatalf("Envoy saw %v; the stream records it held: %v", order, held)
	}
}

// gateLeaves blocks the first Leaf call until open is closed, and counts calls.
type gateLeaves struct {
	*ca.Authority
	open  chan struct{}
	mu    sync.Mutex
	calls int
}

func (g *gateLeaves) Leaf(name string) (ca.Leaf, error) {
	g.mu.Lock()
	g.calls++
	first := g.calls == 1
	g.mu.Unlock()
	if first {
		<-g.open
	}
	return g.Authority.Leaf(name)
}

func (g *gateLeaves) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

func adoptRun(t *testing.T, disconnect bool) int {
	t.Helper()
	r := newRig(t, MinterConfig{})
	g := &gateLeaves{Authority: r.minter.leaves.(*ca.Authority), open: make(chan struct{})}
	r.minter.leaves = g
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := r.client.DeltaAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]string{}
	for i := 0; i < 50; i++ {
		held[fmt.Sprintf("n%02d.example.com", i)] = "old"
	}
	if err := st.Send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: SecretTypeURL, InitialResourceVersions: held}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return g.count() == 1 })
	if disconnect {
		cancel()
		waitFor(t, func() bool { return !r.srv.Connected() })
	}
	close(g.open)
	time.Sleep(200 * time.Millisecond)
	if !disconnect {
		waitFor(t, func() bool { return g.count() == 50 })
	}
	return g.count()
}

func TestAdoptStopsWhenTheStreamCloses(t *testing.T) {
	if n := adoptRun(t, true); n > 2 {
		t.Fatalf("%d leaves minted for a closed stream", n)
	}
	// Negative control: with the stream open all 50 are adopted.
	if n := adoptRun(t, false); n != 50 {
		t.Fatalf("%d adopted", n)
	}
}
