package controller

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	matcherv3 "github.com/cncf/xds/go/xds/type/matcher/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"

	"github.com/kubescape/sandbox-gateway/internal/nodeview"
	"github.com/kubescape/sandbox-gateway/internal/xds"
)

type fakeView struct {
	snap    nodeview.Snapshot
	synced  bool
	changed chan struct{}
}

func (v *fakeView) Snapshot() nodeview.Snapshot { return v.snap }
func (v *fakeView) Synced() bool                { return v.synced }
func (v *fakeView) Changed() <-chan struct{}    { return v.changed }
func (v *fakeView) Run(ctx context.Context)     { <-ctx.Done() }

type fakeListeners struct {
	egress, health *listenerv3.Listener
	sets           int
}

func (f *fakeListeners) SetListeners(ls ...*listenerv3.Listener) (bool, error) {
	for _, l := range ls {
		switch l.GetName() {
		case xds.EgressListener:
			f.egress = l
		case xds.HealthListener:
			f.health = l
		}
	}
	f.sets++
	return true, nil
}

func sources(m *matcherv3.Matcher) map[string]bool {
	out := map[string]bool{}
	for k := range m.GetMatcherTree().GetExactMatchMap().GetMap() {
		out[k] = true
	}
	return out
}

func newController() (*Controller, *fakeView, *fakeListeners) {
	v := &fakeView{synced: true, changed: make(chan struct{}, 1)}
	out := &fakeListeners{}
	return &Controller{View: v, Listeners: out, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, v, out
}

func pod(name string, addrs ...string) nodeview.Pod {
	p := nodeview.Pod{Namespace: "team", Name: name}
	for _, a := range addrs {
		p.Addrs = append(p.Addrs, netip.MustParseAddr(a))
	}
	return p
}

func TestNothingIsBuiltBeforeTheViewSynced(t *testing.T) {
	c, v, out := newController()
	v.synced = false
	v.snap.Pods = []nodeview.Pod{pod("a", "10.0.0.1")}
	if err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if out.sets != 0 {
		t.Fatal("a listener built from half a view would reset pods it does not know")
	}
	v.synced = true
	if err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if out.sets != 1 {
		t.Fatal("once synced the listeners are built")
	}
}

func TestSelectedPodsReachTheRedirectListenerAndOnNodeSourcesTheHealthOne(t *testing.T) {
	c, v, out := newController()
	v.snap.Pods = []nodeview.Pod{pod("a", "10.0.0.1", "fd00::1"), pod("b", "10.0.0.2")}
	v.snap.OnNode = []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.9")}
	c.NodeAddrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.168.1.10")} }
	if err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := sources(out.egress.GetFilterChainMatcher()); len(got) != 3 || !got["10.0.0.1"] || !got["fd00::1"] || !got["10.0.0.2"] {
		t.Fatalf("redirect sources = %v", got)
	}
	got := sources(out.health.GetFilterChainMatcher())
	for _, want := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.9", "192.168.1.10", "127.0.0.1"} {
		if !got[want] {
			t.Errorf("%s is on the node and must reach the health listener", want)
		}
	}
	if len(got) != 5 {
		t.Fatalf("health sources = %v", got)
	}
}

func TestRunReactsToAChangeAndToAKick(t *testing.T) {
	c, v, _ := newController()
	c.Every, c.Settle = time.Hour, time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	wait := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	wait("the first reconcile", func() bool { return c.Reconciles.Load() >= 1 })
	n := c.Reconciles.Load()
	c.Kick()
	wait("a reconcile after Kick", func() bool { return c.Reconciles.Load() > n })
	n = c.Reconciles.Load()
	v.changed <- struct{}{}
	wait("a reconcile after a view change", func() bool { return c.Reconciles.Load() > n })
	cancel()
	<-done
}
