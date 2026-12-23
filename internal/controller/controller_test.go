package controller

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	matcherv3 "github.com/cncf/xds/go/xds/type/matcher/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/kubescape/sandbox-gateway/internal/nodeview"
	"github.com/kubescape/sandbox-gateway/internal/xds"
	"github.com/kubescape/sandbox-gateway/pkg/capture"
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
	routes         []*routev3.RouteConfiguration
	sets, routeSet int
	rejected       func([]*routev3.RouteConfiguration) bool
	routeErr       error
}

func (f *fakeListeners) RoutesRejected(rs ...*routev3.RouteConfiguration) bool {
	return f.rejected != nil && f.rejected(rs)
}

func (f *fakeListeners) SetRoutes(rs ...*routev3.RouteConfiguration) (bool, error) {
	if f.routeErr != nil {
		return false, f.routeErr
	}
	f.routes = rs
	f.routeSet++
	return true, nil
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
	return &Controller{View: v, XDS: out, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, v, out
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

// The failure reports name pods by the same snapshot the listener is built from, and never by a half view.
func TestPodsGetsEverySyncedSnapshot(t *testing.T) {
	c, v, _ := newController()
	var got [][]nodeview.Pod
	c.Pods = func(p []nodeview.Pod) { got = append(got, p) }
	v.synced = false
	v.snap.Pods = []nodeview.Pod{pod("a", "10.0.0.1")}
	_ = c.Reconcile(context.Background())
	if len(got) != 0 {
		t.Fatal("pods from a half view")
	}
	v.synced = true
	if err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0]) != 1 || got[0][0].Name != "a" {
		t.Fatalf("pods = %+v", got)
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
	for _, want := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.9", "192.168.1.10", "127.0.0.1", "::1"} {
		if !got[want] {
			t.Errorf("%s is on the node and must reach the health listener", want)
		}
	}
	if len(got) != 6 {
		t.Fatalf("health sources = %v", got)
	}
}

// l4Chain is the L4 chain the egress matcher gives a source.
func l4Chain(t *testing.T, l *listenerv3.Listener, source string) string {
	t.Helper()
	on := l.GetFilterChainMatcher().GetMatcherTree().GetExactMatchMap().GetMap()[source]
	plain := on.GetMatcher().GetOnNoMatch().GetMatcher()
	v := &wrapperspb.StringValue{}
	if err := plain.GetOnNoMatch().GetAction().GetTypedConfig().UnmarshalTo(v); err != nil {
		t.Fatalf("%s: %v", source, err)
	}
	return v.GetValue()
}

func TestAPodsModePicksItsL4ChainAndAChangeTouchesOnlyTheMatcher(t *testing.T) {
	c, v, out := newController()
	c.Config = xds.Config{ListenerFilter: xds.ListenerFilterModule}
	enforced := pod("b", "10.0.0.2", "fd00::2")
	enforced.Enforce = true
	v.snap.Pods = []nodeview.Pod{pod("a", "10.0.0.1"), enforced}
	if err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	for src, want := range map[string]string{"10.0.0.1": xds.L4AuditChain, "10.0.0.2": xds.L4EnforceChain, "fd00::2": xds.L4EnforceChain} {
		if got := l4Chain(t, out.egress, src); got != want {
			t.Errorf("%s: %s, want %s", src, got, want)
		}
	}
	before := out.egress
	v.snap.Pods[0].Enforce = true
	if err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := l4Chain(t, out.egress, "10.0.0.1"); got != xds.L4EnforceChain {
		t.Fatalf("after the policy change: %s", got)
	}
	strip := func(l *listenerv3.Listener) *listenerv3.Listener {
		c := proto.Clone(l).(*listenerv3.Listener)
		c.FilterChainMatcher = nil
		return c
	}
	if !proto.Equal(strip(before), strip(out.egress)) {
		t.Fatal("a mode change must touch only the matcher, or Envoy drains chains")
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

// streamedRoutes counts the TLS chain's routes that stream bodies.
// isUpgradeTwin is a route that only sends upgrades to the HTTP/1.1 cluster, with its twin's body mode.
func isUpgradeTwin(r *routev3.Route) bool {
	return slices.ContainsFunc(r.GetMatch().GetHeaders(), func(h *routev3.HeaderMatcher) bool { return h.GetName() == "upgrade" })
}

// streamedRoutes counts the TLS chain's routes, upgrade twins left out.
func streamedRoutes(f *fakeListeners) (streamed, total int) {
	for _, r := range f.routes[0].GetVirtualHosts()[0].GetRoutes() {
		if isUpgradeTwin(r) {
			continue
		}
		total++
		if len(r.GetRequestHeadersToAdd()) > 0 {
			streamed++
		}
	}
	return streamed, total
}

func TestRoutesFollowTheCaptureConfigAndThePolicies(t *testing.T) {
	c, v, out := newController()
	var cfg *capture.Config
	c.Capture = func() *capture.Config { return cfg }
	reconcile := func() {
		t.Helper()
		if err := c.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	reconcile()
	if s, n := streamedRoutes(out); s != 1 || n != 1 {
		t.Fatalf("with no capture config every request streams: %d of %d routes", s, n)
	}
	cfg = &capture.Config{DefaultLevel: capture.LevelHeaders}
	reconcile()
	if s, n := streamedRoutes(out); s != 5 || n != 6 {
		t.Fatalf("headers by default: %d of %d routes stream, want only the unusual-authority and the four MCP ones", s, n)
	}
	v.snap.HTTP = []v1alpha1.HTTPSection{{Rules: []v1alpha1.HTTPRule{{Name: "m", Action: v1alpha1.ActionDeny,
		Target: v1alpha1.HTTPTarget{LLM: &v1alpha1.HTTPLLMTarget{Model: []string{"x"}}}}}}}
	reconcile()
	if s, n := streamedRoutes(out); s != 1 || n != 1 {
		t.Fatalf("a model rule with no host streams every request: %d of %d routes", s, n)
	}
	// Negative control: a provider rule needs no body.
	v.snap.HTTP[0].Rules[0].Target.LLM = &v1alpha1.HTTPLLMTarget{Provider: []string{"openai"}}
	reconcile()
	if s, n := streamedRoutes(out); s != 5 || n != 6 {
		t.Fatalf("a provider rule: %d of %d routes stream", s, n)
	}
}

func TestRunCoalescesABurstOfChanges(t *testing.T) {
	c, v, out := newController()
	c.Every, c.Settle = time.Hour, 300*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	waitReconciles := func(n int64) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for c.Reconciles.Load() < n {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for reconcile %d", n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitReconciles(1)
	// A capture config change and a policy change inside one settle window.
	c.Kick()
	v.changed <- struct{}{}
	c.Kick()
	waitReconciles(2)
	time.Sleep(600 * time.Millisecond)
	if got := c.Reconciles.Load(); got != 2 {
		t.Fatalf("%d reconciles for one burst, want 2 (the first and one for the burst)", got)
	}
	// Negative control: changes further apart than the window are built apart.
	c.Kick()
	waitReconciles(3)
	c.Kick()
	waitReconciles(4)
	if out.routeSet != 4 {
		t.Fatalf("routes set %d times, want 4", out.routeSet)
	}
}

func TestARefusedRouteSetIsReplacedByOneThatStreamsEverything(t *testing.T) {
	c, _, out := newController()
	c.Capture = func() *capture.Config { return &capture.Config{DefaultLevel: capture.LevelHeaders} }
	refused := func(rs []*routev3.RouteConfiguration) bool {
		n := 0
		for _, r := range rs[0].GetVirtualHosts()[0].GetRoutes() {
			if !isUpgradeTwin(r) {
				n++
			}
		}
		return n > 1
	}
	out.rejected = refused
	if err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s, n := streamedRoutes(out); s != 1 || n != 1 || c.RouteFallbacks.Load() != 1 {
		t.Fatalf("%d of %d routes stream, %d fallbacks; want the one stream-all route", s, n, c.RouteFallbacks.Load())
	}
	// Negative control: routes Envoy accepted are used as built.
	out.rejected = func([]*routev3.RouteConfiguration) bool { return false }
	if err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, n := streamedRoutes(out); n != 6 {
		t.Fatalf("%d routes, want the six built", n)
	}
}

func TestARouteFailureDoesNotHoldBackTheListeners(t *testing.T) {
	c, v, out := newController()
	v.snap.Pods = []nodeview.Pod{pod("a", "10.0.0.1")}
	out.routeErr = errors.New("push failed")
	if err := c.Reconcile(context.Background()); err == nil {
		t.Fatal("a route failure was not reported")
	}
	if out.sets != 1 || !sources(out.egress.GetFilterChainMatcher())["10.0.0.1"] {
		t.Fatalf("listeners set %d times; a route failure must not hold them back", out.sets)
	}
	// Negative control: with routes failing nothing counts as a completed reconcile.
	if c.Reconciles.Load() != 0 {
		t.Fatalf("reconciles = %d", c.Reconciles.Load())
	}
}

func TestBodiesFollowTheProcessor(t *testing.T) {
	answers := make(chan string, 4)
	changed := make(chan struct{}, 4)
	b := &Bodies{Every: time.Millisecond, Changed: func() { changed <- struct{}{} },
		Probe: func(context.Context) string {
			select {
			case a := <-answers:
				return a
			default:
				return ""
			}
		}}
	if b.PerRoute() {
		t.Fatal("per route before the processor said so")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	answers <- BodiesPerRoute
	<-changed
	if !b.PerRoute() {
		t.Fatal("the processor said per-route")
	}
	// No answer (a processor restart) keeps the last one.
	time.Sleep(20 * time.Millisecond)
	if !b.PerRoute() {
		t.Fatal("no answer dropped per-route")
	}
	// Negative control: a processor that needs every body streams everything again.
	answers <- "all"
	<-changed
	if b.PerRoute() {
		t.Fatal("still per route after the processor said all")
	}
}

func TestNoSNIDestinationsReachTheRedirectListener(t *testing.T) {
	c, v, out := newController()
	c.Config = xds.Config{ListenerFilter: xds.ListenerFilterModule, NoSNI: true}
	v.snap.Pods = []nodeview.Pod{pod("a", "10.0.0.1")}
	dsts := []netip.AddrPort{netip.MustParseAddrPort("172.30.0.30:443")}
	c.NoSNI = func() []netip.AddrPort { return dsts }
	if err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, fc := range out.egress.GetFilterChains() {
		names = append(names, fc.GetName())
	}
	if len(names) != 6 || names[5] != "nosni-ip-172-30-0-30-p443" {
		t.Fatalf("chains = %v", names)
	}
	// A released destination leaves with the next reconcile.
	dsts = nil
	if err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(out.egress.GetFilterChains()); n != 5 {
		t.Fatalf("%d chains after the release", n)
	}
}
