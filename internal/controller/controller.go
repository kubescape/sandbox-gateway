// Package controller is the node controller's reconcile loop. It turns the
// node view and the capture config into the listeners and routes Envoy runs.
// Certificates are not its concern: Envoy asks for those on demand.
package controller

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"

	"github.com/kubescape/sandbox-gateway/internal/nodeview"
	"github.com/kubescape/sandbox-gateway/internal/xds"
	"github.com/kubescape/sandbox-gateway/pkg/capture"
)

// XDS is where the built listeners and routes go. *ads.Server satisfies it.
type XDS interface {
	SetListeners(listeners ...*listenerv3.Listener) (changed bool, err error)
	SetRoutes(routes ...*routev3.RouteConfiguration) (changed bool, err error)
	RoutesRejected(routes ...*routev3.RouteConfiguration) bool
}

// Controller owns the loop. Set every exported field before Run.
type Controller struct {
	View nodeview.Source
	XDS  XDS
	// Capture returns the capture config, nil while it is not known. Nil
	// streams every request. Call Kick after it changes.
	Capture func() *capture.Config
	// StreamAll reports whether every request must stream; nil streams per route.
	StreamAll func() bool
	// NodeAddrs returns the node's own addresses, for the health listener's
	// on-node check. Nil means none beyond the pods' and loopback.
	NodeAddrs func() []netip.Addr
	// NoSNI returns the destinations that get a no-SNI chain. Nil means none.
	NoSNI func() []netip.AddrPort
	// Pods, when set, gets the selected pods of every synced snapshot.
	Pods   func([]nodeview.Pod)
	Config xds.Config
	Log    *slog.Logger
	// Every is how often the loop runs with nothing to react to. Default 30s.
	Every time.Duration
	// Settle is how long the loop waits after a change for more of them.
	// Default 100ms.
	Settle time.Duration

	kickOnce sync.Once
	kick     chan struct{}
	// mu serializes Reconcile: the loop and a no-SNI chain add both run it.
	mu sync.Mutex

	// Reconciles counts completed runs; Errors the ones that failed; RouteFallbacks the stream-all routes set instead.
	Reconciles, Errors, RouteFallbacks atomic.Int64
}

func (c *Controller) kickChan() chan struct{} {
	c.kickOnce.Do(func() { c.kick = make(chan struct{}, 1) })
	return c.kick
}

// Kick asks for a reconcile soon. It never blocks.
func (c *Controller) Kick() {
	select {
	case c.kickChan() <- struct{}{}:
	default:
	}
}

// Run reconciles until ctx ends.
func (c *Controller) Run(ctx context.Context) {
	every, settle := c.Every, c.Settle
	if every <= 0 {
		every = 30 * time.Second
	}
	if settle <= 0 {
		settle = 100 * time.Millisecond
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if err := c.Reconcile(ctx); err != nil {
			c.Errors.Add(1)
			c.Log.Error("reconcile", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			continue
		case <-c.View.Changed():
		case <-c.kickChan():
		}
		// Changes come in bursts (a rollout, a policy and its pods). Let the
		// burst land before building.
		select {
		case <-ctx.Done():
			return
		case <-time.After(settle):
		}
		select {
		case <-c.View.Changed():
		default:
		}
		select {
		case <-c.kickChan():
		default:
		}
	}
}

// Reconcile builds the listeners and routes for the node as it is now and
// hands them to XDS. Before the view has synced it does nothing: a listener
// built from half a view would reset pods it does not know yet.
func (c *Controller) Reconcile(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.View.Synced() {
		return nil
	}
	snap := c.View.Snapshot()
	if c.Pods != nil {
		c.Pods(snap.Pods)
	}
	var pods []xds.Source
	for _, p := range snap.Pods {
		for _, a := range p.Addrs {
			pods = append(pods, xds.Source{Addr: a, Enforce: p.Enforce})
		}
	}
	in := xds.RouteInput{Sections: snap.HTTP, StreamAll: c.StreamAll != nil && c.StreamAll()}
	if c.Capture != nil {
		in.Capture = c.Capture()
	}
	// Routes first: the listeners name them. A route failure never holds back the listeners.
	routes, routesChanged, routeErr := c.setRoutes(in)
	var noSNI []netip.AddrPort
	if c.NoSNI != nil {
		noSNI = c.NoSNI()
	}
	egress, err := c.Config.Egress(pods, noSNI)
	if err != nil {
		return err
	}
	// The health listener takes probes from this node only: its pods (node-agent
	// is one), the node's own addresses, and loopback.
	sources := append([]netip.Addr(nil), snap.OnNode...)
	if c.NodeAddrs != nil {
		sources = append(sources, c.NodeAddrs()...)
	}
	health, err := c.Config.Health(sources)
	if err != nil {
		return err
	}
	changed, err := c.XDS.SetListeners(egress, health)
	if err != nil {
		return err
	}
	if changed {
		c.Log.Info("listeners updated", "pods", len(snap.Pods), "on_node", len(snap.OnNode), "nosni_chains", len(noSNI))
	}
	if routesChanged {
		c.Log.Info("routes updated", "routes", len(routes[0].GetVirtualHosts()[0].GetRoutes()), "capture_config_known", in.Capture != nil, "policies", len(snap.HTTP))
	}
	if routeErr != nil {
		return routeErr
	}
	c.Reconciles.Add(1)
	return nil
}

// errRejected is a route set an Envoy refused.
var errRejected = errors.New("envoy rejected these routes")

// setRoutes sets the routes for in; if they cannot be built or were refused, one route that streams everything.
func (c *Controller) setRoutes(in xds.RouteInput) ([]*routev3.RouteConfiguration, bool, error) {
	routes, err := c.Config.Routes(in)
	if err == nil && c.XDS.RoutesRejected(routes...) {
		err = errRejected
	}
	if err != nil {
		c.RouteFallbacks.Add(1)
		c.Log.Error("routes not used; every request streams", "error", err)
		if routes, err = c.Config.Routes(xds.RouteInput{}); err != nil {
			return nil, false, err
		}
	}
	changed, err := c.XDS.SetRoutes(routes...)
	return routes, changed, err
}
