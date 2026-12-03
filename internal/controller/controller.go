// Package controller is the node controller's reconcile loop. It turns the
// node view into the listeners Envoy runs. Certificates are not its concern:
// Envoy asks for those on demand.
package controller

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"

	"github.com/kubescape/sandbox-gateway/internal/nodeview"
	"github.com/kubescape/sandbox-gateway/internal/xds"
)

// Listeners is where the built listeners go. *ads.Server satisfies it.
type Listeners interface {
	SetListeners(listeners ...*listenerv3.Listener) (changed bool, err error)
}

// Controller owns the loop. Set every exported field before Run.
type Controller struct {
	View      nodeview.Source
	Listeners Listeners
	// NodeAddrs returns the node's own addresses, for the health listener's
	// on-node check. Nil means none beyond the pods' and loopback.
	NodeAddrs func() []netip.Addr
	Config    xds.Config
	Log       *slog.Logger
	// Every is how often the loop runs with nothing to react to. Default 30s.
	Every time.Duration
	// Settle is how long the loop waits after a change for more of them.
	// Default 100ms.
	Settle time.Duration

	kickOnce sync.Once
	kick     chan struct{}

	// Reconciles counts completed runs; Errors the ones that failed.
	Reconciles, Errors atomic.Int64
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

// Reconcile builds the listeners for the node as it is now and hands them to
// Listeners. Before the view has synced it does nothing: a listener built
// from half a view would reset pods it does not know yet.
func (c *Controller) Reconcile(_ context.Context) error {
	if !c.View.Synced() {
		return nil
	}
	snap := c.View.Snapshot()
	var pods []netip.Addr
	for _, p := range snap.Pods {
		pods = append(pods, p.Addrs...)
	}
	egress, err := c.Config.Egress(pods)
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
	changed, err := c.Listeners.SetListeners(egress, health)
	if err != nil {
		return err
	}
	c.Reconciles.Add(1)
	if changed {
		c.Log.Info("listeners updated", "pods", len(snap.Pods), "on_node", len(snap.OnNode))
	}
	return nil
}
