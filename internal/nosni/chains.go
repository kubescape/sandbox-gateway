package nosni

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Refusals of Add.
var (
	ErrBadDestination = errors.New("nosni: no chain can be made for this destination")
	ErrOverCap        = errors.New("nosni: the node's no-SNI chain cap is reached")
	ErrRateLimited    = errors.New("nosni: the mint rate limit is reached")
	ErrStopped        = errors.New("nosni: stopped")
)

// Config bounds the chains. Zero values take the defaults below.
type Config struct {
	// Cap is the most chains at once. Default 64.
	Cap int
	// IdleAfter releases a chain not asked for this long. Default 10m; < 0 never releases.
	IdleAfter time.Duration
	// Coalesce is how long a push waits for more new chains to go with it. Default 10ms.
	Coalesce time.Duration
	// CalloutTimeout is the sniff filter's bound on its ask; every wait here ends before it. Default 750ms.
	CalloutTimeout time.Duration
	// AckTimeout bounds the wait for Envoy to accept a pushed listener. Default CalloutTimeout less 250ms, at least 100ms.
	AckTimeout time.Duration
	Now        func() time.Time
}

func (c Config) withDefaults() Config {
	if c.Cap <= 0 {
		c.Cap = 64
	}
	if c.IdleAfter == 0 {
		c.IdleAfter = 10 * time.Minute
	}
	if c.Coalesce <= 0 {
		c.Coalesce = 10 * time.Millisecond
	}
	if c.CalloutTimeout <= 0 {
		c.CalloutTimeout = 750 * time.Millisecond
	}
	if c.AckTimeout <= 0 {
		c.AckTimeout = max(c.CalloutTimeout-250*time.Millisecond, 100*time.Millisecond)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// Hooks are what Chains needs from the node controller.
type Hooks struct {
	// Push builds and sets the listeners now, and returns the sequence number of the listener version set.
	Push func(ctx context.Context) (uint64, error)
	// WaitAcked returns once Envoy accepted a listener version at or past seq.
	WaitAcked func(ctx context.Context, seq uint64) error
	// Admit takes a token from the node's mint rate limit; an error refuses the new chain.
	Admit func(ctx context.Context) error
	// Changed asks for a reconcile soon, after chains were released.
	Changed func()
}

// Counts are the counters for the debug page.
type Counts struct {
	Chains, Cap int
	// Added counts chains Envoy accepted; Reused asks for a chain that was there.
	Added, Reused                           int64
	RefusedOverCap, RefusedRate, RefusedBad int64
	// Failed counts new chains Envoy did not accept in time.
	Failed   int64
	Released int64
}

// entry is one destination's chain.
type entry struct {
	dst    netip.AddrPort
	used   time.Time
	queued bool          // admitted, and in every listener built from now on
	done   chan struct{} // closed once Envoy accepted it, or it failed
	err    error         // set before done is closed
}

// Chains holds the node's no-SNI chains. Run must be running for Add to return.
type Chains struct {
	cfg   Config
	hooks Hooks

	mu      sync.Mutex
	entries map[string]*entry // by made-up name
	queue   []string          // names waiting for the next push
	signal  chan struct{}
	stopped bool // Run ended: nothing will push again

	added, reused, refusedCap, refusedRate, refusedBad, failed, released atomic.Int64
}

// New returns an empty set.
func New(cfg Config, hooks Hooks) *Chains {
	return &Chains{cfg: cfg.withDefaults(), hooks: hooks, entries: map[string]*entry{}, signal: make(chan struct{}, 1)}
}

// Add makes sure dst has a chain in the listener Envoy runs, and returns its made-up name.
// A new chain takes a cap slot and a rate-limit token; Add returns once Envoy accepted it.
func (c *Chains) Add(ctx context.Context, dst netip.AddrPort) (string, error) {
	if !Usable(dst) {
		c.refusedBad.Add(1)
		return "", ErrBadDestination
	}
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	name := Name(dst)
	now := c.cfg.Now()
	c.mu.Lock()
	e, ok := c.entries[name]
	switch {
	case c.stopped:
		c.mu.Unlock()
		return "", ErrStopped
	case ok:
		e.used = now
	case len(c.entries) >= c.cfg.Cap:
		c.mu.Unlock()
		c.refusedCap.Add(1)
		return "", ErrOverCap
	default:
		e = &entry{dst: dst, used: now, done: make(chan struct{})}
		c.entries[name] = e
	}
	c.mu.Unlock()
	if !ok {
		if err := c.hooks.Admit(ctx); err != nil {
			c.refusedRate.Add(1)
			c.finish([]string{name}, ErrRateLimited)
			return "", ErrRateLimited
		}
		c.mu.Lock()
		if c.stopped {
			c.mu.Unlock()
			c.finish([]string{name}, ErrStopped)
			return "", ErrStopped
		}
		e.queued = true
		c.queue = append(c.queue, name)
		c.mu.Unlock()
		select {
		case c.signal <- struct{}{}:
		default:
		}
	}
	select {
	case <-e.done:
		if e.err != nil {
			return "", e.err
		}
		if ok {
			c.reused.Add(1)
		}
		return name, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// finish ends the wait of the named chains: accepted when err is nil, else dropped.
func (c *Chains) finish(names []string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range names {
		e := c.entries[n]
		if e == nil {
			continue
		}
		if err != nil {
			delete(c.entries, n)
			e.err = err
		}
		close(e.done)
	}
}

// Has reports whether name is a chain in the listeners built now, so its leaf may be minted.
func (c *Chains) Has(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[name]
	return e != nil && e.queued
}

// Touch marks name's chain as in use, so it is not released as idle. Other names are ignored.
func (c *Chains) Touch(name string) {
	now := c.cfg.Now()
	c.mu.Lock()
	if e := c.entries[name]; e != nil {
		e.used = now
	}
	c.mu.Unlock()
}

// Destinations returns the destinations whose chain goes into the listener, sorted.
func (c *Chains) Destinations() []netip.AddrPort {
	c.mu.Lock()
	out := make([]netip.AddrPort, 0, len(c.entries))
	for _, e := range c.entries {
		if e.queued {
			out = append(out, e.dst)
		}
	}
	c.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}

// Run pushes new chains, coalesced, and releases idle ones until ctx ends.
func (c *Chains) Run(ctx context.Context) {
	sweep := time.NewTicker(min(max(c.cfg.IdleAfter/10, time.Second), time.Minute))
	defer sweep.Stop()
	for {
		select {
		case <-ctx.Done():
			c.stop()
			return
		case <-sweep.C:
			c.Sweep()
			continue
		case <-c.signal:
		}
		// Chains asked for meanwhile go in the same push.
		select {
		case <-ctx.Done():
			c.stop()
			return
		case <-time.After(c.cfg.Coalesce):
		}
		c.pushQueued(ctx)
	}
}

// pushQueued pushes the listener once for every queued chain and waits for Envoy to accept it.
func (c *Chains) pushQueued(ctx context.Context) {
	c.mu.Lock()
	names := c.queue
	c.queue = nil
	c.mu.Unlock()
	if len(names) == 0 {
		return
	}
	seq, err := c.hooks.Push(ctx)
	if err == nil {
		wctx, cancel := context.WithTimeout(ctx, c.cfg.AckTimeout)
		err = c.hooks.WaitAcked(wctx, seq)
		cancel()
	}
	if err != nil {
		c.failed.Add(int64(len(names)))
		c.finish(names, err)
		// The listener set may hold them; the next one drops them.
		c.changed()
		return
	}
	c.added.Add(int64(len(names)))
	c.finish(names, nil)
}

func (c *Chains) stop() {
	c.mu.Lock()
	c.stopped = true
	names := c.queue
	c.queue = nil
	c.mu.Unlock()
	c.finish(names, ErrStopped)
}

func (c *Chains) changed() {
	if c.hooks.Changed != nil {
		c.hooks.Changed()
	}
}

// Sweep releases the chains not asked for in IdleAfter and returns how many.
func (c *Chains) Sweep() int {
	if c.cfg.IdleAfter < 0 {
		return 0
	}
	now := c.cfg.Now()
	n := 0
	c.mu.Lock()
	for name, e := range c.entries {
		select {
		case <-e.done:
		default:
			continue // still being added
		}
		if now.Sub(e.used) >= c.cfg.IdleAfter {
			delete(c.entries, name)
			n++
		}
	}
	c.mu.Unlock()
	if n > 0 {
		c.released.Add(int64(n))
		c.changed()
	}
	return n
}

// Counts returns the counters now.
func (c *Chains) Counts() Counts {
	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()
	return Counts{
		Chains: n, Cap: c.cfg.Cap, Added: c.added.Load(), Reused: c.reused.Load(),
		RefusedOverCap: c.refusedCap.Load(), RefusedRate: c.refusedRate.Load(), RefusedBad: c.refusedBad.Load(),
		Failed: c.failed.Load(), Released: c.released.Load(),
	}
}
