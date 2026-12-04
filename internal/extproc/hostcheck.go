package extproc

import (
	"container/list"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ResolveFunc returns the addresses a hostname resolves to.
type ResolveFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// hostTTL is how long a resolution is reused.
const hostTTL = 30 * time.Second

// maxCachedHosts bounds the resolution cache; the least recently used host goes first.
const maxCachedHosts = 4096

// resolveTimeout bounds one lookup on the request path.
const resolveTimeout = 2 * time.Second

type resolved struct {
	host    string
	addrs   []netip.Addr
	err     error
	expires time.Time
}

// flight is one lookup in progress; concurrent asks for the host share it.
type flight struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

// hostCache wraps a resolver with a short TTL, LRU-bounded cache.
type hostCache struct {
	resolve  ResolveFunc
	now      func() time.Time
	max      int
	mu       sync.Mutex
	entries  map[string]*list.Element // of *resolved
	lru      *list.List               // most recently used at the front
	inflight map[string]*flight
}

func newHostCache(r ResolveFunc, now func() time.Time) *hostCache {
	if r == nil {
		r = systemResolve
	}
	if now == nil {
		now = time.Now
	}
	return &hostCache{resolve: r, now: now, max: maxCachedHosts,
		entries: map[string]*list.Element{}, lru: list.New(), inflight: map[string]*flight{}}
}

func systemResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

// lookup answers from the cache, or joins or starts the one lookup for host.
// The lookup runs on its own bounded context, so a caller that goes away
// neither cancels it for the others nor leaves an error in the cache.
func (c *hostCache) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	c.mu.Lock()
	if el, ok := c.entries[host]; ok {
		if e := el.Value.(*resolved); c.now().Before(e.expires) {
			c.lru.MoveToFront(el)
			c.mu.Unlock()
			return e.addrs, e.err
		}
	}
	f, ok := c.inflight[host]
	if !ok {
		f = &flight{done: make(chan struct{})}
		c.inflight[host] = f
		go c.run(host, f)
	}
	c.mu.Unlock()
	select {
	case <-f.done:
		return f.addrs, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *hostCache) run(host string, f *flight) {
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	addrs, err := c.resolve(ctx, host)
	cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.inflight, host)
	f.addrs, f.err = addrs, err
	close(f.done)
	// A timed-out or cancelled lookup says nothing about the host.
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	e := &resolved{host: host, addrs: addrs, err: err, expires: c.now().Add(hostTTL)}
	if el, ok := c.entries[host]; ok {
		el.Value = e
		c.lru.MoveToFront(el)
		return
	}
	for c.lru.Len() >= c.max {
		delete(c.entries, c.lru.Remove(c.lru.Back()).(*resolved).host)
	}
	c.entries[host] = c.lru.PushFront(e)
}

// hostUnverified reports whether Host cannot be tied to the connection. On
// the TLS chain Host must equal the SNI. On the plain HTTP chain the original
// destination must be among the addresses Host resolves to; an IP Host must
// equal it. A short name (one that needs the pod's search domains) to a private
// or in-cluster destination is unverified without a lookup. With neither an SNI
// nor a destination there is nothing to check.
func (c *hostCache) hostUnverified(ctx context.Context, authority, sni, destination string) bool {
	host := hostOnly(authority)
	if sni != "" {
		return host != hostOnly(sni)
	}
	if destination == "" {
		return false
	}
	dst, err := netip.ParseAddrPort(destination)
	if err != nil {
		return true
	}
	want := dst.Addr().Unmap()
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap() != want
	}
	if host == "" || (privateAddr(want) && searchDependent(host)) {
		return true
	}
	addrs, err := c.lookup(ctx, host)
	if err != nil {
		return true
	}
	for _, a := range addrs {
		if a.Unmap() == want {
			return false
		}
	}
	return true
}

// cgnat is the shared address space some clusters use for pods and services.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// privateAddr reports whether a is not publicly routable, as in-cluster and private destinations are.
func privateAddr(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || cgnat.Contains(a)
}

// searchDependent reports whether a name resolves only through the pod's search
// domains: a single label, name.ns, or a name ending in .svc.
func searchDependent(host string) bool {
	dots := strings.Count(host, ".")
	return dots <= 1 || strings.HasSuffix(host, ".svc")
}

// hostOnly drops a port, IPv6 brackets and a trailing dot, and lowers the case.
func hostOnly(h string) string {
	h = strings.TrimSpace(h)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	return strings.ToLower(strings.TrimSuffix(h, "."))
}
