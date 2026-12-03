package extproc

import (
	"context"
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

// maxCachedHosts bounds the resolution cache.
const maxCachedHosts = 4096

// resolveTimeout bounds one lookup on the request path.
const resolveTimeout = 2 * time.Second

type resolved struct {
	addrs   []netip.Addr
	err     error
	expires time.Time
}

// hostCache wraps a resolver with a short TTL cache.
type hostCache struct {
	resolve ResolveFunc
	now     func() time.Time
	mu      sync.Mutex
	entries map[string]resolved
}

func newHostCache(r ResolveFunc, now func() time.Time) *hostCache {
	if r == nil {
		r = systemResolve
	}
	if now == nil {
		now = time.Now
	}
	return &hostCache{resolve: r, now: now, entries: map[string]resolved{}}
}

func systemResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

func (c *hostCache) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	now := c.now()
	c.mu.Lock()
	if e, ok := c.entries[host]; ok && now.Before(e.expires) {
		c.mu.Unlock()
		return e.addrs, e.err
	}
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	addrs, err := c.resolve(ctx, host)
	c.mu.Lock()
	if len(c.entries) >= maxCachedHosts {
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxCachedHosts {
			c.entries = map[string]resolved{}
		}
	}
	c.entries[host] = resolved{addrs: addrs, err: err, expires: now.Add(hostTTL)}
	c.mu.Unlock()
	return addrs, err
}

// hostUnverified reports whether Host cannot be tied to the connection. On
// the TLS chain Host must equal the SNI. On the plain HTTP chain the original
// destination must be among the addresses Host resolves to; an IP Host must
// equal it. With neither an SNI nor a destination there is nothing to check.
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
	if host == "" {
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

// hostOnly drops a port, IPv6 brackets and a trailing dot, and lowers the case.
func hostOnly(h string) string {
	h = strings.TrimSpace(h)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	return strings.ToLower(strings.TrimSuffix(h, "."))
}
