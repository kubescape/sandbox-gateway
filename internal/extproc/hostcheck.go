package extproc

import (
	"container/list"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/nosni"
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
	resolve ResolveFunc
	now     func() time.Time
	max     int
	// clusterDomain qualifies name.ns and name.ns.svc hosts.
	clusterDomain string
	// noSNINamedHost takes a named Host on a no-SNI TLS connection as verified.
	noSNINamedHost bool
	mu             sync.Mutex
	entries        map[string]*list.Element // of *resolved
	lru            *list.List               // most recently used at the front
	inflight       map[string]*flight
}

func newHostCache(r ResolveFunc, now func() time.Time) *hostCache {
	if r == nil {
		r = systemResolve
	}
	if now == nil {
		now = time.Now
	}
	conf, _ := os.ReadFile("/etc/resolv.conf")
	return &hostCache{resolve: r, now: now, max: maxCachedHosts, clusterDomain: clusterDomainFrom(string(conf)),
		entries: map[string]*list.Element{}, lru: list.New(), inflight: map[string]*flight{}}
}

// lookupNetIP is the system lookup; tests replace it.
var lookupNetIP = net.DefaultResolver.LookupNetIP

// systemResolve looks host up as a fully qualified name, so the pod's search list never applies.
func systemResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := lookupNetIP(ctx, "ip", host+".")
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
// the TLS chain Host must equal the SNI. On a no-SNI chain (a made-up
// nosni name) Host must be the original destination's IP, or, with
// noSNINamedHost, may be a name the upstream certificate is checked against.
// On the plain HTTP chain the original destination must be among the
// addresses Host resolves to; an IP Host must equal it. Toward a private
// destination, a single label depends on the pod's namespace and stays
// unverified; name.ns and name.ns.svc are also tried in their
// cluster-qualified form. With neither an SNI nor a destination there is
// nothing to check.
func (c *hostCache) hostUnverified(ctx context.Context, authority, sni, destination string) bool {
	host := hostOnly(authority)
	if nosni.IsName(sni) {
		dst, err := netip.ParseAddrPort(destination)
		if ip, perr := netip.ParseAddr(host); perr == nil {
			return err != nil || ip.Unmap() != dst.Addr().Unmap()
		}
		return host == "" || !c.noSNINamedHost
	}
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
	if !privateAddr(want) {
		return !c.resolvesTo(ctx, host, want)
	}
	switch dots := strings.Count(host, "."); {
	case dots == 0:
		return true
	case dots >= 2 && strings.HasSuffix(host, ".svc"):
		return !c.resolvesTo(ctx, host+"."+c.clusterDomain, want)
	case dots == 1:
		return !c.resolvesTo(ctx, host, want) && !c.resolvesTo(ctx, host+".svc."+c.clusterDomain, want)
	}
	return !c.resolvesTo(ctx, host, want)
}

// resolvesTo reports whether want is among the addresses name resolves to.
func (c *hostCache) resolvesTo(ctx context.Context, name string, want netip.Addr) bool {
	addrs, err := c.lookup(ctx, name)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if a.Unmap() == want {
			return true
		}
	}
	return false
}

// clusterDomainFrom takes the cluster domain from a resolv.conf search list
// (the suffix after "svc."), or cluster.local.
func clusterDomainFrom(resolvConf string) string {
	for _, line := range strings.Split(resolvConf, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "search" {
			continue
		}
		for _, d := range f[1:] {
			d = strings.ToLower(strings.TrimSuffix(d, "."))
			if strings.HasPrefix(d, "svc.") && len(d) > len("svc.") {
				return d[len("svc."):]
			}
		}
	}
	return "cluster.local"
}

// cgnat is the shared address space some clusters use for pods and services.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// privateAddr reports whether a is not publicly routable, as in-cluster and private destinations are.
func privateAddr(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || cgnat.Contains(a)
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
