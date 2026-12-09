// Package failures counts TLS and protocol failures per pod, host and kind from Envoy's access log, within fixed bounds.
package failures

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kubescape/sandbox-gateway/internal/accesslog"
	"github.com/kubescape/sandbox-gateway/internal/nodeview"
	"github.com/kubescape/sandbox-gateway/internal/xds"
)

// Defaults for Config.
const (
	DefaultPerPod = 16
	DefaultTTL    = time.Hour
	// DefaultSeenOnce bounds the connections closed once without a request that wait for a repeat.
	DefaultSeenOnce = 256
)

// Refusals tells the names the minter never mints, whatever the cap and rate.
type Refusals interface {
	Refuses(name string) bool
}

// Config bounds the counts. Zero values take the defaults.
type Config struct {
	// PerPod bounds the (host, kind) pairs kept for one pod. Default DefaultPerPod.
	PerPod int
	// PerNode bounds the pairs kept for the node, and so the report. Default and most v1alpha1.MaxGatewayFailures.
	PerNode int
	// TTL forgets a pair not seen for this long. Default DefaultTTL.
	TTL time.Duration
	// SeenOnce bounds the closes without a request kept apart until they repeat. Default DefaultSeenOnce.
	SeenOnce int
	// Refusals, when set, turns a handshake for a refused name into RefusedName.
	Refusals Refusals
	Now      func() time.Time
}

type pod struct{ namespace, name string }

type key struct {
	pod  pod
	host string
	kind v1alpha1.GatewayFailureKind
}

type count struct {
	n           int64
	first, last time.Time
}

// Stats are the aggregator's counters since start.
type Stats struct {
	// Failures counts the access log entries that were a failure.
	Failures int64 `json:"failures"`
	// Unattributed counts failures whose source is no pod the node knows.
	Unattributed int64 `json:"unattributed"`
	// Evicted counts pairs pushed out by a cap; Expired those forgotten after TTL; Gone those of pods no longer on the node.
	Evicted int64 `json:"evicted"`
	Expired int64 `json:"expired"`
	Gone    int64 `json:"gone"`
	// Dropped counts failures the report leaves out: evicted pairs' counts and unattributed ones.
	Dropped int64 `json:"dropped"`
	// Kept is the number of pairs held now; Waiting the closes without a request seen once.
	Kept    int `json:"kept"`
	Waiting int `json:"waiting"`
	// LastHandshakeFailure is the last failed handshake's reason, such as an alert from the client.
	LastHandshakeFailure string `json:"lastHandshakeFailure,omitempty"`
}

// Aggregator counts failures. Its methods are safe for concurrent use.
type Aggregator struct {
	cfg Config

	mu     sync.Mutex
	addrs  map[netip.Addr]pod
	counts map[key]*count
	perPod map[pod]int
	// once holds a close without a request until it repeats, apart from counts so it takes no report slot.
	once map[key]time.Time
	stats  Stats
}

// New returns an aggregator with cfg's bounds.
func New(cfg Config) *Aggregator {
	if cfg.PerPod <= 0 {
		cfg.PerPod = DefaultPerPod
	}
	if cfg.PerNode <= 0 || cfg.PerNode > v1alpha1.MaxGatewayFailures {
		cfg.PerNode = v1alpha1.MaxGatewayFailures
	}
	cfg.PerPod = min(cfg.PerPod, cfg.PerNode)
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.SeenOnce <= 0 {
		cfg.SeenOnce = DefaultSeenOnce
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Aggregator{cfg: cfg, addrs: map[netip.Addr]pod{}, counts: map[key]*count{}, perPod: map[pod]int{}, once: map[key]time.Time{}}
}

// SetPods replaces the pods the sources are matched against, and forgets the pairs of pods that left.
func (a *Aggregator) SetPods(pods []nodeview.Pod) {
	addrs := make(map[netip.Addr]pod, len(pods))
	present := make(map[pod]bool, len(pods))
	for _, p := range pods {
		present[pod{p.Namespace, p.Name}] = true
		for _, ip := range p.Addrs {
			addrs[ip.Unmap()] = pod{p.Namespace, p.Name}
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.addrs = addrs
	for k := range a.counts {
		if !present[k.pod] {
			a.removeLocked(k)
			a.stats.Gone++
		}
	}
	for k := range a.once {
		if !present[k.pod] {
			delete(a.once, k)
		}
	}
}

// Observe counts e if it is a failure.
func (a *Aggregator) Observe(e accesslog.Entry) {
	kind, ok := a.classify(e)
	if !ok {
		return
	}
	// One key per name in any case, as the minter and the module treat it.
	host := strings.ToLower(e.ServerName)
	// The status schema takes hosts up to a DNS name's 253 characters; a no-SNI chain's made-up name says less than its destination.
	if host == "" || noSNIChain(e.Chain) || len(host) > maxHost {
		if !e.Destination.IsValid() {
			return
		}
		host = e.Destination.String()
	}
	now := a.cfg.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stats.Failures++
	if kind == v1alpha1.GatewayFailureHandshake {
		a.stats.LastHandshakeFailure = e.DownstreamFailure[:min(len(e.DownstreamFailure), 256)]
	}
	p, ok := a.addrs[e.Source.Addr().Unmap()]
	if !ok {
		a.stats.Unattributed++
		a.stats.Dropped++
		return
	}
	k := key{p, host, kind}
	if c, ok := a.counts[k]; ok {
		if now.Sub(c.last) < a.cfg.TTL {
			c.n++
			c.last = now
			return
		}
		// Past the TTL it starts over, not from its stale count.
		a.removeLocked(k)
		a.stats.Expired++
	}
	a.expireLocked(now)
	first := now
	if kind == v1alpha1.GatewayFailureClosedWithoutRequest {
		at, seen := a.once[k]
		if !seen {
			a.waitLocked(k, now)
			return
		}
		delete(a.once, k)
		first = at
	}
	if a.perPod[p] >= a.cfg.PerPod {
		a.evictLocked(func(o key) bool { return o.pod == p })
	} else if len(a.counts) >= a.cfg.PerNode {
		a.evictLocked(func(key) bool { return true })
	}
	n := int64(1)
	if kind == v1alpha1.GatewayFailureClosedWithoutRequest {
		n = 2
	}
	a.counts[k] = &count{n: n, first: first, last: now}
	a.perPod[p]++
}

// waitLocked keeps a first close without a request until it repeats; at the cap the oldest waiting one goes.
func (a *Aggregator) waitLocked(k key, now time.Time) {
	if len(a.once) >= a.cfg.SeenOnce {
		var oldest key
		var at time.Time
		for o, t := range a.once {
			if at.IsZero() || t.Before(at) {
				oldest, at = o, t
			}
		}
		delete(a.once, oldest)
	}
	a.once[k] = now
}

// classify names the failure an entry is, if any.
func (a *Aggregator) classify(e accesslog.Entry) (v1alpha1.GatewayFailureKind, bool) {
	switch e.Log {
	case xds.ConnLog:
		if !tlsChain(e.Chain) {
			return "", false
		}
		switch {
		// Only the SNI chain's names come from the client; a no-SNI chain's are the gateway's own.
		case e.Chain == xds.TLSChain && e.ServerName != "" && a.cfg.Refusals != nil && a.cfg.Refusals.Refuses(e.ServerName):
			return v1alpha1.GatewayFailureRefusedName, true
		// Envoy keeps a TLS reason on every close, so a reset after requests has one too: only a connection that never spoke HTTP failed its handshake.
		case e.DownstreamFailure != "" && e.Protocol == datav3.HTTPAccessLogEntry_PROTOCOL_UNSPECIFIED:
			return v1alpha1.GatewayFailureHandshake, true
		case e.Flags.GetDownstreamProtocolError():
			return v1alpha1.GatewayFailureNotHTTP, true
		case e.DownstreamFailure == "" && e.Protocol == datav3.HTTPAccessLogEntry_PROTOCOL_UNSPECIFIED:
			return v1alpha1.GatewayFailureClosedWithoutRequest, true
		}
	case xds.HTTPLog:
		// A long stream's periodic entries would count it again.
		if e.Type == datav3.AccessLogType_DownstreamPeriodic {
			return "", false
		}
		if strings.Contains(e.UpstreamFailure, tlsError) || strings.Contains(e.Details, tlsError) {
			return v1alpha1.GatewayFailureUpstreamTLS, true
		}
	}
	return "", false
}

const maxHost = 253

// tlsError starts every TLS failure reason Envoy writes; a plain connect failure has none.
const tlsError = "TLS_error"

// tlsChain reports whether chain decrypts: the TLS chain or a no-SNI one.
func tlsChain(chain string) bool { return chain == xds.TLSChain || noSNIChain(chain) }

func noSNIChain(chain string) bool { return strings.HasPrefix(chain, xds.NoSNIChain+"-") }

// evictLocked drops the weakest pair among those match picks: the lowest count, then the oldest.
func (a *Aggregator) evictLocked(match func(key) bool) {
	var weakest key
	var w *count
	for k, c := range a.counts {
		if !match(k) {
			continue
		}
		if w == nil || c.n < w.n || (c.n == w.n && c.last.Before(w.last)) {
			weakest, w = k, c
		}
	}
	if w == nil {
		return
	}
	a.removeLocked(weakest)
	a.stats.Evicted++
	a.stats.Dropped += w.n
}

func (a *Aggregator) expireLocked(now time.Time) {
	for k, c := range a.counts {
		if now.Sub(c.last) >= a.cfg.TTL {
			a.removeLocked(k)
			a.stats.Expired++
		}
	}
	for k, at := range a.once {
		if now.Sub(at) >= a.cfg.TTL {
			delete(a.once, k)
		}
	}
}

func (a *Aggregator) removeLocked(k key) {
	delete(a.counts, k)
	if a.perPod[k.pod]--; a.perPod[k.pod] <= 0 {
		delete(a.perPod, k.pod)
	}
}

// Report is what the node status shows.
type Report struct {
	Failures []v1alpha1.GatewayFailure `json:"failures"`
	Dropped  int64                     `json:"dropped"`
}

// Report returns the pairs held, the highest counts first.
func (a *Aggregator) Report() Report {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked(a.cfg.Now())
	r := Report{Dropped: a.stats.Dropped}
	for k, c := range a.counts {
		r.Failures = append(r.Failures, v1alpha1.GatewayFailure{
			Namespace: k.pod.namespace, Pod: k.pod.name, Host: k.host, Kind: k.kind, Count: c.n,
			FirstSeen: metav1.NewTime(c.first.UTC().Truncate(time.Second)), LastSeen: metav1.NewTime(c.last.UTC().Truncate(time.Second)),
		})
	}
	slices.SortFunc(r.Failures, func(x, y v1alpha1.GatewayFailure) int {
		return cmp.Or(cmp.Compare(y.Count, x.Count), y.LastSeen.Compare(x.LastSeen.Time),
			cmp.Compare(x.Namespace, y.Namespace), cmp.Compare(x.Pod, y.Pod), cmp.Compare(x.Host, y.Host), cmp.Compare(x.Kind, y.Kind))
	})
	return r
}

// Snapshot returns the counters for the debug page.
func (a *Aggregator) Snapshot() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.stats
	s.Kept, s.Waiting = len(a.counts), len(a.once)
	return s
}
