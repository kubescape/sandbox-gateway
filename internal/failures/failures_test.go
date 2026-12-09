package failures

import (
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"

	"github.com/kubescape/sandbox-gateway/internal/accesslog"
	"github.com/kubescape/sandbox-gateway/internal/nodeview"
	"github.com/kubescape/sandbox-gateway/internal/xds"
)

const unknownCA = "TLS_error:|268436502:SSL routines:OPENSSL_internal:TLSV1_ALERT_UNKNOWN_CA:TLS_error_end"

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

type refusals map[string]bool

func (r refusals) Refuses(name string) bool { return r[name] }

func newAgg(t *testing.T, cfg Config) (*Aggregator, *clock) {
	t.Helper()
	c := &clock{now: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	cfg.Now = c.Now
	if cfg.Refusals == nil {
		cfg.Refusals = refusals{"api.svc.cluster.local": true, "ip-172-30-0-30-p443.nosni.invalid": true}
	}
	a := New(cfg)
	a.SetPods([]nodeview.Pod{
		{Namespace: "it", Name: "it-pod", Addrs: []netip.Addr{netip.MustParseAddr("172.30.0.21"), netip.MustParseAddr("fd30::21")}},
		{Namespace: "it", Name: "other-pod", Addrs: []netip.Addr{netip.MustParseAddr("172.30.0.22")}},
	})
	return a, c
}

var (
	itPod = netip.MustParseAddrPort("172.30.0.21:40000")
	dst   = netip.MustParseAddrPort("172.30.0.30:443")
)

// conn is a listener entry for a TLS connection from it-pod that sent an HTTP request.
func conn(sni string) accesslog.Entry {
	return accesslog.Entry{Log: xds.ConnLog, Source: itPod, Destination: dst, ServerName: sni, Chain: xds.TLSChain, Protocol: datav3.HTTPAccessLogEntry_HTTP11}
}

// request is a connection manager entry for one request from it-pod.
func request(sni string) accesslog.Entry {
	return accesslog.Entry{Log: xds.HTTPLog, Type: datav3.AccessLogType_DownstreamEnd, Source: itPod, Destination: dst, ServerName: sni, Chain: xds.TLSChain, Protocol: datav3.HTTPAccessLogEntry_HTTP11}
}

func with(e accesslog.Entry, f func(*accesslog.Entry)) accesslog.Entry { f(&e); return e }

// Each bucket gets its own failure, and the nearest healthy entry (its negative control) counts nothing.
func TestEachFailureLandsInItsBucket(t *testing.T) {
	cases := []struct {
		name string
		e    accesslog.Entry
		kind v1alpha1.GatewayFailureKind // empty: not a failure
		host string
	}{
		{"pinned client", with(conn("api.example.com"), func(e *accesslog.Entry) { e.DownstreamFailure = unknownCA; e.Protocol = 0 }), v1alpha1.GatewayFailureHandshake, "api.example.com"},
		{"control: handshake and a request", conn("api.example.com"), "", ""},
		{"redis over tls", with(conn("redis.example.com"), func(e *accesslog.Entry) { e.Flags = &datav3.ResponseFlags{DownstreamProtocolError: true} }), v1alpha1.GatewayFailureNotHTTP, "redis.example.com"},
		{"control: protocol error on the plain chain", with(conn("redis.example.com"), func(e *accesslog.Entry) {
			e.Flags = &datav3.ResponseFlags{DownstreamProtocolError: true}
			e.Chain = xds.HTTPChain
		}), "", ""},
		{"mtls upstream", with(request("mtls.example.com"), func(e *accesslog.Entry) {
			e.UpstreamFailure = "TLS_error:|268436566:SSL routines:OPENSSL_internal:TLSV1_ALERT_CERTIFICATE_REQUIRED:TLS_error_end"
		}), v1alpha1.GatewayFailureUpstreamTLS, "mtls.example.com"},
		{"mtls upstream, reset after a TLS 1.3 handshake", with(request("mtls.example.com"), func(e *accesslog.Entry) {
			e.Details = "upstream_reset_before_response_started{remote_connection_failure|TLS_error:|268436566:SSL routines:OPENSSL_internal:TLSV1_ALERT_CERTIFICATE_REQUIRED:TLS_error_end}"
		}), v1alpha1.GatewayFailureUpstreamTLS, "mtls.example.com"},
		{"control: upstream refused the connection", with(request("down.example.com"), func(e *accesslog.Entry) {
			e.UpstreamFailure = "delayed connect error: Connection refused"
		}), "", ""},
		{"control: a long stream's periodic entry", with(request("mtls.example.com"), func(e *accesslog.Entry) {
			e.Type = datav3.AccessLogType_DownstreamPeriodic
			e.UpstreamFailure = "TLS_error:|x"
		}), "", ""},
		{"closed without a request", with(conn("pinned.example.com"), func(e *accesslog.Entry) { e.Protocol = 0 }), v1alpha1.GatewayFailureClosedWithoutRequest, "pinned.example.com"},
		{"control: closed without a request on the L4 chain", with(conn(""), func(e *accesslog.Entry) { e.Protocol = 0; e.Chain = "l4-audit" }), "", ""},
		{"refused name", with(conn("api.svc.cluster.local"), func(e *accesslog.Entry) { e.DownstreamFailure = "TLS_error:x"; e.Protocol = 0 }), v1alpha1.GatewayFailureRefusedName, "api.svc.cluster.local"},
		{"control: a minted name's failed handshake", with(conn("api.svc.example.com"), func(e *accesslog.Entry) { e.DownstreamFailure = "TLS_error:x"; e.Protocol = 0 }), v1alpha1.GatewayFailureHandshake, "api.svc.example.com"},
		{"no SNI chain: the destination is the host", with(conn("ip-172-30-0-30-p443.nosni.invalid"), func(e *accesslog.Entry) {
			e.Chain = "nosni-ip-172-30-0-30-p443"
			e.DownstreamFailure = unknownCA; e.Protocol = 0
		}), v1alpha1.GatewayFailureHandshake, "172.30.0.30:443"},
		{"a client sending a made-up no-SNI name on the SNI chain", with(conn("ip-172-30-0-30-p443.nosni.invalid"), func(e *accesslog.Entry) {
			e.DownstreamFailure = "TLS_error:x"
			e.Protocol = 0
		}), v1alpha1.GatewayFailureRefusedName, "ip-172-30-0-30-p443.nosni.invalid"},
		{"no SNI with the stock inspectors", with(conn(""), func(e *accesslog.Entry) { e.DownstreamFailure = unknownCA; e.Protocol = 0 }), v1alpha1.GatewayFailureHandshake, "172.30.0.30:443"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := newAgg(t, Config{})
			// Twice: a connection closed without a request shows only once it repeats.
			a.Observe(c.e)
			a.Observe(c.e)
			r := a.Report()
			if c.kind == "" {
				if len(r.Failures) != 0 || a.Snapshot().Failures != 0 {
					t.Fatalf("not a failure, counted %+v", r.Failures)
				}
				return
			}
			if len(r.Failures) != 1 {
				t.Fatalf("failures %+v, want one", r.Failures)
			}
			f := r.Failures[0]
			if f.Kind != c.kind || f.Host != c.host || f.Namespace != "it" || f.Pod != "it-pod" || f.Count != 2 {
				t.Fatalf("failure %+v, want %s to %s", f, c.kind, c.host)
			}
			if last := a.Snapshot().LastHandshakeFailure; (c.kind == v1alpha1.GatewayFailureHandshake) != (last == c.e.DownstreamFailure && last != "") {
				t.Fatalf("last handshake failure %q", last)
			}
		})
	}
}

// One connection closed with nothing sent is noise; the same pod and host doing it again is not.
func TestClosedWithoutRequestShowsOnlyOnceItRepeats(t *testing.T) {
	a, c := newAgg(t, Config{})
	closed := with(conn("pinned.example.com"), func(e *accesslog.Entry) { e.Protocol = 0 })
	a.Observe(closed)
	a.Observe(with(closed, func(e *accesslog.Entry) { e.ServerName = "other.example.com" }))
	a.Observe(with(closed, func(e *accesslog.Entry) { e.Source = netip.MustParseAddrPort("172.30.0.22:1") }))
	if r := a.Report(); len(r.Failures) != 0 {
		t.Fatalf("single closes shown: %+v", r.Failures)
	}
	c.advance(time.Minute)
	a.Observe(closed)
	r := a.Report()
	if len(r.Failures) != 1 || r.Failures[0].Count != 2 || r.Failures[0].Host != "pinned.example.com" ||
		!r.Failures[0].LastSeen.After(r.Failures[0].FirstSeen.Time) {
		t.Fatalf("after a repeat: %+v", r.Failures)
	}
}

func TestAFailureFromNoKnownPodIsDroppedAndCounted(t *testing.T) {
	a, _ := newAgg(t, Config{})
	a.Observe(with(conn("api.example.com"), func(e *accesslog.Entry) {
		e.Source = netip.MustParseAddrPort("10.9.9.9:1")
		e.DownstreamFailure = unknownCA; e.Protocol = 0
	}))
	if r := a.Report(); len(r.Failures) != 0 || r.Dropped != 1 || a.Snapshot().Unattributed != 1 {
		t.Fatalf("report %+v, stats %+v", r, a.Snapshot())
	}
	// An IPv6 address of a known pod is that pod.
	a.Observe(with(conn("api.example.com"), func(e *accesslog.Entry) {
		e.Source = netip.MustParseAddrPort("[fd30::21]:1")
		e.DownstreamFailure = unknownCA; e.Protocol = 0
	}))
	if r := a.Report(); len(r.Failures) != 1 || r.Failures[0].Pod != "it-pod" {
		t.Fatalf("report %+v", r)
	}
}

func failed(i int) accesslog.Entry {
	return with(conn(fmt.Sprintf("h%d.example.com", i)), func(e *accesslog.Entry) { e.DownstreamFailure = unknownCA; e.Protocol = 0 })
}

// Past a cap the weakest pair goes: the lowest count, then the oldest. Its count is dropped and counted.
func TestCapsEvictTheWeakestPair(t *testing.T) {
	a, c := newAgg(t, Config{PerPod: 3, PerNode: 4})
	busy := failed(0)
	for range 5 {
		a.Observe(busy)
	}
	c.advance(time.Second)
	a.Observe(failed(1))
	c.advance(time.Second)
	a.Observe(failed(2))
	c.advance(time.Second)
	a.Observe(failed(3)) // it-pod is at 3: h1, the oldest single, goes
	r := a.Report()
	if len(r.Failures) != 3 || r.Failures[0].Host != "h0.example.com" || r.Failures[0].Count != 5 || r.Dropped != 1 {
		t.Fatalf("per pod: %+v", r)
	}
	for _, f := range r.Failures {
		if f.Host == "h1.example.com" {
			t.Fatal("the oldest single was kept")
		}
	}
	// other-pod fills the node's fourth slot, then evicts on the node: it-pod's weakest, h2.
	other := func(i int) accesslog.Entry {
		return with(failed(i), func(e *accesslog.Entry) { e.Source = netip.MustParseAddrPort("172.30.0.22:1") })
	}
	c.advance(time.Second)
	a.Observe(other(10))
	c.advance(time.Second)
	a.Observe(other(11))
	r = a.Report()
	if len(r.Failures) != 4 || r.Dropped != 2 || a.Snapshot().Evicted != 2 {
		t.Fatalf("per node: %+v, %+v", r, a.Snapshot())
	}
	for _, f := range r.Failures {
		if f.Host == "h2.example.com" {
			t.Fatal("the node's oldest single was kept")
		}
	}
	if r.Failures[0].Host != "h0.example.com" {
		t.Fatalf("the busy pair was evicted: %+v", r.Failures)
	}
}

// A flood of unique failures keeps memory flat: the pairs stay at the cap and the busy ones stay.
func TestAFloodStaysWithinTheBounds(t *testing.T) {
	a, _ := newAgg(t, Config{})
	busy := failed(-1)
	for range 10 {
		a.Observe(busy)
	}
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	flood := func(from, to int) {
		for i := from; i < to; i++ {
			a.Observe(failed(i))
			if i%3 == 0 {
				a.Observe(busy)
			}
		}
	}
	flood(0, 10_000)
	before := heap()
	flood(10_000, 100_000)
	after := heap()
	s := a.Snapshot()
	if s.Kept > DefaultPerPod || s.Failures != 100_010+33_334 || s.Evicted != 100_000-(DefaultPerPod-1) {
		t.Fatalf("stats %+v", s)
	}
	if after > before+1<<20 {
		t.Fatalf("heap grew from %d to %d over 90k more failures", before, after)
	}
	if r := a.Report(); len(r.Failures) > DefaultPerPod || r.Failures[0].Host != busy.ServerName {
		t.Fatalf("report %d failures, first %+v", len(r.Failures), r.Failures[0])
	}
}

func TestAPairNotSeenForTheTTLIsForgotten(t *testing.T) {
	a, c := newAgg(t, Config{TTL: time.Hour})
	a.Observe(failed(1))
	c.advance(59 * time.Minute)
	if r := a.Report(); len(r.Failures) != 1 {
		t.Fatalf("forgotten early: %+v", r)
	}
	c.advance(time.Minute)
	if r := a.Report(); len(r.Failures) != 0 || r.Dropped != 0 || a.Snapshot().Expired != 1 {
		t.Fatalf("after the TTL: %+v, %+v", r, a.Snapshot())
	}
}

func TestTheReportIsBoundedForTheStatusSchema(t *testing.T) {
	a, _ := newAgg(t, Config{PerPod: 1000, PerNode: 1000})
	for i := range 200 {
		a.Observe(failed(i))
	}
	long := with(conn(fmt.Sprintf("%0254d.example.com", 0)), func(e *accesslog.Entry) { e.DownstreamFailure = unknownCA; e.Protocol = 0 })
	a.Observe(long)
	r := a.Report()
	if len(r.Failures) != v1alpha1.MaxGatewayFailures {
		t.Fatalf("%d failures, want %d", len(r.Failures), v1alpha1.MaxGatewayFailures)
	}
	for _, f := range r.Failures {
		if len(f.Host) > 253 {
			t.Fatalf("host of %d characters", len(f.Host))
		}
	}
}

// A decrypted connection that served requests and ended in a reset carries a TLS reason too; it is no handshake failure.
func TestAResetAfterRequestsIsNotAHandshakeFailure(t *testing.T) {
	a, _ := newAgg(t, Config{})
	a.Observe(failed(1))
	reset := with(conn("stream.example.com"), func(e *accesslog.Entry) {
		e.DownstreamFailure = "TLS_error:|33554536:system library:OPENSSL_internal:Connection reset by peer:TLS_error_end"
	})
	a.Observe(reset)
	a.Observe(reset)
	r := a.Report()
	if len(r.Failures) != 1 || r.Failures[0].Host != "h1.example.com" {
		t.Fatalf("report %+v", r.Failures)
	}
	if last := a.Snapshot().LastHandshakeFailure; last != unknownCA {
		t.Fatalf("last handshake failure overwritten: %q", last)
	}
}

// Closes seen once wait apart: idle pre-connects never push a real failure out of the report.
func TestSinglesTakeNoReportSlot(t *testing.T) {
	a, _ := newAgg(t, Config{PerPod: 4, SeenOnce: 8})
	a.Observe(failed(1))
	for i := range 40 {
		a.Observe(with(conn(fmt.Sprintf("pre%d.example.com", i)), func(e *accesslog.Entry) { e.Protocol = 0 }))
	}
	r := a.Report()
	if len(r.Failures) != 1 || r.Failures[0].Host != "h1.example.com" || r.Dropped != 0 {
		t.Fatalf("report %+v", r)
	}
	if s := a.Snapshot(); s.Kept != 1 || s.Waiting != 8 || s.Evicted != 0 {
		t.Fatalf("stats %+v", s)
	}
	// The newest waiting single repeats and is shown, first seen at its first close.
	last := with(conn("pre39.example.com"), func(e *accesslog.Entry) { e.Protocol = 0 })
	a.Observe(last)
	r = a.Report()
	if len(r.Failures) != 2 || r.Failures[0].Host != "pre39.example.com" || r.Failures[0].Count != 2 {
		t.Fatalf("after a repeat: %+v", r.Failures)
	}
	// The oldest single was pushed out of the waiting set, so its repeat starts over.
	a.Observe(with(conn("pre0.example.com"), func(e *accesslog.Entry) { e.Protocol = 0 }))
	if r := a.Report(); len(r.Failures) != 2 {
		t.Fatalf("an evicted single counted on its repeat: %+v", r.Failures)
	}
}

// A pod that left the node takes its pairs, and its waiting closes, with it.
func TestPairsOfPodsThatLeftAreForgotten(t *testing.T) {
	a, _ := newAgg(t, Config{})
	a.Observe(failed(1))
	a.Observe(with(failed(2), func(e *accesslog.Entry) { e.Source = netip.MustParseAddrPort("172.30.0.22:1") }))
	a.Observe(with(conn("pre.example.com"), func(e *accesslog.Entry) { e.Protocol = 0 }))
	a.SetPods([]nodeview.Pod{{Namespace: "it", Name: "other-pod", Addrs: []netip.Addr{netip.MustParseAddr("172.30.0.22")}}})
	r := a.Report()
	if len(r.Failures) != 1 || r.Failures[0].Pod != "other-pod" {
		t.Fatalf("report %+v", r.Failures)
	}
	if s := a.Snapshot(); s.Gone != 1 || s.Kept != 1 || s.Waiting != 0 {
		t.Fatalf("stats %+v", s)
	}
}

// A name in any case is one key, so its closes meet the repeat threshold together.
func TestTheHostIsOneKeyInAnyCase(t *testing.T) {
	a, _ := newAgg(t, Config{})
	a.Observe(with(conn("API.Example.com"), func(e *accesslog.Entry) { e.Protocol = 0 }))
	a.Observe(with(conn("api.example.com"), func(e *accesslog.Entry) { e.Protocol = 0 }))
	r := a.Report()
	if len(r.Failures) != 1 || r.Failures[0].Host != "api.example.com" || r.Failures[0].Count != 2 {
		t.Fatalf("report %+v", r.Failures)
	}
}

// A pair seen again past the TTL starts over: no stale count, no stale firstSeen.
func TestAPairPastTheTTLStartsOver(t *testing.T) {
	a, c := newAgg(t, Config{TTL: time.Hour})
	for range 5 {
		a.Observe(failed(1))
	}
	c.advance(2 * time.Hour)
	a.Observe(failed(1))
	r := a.Report()
	if len(r.Failures) != 1 || r.Failures[0].Count != 1 || !r.Failures[0].FirstSeen.Equal(&r.Failures[0].LastSeen) || a.Snapshot().Expired != 1 {
		t.Fatalf("report %+v, stats %+v", r.Failures, a.Snapshot())
	}
}

// The no-SNI chains' names are the gateway's own: the refusal check never applies there.
func TestRefusalsApplyOnlyOnTheSNIChain(t *testing.T) {
	a, _ := newAgg(t, Config{Refusals: refusals{"ip-172-30-0-30-p443.nosni.invalid": true}})
	a.Observe(with(conn("ip-172-30-0-30-p443.nosni.invalid"), func(e *accesslog.Entry) {
		e.Chain = "nosni-ip-172-30-0-30-p443"
		e.DownstreamFailure = unknownCA
		e.Protocol = 0
	}))
	if r := a.Report(); len(r.Failures) != 1 || r.Failures[0].Kind != v1alpha1.GatewayFailureHandshake {
		t.Fatalf("report %+v", r.Failures)
	}
}
