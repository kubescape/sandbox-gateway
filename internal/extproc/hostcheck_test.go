package extproc

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"google.golang.org/protobuf/types/known/structpb"
	"sigs.k8s.io/yaml"
)

// fakeDNS answers from a table and counts lookups.
type fakeDNS struct {
	mu      sync.Mutex
	answers map[string][]netip.Addr
	calls   int
}

func (f *fakeDNS) resolve(_ context.Context, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	a, ok := f.answers[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return a, nil
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestHostUnverified(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]netip.Addr{"example.org": addrs("203.0.113.5", "2001:db8::5"), "v4only.example": addrs("203.0.113.5")}}
	c := newHostCache(dns.resolve, nil)
	for _, tc := range []struct {
		name, authority, sni, dst string
		want                      bool
	}{
		{"TLS, Host is the SNI", "api.example.com:443", "api.example.com", "198.51.100.1:443", false},
		{"TLS, Host case and dot differ only", "API.Example.com.", "api.example.com", "198.51.100.1:443", false},
		{"TLS, Host is another name", "other.example.com", "api.example.com", "198.51.100.1:443", true},
		{"plain, Host resolves to the destination", "example.org", "", "203.0.113.5:80", false},
		{"plain, IPv6 destination among the answers", "example.org:8080", "", "[2001:db8::5]:8080", false},
		{"plain, Host resolves elsewhere", "example.org", "", "198.51.100.9:80", true},
		{"plain, Host does not resolve", "nowhere.example", "", "203.0.113.5:80", true},
		{"plain, IP Host is the destination", "203.0.113.5:80", "", "203.0.113.5:80", false},
		{"plain, IP Host is another address", "198.51.100.9", "", "203.0.113.5:80", true},
		{"plain, empty Host", "", "", "203.0.113.5:80", true},
		{"no SNI and no destination: nothing to check", "anything", "", "", false},
		{"plain, bracketed IPv6 Host is the destination", "[2001:db8::5]:8080", "", "[2001:db8::5]:8080", false},
		{"plain, IPv6 Host without a port, spelled out", "[2001:DB8:0:0::5]", "", "[2001:db8::5]:80", false},
		{"plain, IPv6 Host is another address", "[2001:db8::6]", "", "[2001:db8::5]:80", true},
		{"plain, IPv4-mapped Host is the IPv4 destination", "[::ffff:203.0.113.5]", "", "203.0.113.5:80", false},
		{"plain, IPv4 Host and its mapped destination", "203.0.113.5", "", "[::ffff:203.0.113.5]:80", false},
		{"plain, IPv6 destination, Host resolves to IPv4 only", "v4only.example", "", "[2001:db8::5]:80", true},
		{"TLS, IPv6 Host and SNI spelled differently", "[2001:DB8:0::5]:443", "2001:db8::5", "[2001:db8::5]:443", false},
		{"TLS, IPv4-mapped Host and IPv4 SNI", "[::ffff:203.0.113.5]", "203.0.113.5", "203.0.113.5:443", false},
		{"TLS, IPv6 Host is not the SNI", "[2001:db8::6]", "2001:db8::5", "[2001:db8::5]:443", true},
	} {
		if got := c.hostUnverified(context.Background(), tc.authority, tc.sni, tc.dst); got != tc.want {
			t.Errorf("%s: unverified = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestResolutionsAreCachedFor30s(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]netip.Addr{"example.org": addrs("203.0.113.5")}}
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	c := newHostCache(dns.resolve, func() time.Time { return now })
	for i := 0; i < 3; i++ {
		c.hostUnverified(context.Background(), "example.org", "", "203.0.113.5:80")
	}
	if dns.calls != 1 {
		t.Fatalf("%d lookups within the TTL, want 1", dns.calls)
	}
	// The answer changes; it is picked up once the entry expires.
	dns.answers["example.org"] = addrs("198.51.100.1")
	now = now.Add(29 * time.Second)
	if c.hostUnverified(context.Background(), "example.org", "", "203.0.113.5:80") {
		t.Fatal("re-resolved before the TTL")
	}
	now = now.Add(2 * time.Second)
	if !c.hostUnverified(context.Background(), "example.org", "", "203.0.113.5:80") || dns.calls != 2 {
		t.Fatalf("after the TTL: calls = %d", dns.calls)
	}
}

func plainAttrs(src, dst string) map[string]*structpb.Struct {
	s, _ := structpb.NewStruct(map[string]any{"source.address": src, "destination.address": dst})
	return map[string]*structpb.Struct{"envoy.filters.http.ext_proc": s}
}

func plainRequest(t *testing.T, h *harness, authority, dst string) {
	t.Helper()
	st := h.stream(t)
	must(t, st.Send(&extprocv3.ProcessingRequest{
		Attributes: plainAttrs(testSource, dst),
		Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
			Headers: hdrs(":method", "POST", ":path", "/v1/messages", ":authority", authority)}}}))
	r := recv(t, st)
	if r.GetImmediateResponse() == nil {
		sendBody(t, st, reqBody, true)
		r = recv(t, st)
	}
	if v := r.GetDynamicMetadata().GetFields()["kubescape.sandbox.audit"].GetStructValue().GetFields()["host_unverified"]; v != nil {
		h.lastMeta = v.GetBoolValue()
	} else {
		h.lastMeta = false
	}
	must(t, st.CloseSend())
}

func TestAnUnverifiedPlainHostReachesTheEvaluatorAndTheRecords(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]netip.Addr{"example.org": addrs("203.0.113.5")}}
	f := allowAll()
	_, h := start(t, Config{Evaluator: f, Resolve: dns.resolve})

	plainRequest(t, h, "example.org", "198.51.100.9:80")
	rec := h.waitRecords(t, 1)[0]
	if !rec.HostUnverified || !f.lastRequest().HostUnverified || !h.lastMeta {
		t.Fatalf("record %v, evaluator %v, access log %v", rec.HostUnverified, f.lastRequest().HostUnverified, h.lastMeta)
	}
	if g := rec.C7().Gateway; g["host_unverified"] != true {
		t.Fatalf("verdict record: %v", g["host_unverified"])
	}
	// Negative control: the same request to an address Host resolves to.
	plainRequest(t, h, "example.org", "203.0.113.5:80")
	rec = h.waitRecords(t, 2)[1]
	if rec.HostUnverified || f.lastRequest().HostUnverified || h.lastMeta {
		t.Fatalf("a matching destination was marked unverified")
	}
}

// gatedDNS blocks every lookup until release is closed, and honours its ctx.
type gatedDNS struct {
	release chan struct{}
	mu      sync.Mutex
	calls   int
	answer  []netip.Addr
	err     error
}

func (g *gatedDNS) resolve(ctx context.Context, _ string) ([]netip.Addr, error) {
	g.mu.Lock()
	g.calls++
	g.mu.Unlock()
	select {
	case <-g.release:
		return g.answer, g.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (g *gatedDNS) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestACallerThatGoesAwayDoesNotPoisonTheCache(t *testing.T) {
	g := &gatedDNS{release: make(chan struct{}), answer: addrs("203.0.113.5")}
	c := newHostCache(g.resolve, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { done <- c.hostUnverified(ctx, "example.org", "", "203.0.113.5:80") }()
	waitUntil(t, func() bool { return g.count() == 1 })
	cancel() // the client resets mid-lookup
	if !<-done {
		t.Fatal("a caller that went away got a verified answer")
	}
	close(g.release) // the shared lookup goes on and succeeds
	waitUntil(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return len(c.inflight) == 0 })
	if c.hostUnverified(context.Background(), "example.org", "", "203.0.113.5:80") {
		t.Fatal("the next request found the cancelled caller's error")
	}
	if g.count() != 1 {
		t.Fatalf("%d lookups; the finished one should be cached", g.count())
	}
}

func TestATimedOutLookupIsNotCached(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]netip.Addr{}}
	timeouts := 0
	c := newHostCache(func(ctx context.Context, host string) ([]netip.Addr, error) {
		timeouts++
		return nil, context.DeadlineExceeded
	}, nil)
	c.hostUnverified(context.Background(), "slow.example", "", "203.0.113.5:80")
	c.hostUnverified(context.Background(), "slow.example", "", "203.0.113.5:80")
	if timeouts != 2 {
		t.Fatalf("%d lookups; a timeout must not be cached", timeouts)
	}
	// Negative control: a real answer, even "no such host", is cached.
	c = newHostCache(dns.resolve, nil)
	c.hostUnverified(context.Background(), "nowhere.example", "", "203.0.113.5:80")
	c.hostUnverified(context.Background(), "nowhere.example", "", "203.0.113.5:80")
	if dns.calls != 1 {
		t.Fatalf("%d lookups for a cached NXDOMAIN", dns.calls)
	}
}

func TestConcurrentAsksForOneHostShareOneLookup(t *testing.T) {
	g := &gatedDNS{release: make(chan struct{}), answer: addrs("203.0.113.5")}
	c := newHostCache(g.resolve, nil)
	var wg sync.WaitGroup
	ask := func(host string) {
		wg.Add(1)
		go func() { defer wg.Done(); c.hostUnverified(context.Background(), host, "", "203.0.113.5:80") }()
	}
	for i := 0; i < 10; i++ {
		ask("example.org")
	}
	waitUntil(t, func() bool { return g.count() >= 1 })
	time.Sleep(20 * time.Millisecond)
	close(g.release)
	wg.Wait()
	if g.count() != 1 {
		t.Fatalf("%d lookups for ten concurrent asks", g.count())
	}
	// Negative control: different hosts each get their own lookup.
	g2 := &gatedDNS{release: make(chan struct{}), answer: addrs("203.0.113.5")}
	c = newHostCache(g2.resolve, nil)
	close(g2.release)
	for _, h := range []string{"a.example", "b.example", "c.example"} {
		c.hostUnverified(context.Background(), h, "", "203.0.113.5:80")
	}
	if g2.count() != 3 {
		t.Fatalf("%d lookups for three hosts", g2.count())
	}
}

func TestAnUnattributedConnectionCostsNoLookup(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]netip.Addr{"example.org": addrs("203.0.113.5")}}
	_, h := start(t, Config{Evaluator: allowAll(), Resolve: dns.resolve})
	st := h.stream(t)
	must(t, st.Send(&extprocv3.ProcessingRequest{
		Attributes: plainAttrs("10.0.0.6:1111", "203.0.113.5:80"), // not in the connection table
		Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
			Headers: hdrs(":method", "GET", ":path", "/", ":authority", "example.org")}}}))
	wantRejected(t, recv(t, st), h, "no_connection_entry")
	if dns.calls != 0 {
		t.Fatalf("%d lookups for a rejected connection", dns.calls)
	}
	// Negative control: an attributed connection is checked.
	plainRequest(t, h, "example.org", "203.0.113.5:80")
	if dns.calls != 1 {
		t.Fatalf("%d lookups for an attributed connection", dns.calls)
	}
}

func TestASingleLabelHostToAPrivateDestinationIsUnverifiedWithoutALookup(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]netip.Addr{"my-svc": addrs("10.96.0.10"), "public": addrs("203.0.113.5")}}
	c := newHostCache(dns.resolve, nil)
	for _, host := range []string{"my-svc", "MY-SVC.", "my-svc:8080"} {
		for _, dst := range []string{"10.96.0.10:80", "172.16.0.1:80", "192.168.1.1:80", "100.64.0.1:80", "127.0.0.1:80", "169.254.169.254:80", "[fd00::1]:80", "[::ffff:10.96.0.10]:80"} {
			if !c.hostUnverified(context.Background(), host, "", dst) {
				t.Errorf("%s -> %s: a single label was verified", host, dst)
			}
		}
	}
	if dns.calls != 0 {
		t.Fatalf("%d lookups for single labels to private destinations", dns.calls)
	}
	// Negative controls: an IP Host equal to the private destination, and a single label to a public one.
	if c.hostUnverified(context.Background(), "10.96.0.10:80", "", "[::ffff:10.96.0.10]:80") {
		t.Fatal("an IP Host equal to the private destination was unverified")
	}
	if c.hostUnverified(context.Background(), "public", "", "203.0.113.5:80") || dns.calls != 1 {
		t.Fatalf("a single label to a public destination: calls = %d", dns.calls)
	}
}

func TestMultiLabelHostsToAPrivateDestinationAreResolved(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]netip.Addr{
		"corp.internal":                 addrs("10.1.2.3"),
		"my-svc.ns.svc.cluster.local":   addrs("10.96.0.10"),
		"other.ns.svc.cluster.local":    addrs("10.96.0.99"),
		"db.corp.example":               addrs("10.1.2.4"),
		"my-svc.ns.svc.cluster.example": addrs("10.96.0.11"),
		"my-svc.svc.svc.cluster.local":  addrs("10.96.0.12"),
	}}
	c := newHostCache(dns.resolve, nil)
	for _, tc := range []struct {
		host, dst string
		want      bool
	}{
		{"corp.internal", "10.1.2.3:80", false},                 // a private zone, as is
		{"my-svc.ns", "10.96.0.10:80", false},                   // through name.ns.svc.<domain>
		{"my-svc.ns:8080", "[::ffff:10.96.0.10]:8080", false},   // IPv4-mapped destination
		{"my-svc.ns.svc", "10.96.0.10:80", false},               // through name.ns.svc.<domain>
		{"my-svc.ns.svc.cluster.local", "10.96.0.10:80", false}, // fully qualified
		{"db.corp.example", "10.1.2.4:5432", false},             // fully qualified
		{"my-svc.ns", "10.96.0.99:80", true},                    // resolves elsewhere
		{"other.ns.svc", "10.96.0.10:80", true},                 // resolves elsewhere
		{"corp.internal", "10.9.9.9:80", true},                  // resolves elsewhere
		{"nowhere.ns", "10.96.0.10:80", true},                   // resolves nowhere
		{"my-svc.svc", "10.96.0.12:80", false},                  // namespace named svc
		{"my-svc.svc", "10.96.0.10:80", true},                   // namespace named svc, resolves elsewhere
	} {
		if got := c.hostUnverified(context.Background(), tc.host, "", tc.dst); got != tc.want {
			t.Errorf("%s -> %s: unverified = %v, want %v", tc.host, tc.dst, got, tc.want)
		}
	}
	// The cluster domain comes from the search list.
	c.clusterDomain = "cluster.example"
	if c.hostUnverified(context.Background(), "my-svc.ns", "", "10.96.0.11:80") {
		t.Fatal("name.ns was not qualified with the configured cluster domain")
	}
}

func TestSystemLookupsAreFullyQualified(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	orig := lookupNetIP
	t.Cleanup(func() { lookupNetIP = orig })
	lookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, host)
		return nil, errors.New("no such host")
	}
	for _, tc := range []struct {
		host, dst string
		want      []string
	}{
		{"pod-0.headless-svc", "10.0.0.5:80", []string{"pod-0.headless-svc.", "pod-0.headless-svc.svc.cluster.local."}},
		{"my-svc.svc", "10.0.0.5:80", []string{"my-svc.svc.", "my-svc.svc.svc.cluster.local."}},
		{"my-svc.ns.svc", "10.0.0.5:80", []string{"my-svc.ns.svc.cluster.local."}},
		{"ollama.ai.svc.cluster.local", "10.0.0.5:80", []string{"ollama.ai.svc.cluster.local."}},
		{"public", "203.0.113.5:80", []string{"public."}},
		{"API.Example.com.", "203.0.113.5:80", []string{"api.example.com."}},
	} {
		asked = nil
		c := newHostCache(nil, nil)
		c.clusterDomain = "cluster.local"
		if !c.hostUnverified(context.Background(), tc.host, "", tc.dst) {
			t.Errorf("%s: verified with no answers", tc.host)
		}
		mu.Lock()
		got := strings.Join(asked, " ")
		mu.Unlock()
		if want := strings.Join(tc.want, " "); got != want {
			t.Errorf("%s: looked up %q, want %q", tc.host, got, want)
		}
	}
}

func TestClusterDomainFromResolvConf(t *testing.T) {
	for conf, want := range map[string]string{
		"nameserver 10.96.0.10\nsearch kubescape.svc.cluster.local svc.cluster.local cluster.local\noptions ndots:5\n": "cluster.local",
		"search ns.svc.corp.k8s. svc.corp.k8s. corp.k8s.\n":                                                            "corp.k8s",
		"search example.com\n": "cluster.local",
		"":                     "cluster.local",
	} {
		if got := clusterDomainFrom(conf); got != want {
			t.Errorf("%q: %q, want %q", conf, got, want)
		}
	}
}

const inClusterRules = `
default: {llm: deny, mcp: deny, other: deny}
rules:
  - name: r/allow-ollama
    target: {host: [ollama.ai.svc.cluster.local, ollama.ai, ollama]}
    action: allow
`

// The enforce outcome for plain HTTP to an in-cluster service: name.ns and the
// fully qualified name satisfy the allow, a single label never does.
func TestEnforceOnPlainHTTPToAnInClusterService(t *testing.T) {
	var h v1alpha1.HTTPSection
	if err := yaml.UnmarshalStrict([]byte(inClusterRules), &h); err != nil {
		t.Fatal(err)
	}
	s := plugin.PolicySection{Ref: plugin.PolicyRef{UID: "uid-ic", Generation: 1}, Mode: "enforce", HTTP: h}
	dns := &fakeDNS{answers: map[string][]netip.Addr{
		"ollama.ai.svc.cluster.local": addrs("10.96.0.20"), "ollama": addrs("10.96.0.20"),
	}}
	c := newHostCache(dns.resolve, nil)
	e := evaluator.New(oneProvider{})
	for _, tc := range []struct{ host, action, rule string }{
		{"ollama.ai.svc.cluster.local:11434", "allow", "r/allow-ollama"},
		{"ollama.ai:11434", "allow", "r/allow-ollama"},
		{"ollama:11434", "deny", "default/other"},
	} {
		unverified := c.hostUnverified(context.Background(), tc.host, "", "10.96.0.20:11434")
		v := e.Evaluate(context.Background(), plugin.Request{Host: tc.host, Method: "POST", Path: "/api/chat",
			Sections: []plugin.PolicySection{s}, HostUnverified: unverified})
		if v.Action != tc.action || v.Rule != tc.rule || v.Mode != "enforce" {
			t.Errorf("%s: got %s/%s/%s, want %s/%s", tc.host, v.Action, v.Rule, v.Mode, tc.action, tc.rule)
		}
	}
}

func TestAPrivateDestinationRecordsTheHostAsSent(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]netip.Addr{"my-svc": addrs("10.96.0.10")}}
	f := allowAll()
	_, h := start(t, Config{Evaluator: f, Resolve: dns.resolve})

	plainRequest(t, h, "my-svc:8080", "10.96.0.10:8080")
	rec := h.waitRecords(t, 1)[0]
	if rec.Authority != "my-svc:8080" || !rec.HostUnverified || !f.lastRequest().HostUnverified || !h.lastMeta {
		t.Fatalf("authority %q, record %v, evaluator %v, access log %v", rec.Authority, rec.HostUnverified, f.lastRequest().HostUnverified, h.lastMeta)
	}
}

func TestAFloodOfUniqueHostsDoesNotEvictAHotEntry(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]netip.Addr{"hot.example": addrs("203.0.113.5")}}
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	c := newHostCache(dns.resolve, func() time.Time { return now })
	c.max = 16
	hot := func() { c.hostUnverified(context.Background(), "hot.example", "", "203.0.113.5:80") }
	hot()
	for i := 0; i < 1000; i++ {
		if i%8 == 0 {
			hot()
		}
		c.hostUnverified(context.Background(), "flood-"+strconv.Itoa(i)+".example", "", "203.0.113.5:80")
	}
	hot()
	if got := dns.calls; got != 1+1000 {
		t.Fatalf("%d lookups; the hot host should have been resolved once", got)
	}
	if n := c.lru.Len(); n != 16 || len(c.entries) != 16 {
		t.Fatalf("cache holds %d/%d entries, want 16", n, len(c.entries))
	}
	// Negative control: the oldest flood host was evicted and is resolved again.
	c.hostUnverified(context.Background(), "flood-0.example", "", "203.0.113.5:80")
	if dns.calls != 1002 {
		t.Fatalf("%d lookups; flood-0 should have been evicted", dns.calls)
	}
}

// The system lookup asks for A and AAAA, so a Host whose only answer is IPv6 verifies an IPv6 destination.
func TestSystemLookupsAskForBothFamilies(t *testing.T) {
	orig := lookupNetIP
	t.Cleanup(func() { lookupNetIP = orig })
	var network string
	lookupNetIP = func(_ context.Context, n, _ string) ([]netip.Addr, error) {
		network = n
		if n != "ip" {
			return addrs("203.0.113.5"), nil
		}
		return addrs("203.0.113.5", "2001:db8::5"), nil
	}
	c := newHostCache(nil, nil)
	if c.hostUnverified(context.Background(), "dual.example", "", "[2001:db8::5]:80") {
		t.Fatalf("an IPv6 destination among the AAAA answers is unverified (looked up %q)", network)
	}
	if network != "ip" {
		t.Fatalf("looked up network %q, want ip (A and AAAA)", network)
	}
}

func TestTheHostRuleOnANoSNIChain(t *testing.T) {
	const name = "ip-203-0-113-5-p443.nosni.invalid"
	dns := &fakeDNS{answers: map[string][]netip.Addr{"example.org": addrs("203.0.113.5")}}
	strict := newHostCache(dns.resolve, nil)
	named := newHostCache(dns.resolve, nil)
	named.noSNINamedHost = true
	for _, tc := range []struct {
		name, authority, dst string
		strict, named        bool
	}{
		{"Host is the destination IP", "203.0.113.5", "203.0.113.5:443", false, false},
		{"Host is the destination IP with a port", "203.0.113.5:443", "203.0.113.5:443", false, false},
		{"Host is another IP", "198.51.100.9", "203.0.113.5:443", true, true},
		// A named Host goes upstream as the SNI and the certificate is checked against it.
		{"Host is a name, even one resolving to the destination", "example.org", "203.0.113.5:443", true, false},
		{"empty Host", "", "203.0.113.5:443", true, true},
		{"IPv6 Host and destination", "[2001:db8::5]", "[2001:db8::5]:443", false, false},
		{"IPv6 Host spelled out, with a port", "[2001:DB8:0:0::5]:443", "[2001:db8::5]:443", false, false},
		{"IPv6 Host is another address", "[2001:db8::6]", "[2001:db8::5]:443", true, true},
		{"IPv4-mapped Host and the IPv4 destination", "[::ffff:203.0.113.5]", "203.0.113.5:443", false, false},
		{"IP Host, no destination", "203.0.113.5", "", true, true},
	} {
		if got := strict.hostUnverified(context.Background(), tc.authority, name, tc.dst); got != tc.strict {
			t.Errorf("strict, %s: unverified = %v, want %v", tc.name, got, tc.strict)
		}
		if got := named.hostUnverified(context.Background(), tc.authority, name, tc.dst); got != tc.named {
			t.Errorf("named Host allowed, %s: unverified = %v, want %v", tc.name, got, tc.named)
		}
	}
	if dns.calls != 0 {
		t.Fatalf("%d lookups: the no-SNI rule never resolves", dns.calls)
	}
	// Negative control: the same Host with a real SNI is checked against the SNI.
	if strict.hostUnverified(context.Background(), "203.0.113.5", "api.example.com", "203.0.113.5:443") != true {
		t.Fatal("an IP Host on an SNI connection passed")
	}
}

func tlsAttrs(src, dst, sni string) map[string]*structpb.Struct {
	s, _ := structpb.NewStruct(map[string]any{"source.address": src, "destination.address": dst, "connection.requested_server_name": sni})
	return map[string]*structpb.Struct{"envoy.filters.http.ext_proc": s}
}

func TestANoSNIConnectionIsRecordedAsHavingNoSNI(t *testing.T) {
	f := allowAll()
	_, h := start(t, Config{Evaluator: f})
	send := func(authority, sni string) {
		t.Helper()
		st := h.stream(t)
		must(t, st.Send(&extprocv3.ProcessingRequest{
			Attributes: tlsAttrs(testSource, "203.0.113.5:443", sni),
			Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
				Headers: hdrs(":method", "POST", ":path", "/v1/messages", ":authority", authority)}}}))
		if r := recv(t, st); r.GetImmediateResponse() == nil {
			sendBody(t, st, reqBody, true)
			recv(t, st)
		}
		must(t, st.CloseSend())
	}
	send("203.0.113.5", "ip-203-0-113-5-p443.nosni.invalid")
	rec := h.waitRecords(t, 1)[0]
	if !rec.NoSNI || rec.HostUnverified || rec.C7().Gateway["no_sni"] != true {
		t.Fatalf("no_sni %v, host_unverified %v, verdict record %v", rec.NoSNI, rec.HostUnverified, rec.C7().Gateway["no_sni"])
	}
	send("example.org", "ip-203-0-113-5-p443.nosni.invalid")
	if rec = h.waitRecords(t, 2)[1]; !rec.NoSNI || !rec.HostUnverified || !f.lastRequest().HostUnverified {
		t.Fatalf("a named Host on a no-SNI chain: no_sni %v, host_unverified %v", rec.NoSNI, rec.HostUnverified)
	}
	// Negative control: a real SNI is not "no SNI".
	send("api.example.com", "api.example.com")
	if rec = h.waitRecords(t, 3)[2]; rec.NoSNI || rec.HostUnverified {
		t.Fatalf("an SNI connection: no_sni %v, host_unverified %v", rec.NoSNI, rec.HostUnverified)
	}
	if _, ok := rec.C7().Gateway["no_sni"]; ok {
		t.Fatal("no_sni in the verdict record of an SNI connection")
	}
}

func TestTheNamedHostSwitchReachesTheHostCheck(t *testing.T) {
	s := New(Config{NoSNINamedHost: true})
	if !s.hosts.noSNINamedHost {
		t.Fatal("NoSNINamedHost did not reach the host check")
	}
	if New(Config{}).hosts.noSNINamedHost {
		t.Fatal("named Hosts allowed by default")
	}
}

// An SNI that matches Host does not tie the connection to a private or
// in-cluster destination: the name must resolve there, as on the plain chain.
func TestTLSToAPrivateDestinationNeedsTheSNIToResolveThere(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]netip.Addr{
		"api.anthropic.com":                       addrs("160.79.104.10"),
		"mock-a.l7test.svc.cluster.local":         addrs("172.20.40.1"),
		"bedrock-runtime.us-east-1.amazonaws.com": addrs("10.21.5.6"), // PrivateLink with private DNS
		"172-20-0-1.sslip.io":                     addrs("172.20.0.1"),
	}}
	c := newHostCache(dns.resolve, nil)
	for _, tc := range []struct {
		name, sni, dst string
		want           bool
	}{
		{"approved name to the kube API ClusterIP", "api.anthropic.com", "172.20.0.1:443", true},
		{"approved name to the kubelet", "api.anthropic.com", "10.21.0.22:10250", true},
		{"approved name to a mapped private address", "api.anthropic.com", "[::ffff:10.21.0.22]:10250", true},
		{"approved name to a ULA", "api.anthropic.com", "[fd00::1]:443", true},
		{"approved name to the shared address space", "api.anthropic.com", "100.64.0.1:443", true},
		{"single label to a service", "kubernetes", "172.20.0.1:443", true},
		{"service name to its ClusterIP", "mock-a.l7test.svc.cluster.local", "172.20.40.1:443", false},
		{"service name to another ClusterIP", "mock-a.l7test.svc.cluster.local", "172.20.40.2:443", true},
		{"PrivateLink name to its endpoint", "bedrock-runtime.us-east-1.amazonaws.com", "10.21.5.6:443", false},
		{"name that resolves to the private destination", "172-20-0-1.sslip.io", "172.20.0.1:443", false},
		{"IP SNI equal to the private destination", "10.21.0.22", "10.21.0.22:10250", false},
		{"IP SNI not the private destination", "10.21.0.23", "10.21.0.22:10250", true},
		{"approved name to a public address", "api.anthropic.com", "104.20.23.154:443", false},
	} {
		if got := c.hostUnverified(context.Background(), tc.sni, tc.sni, tc.dst); got != tc.want {
			t.Errorf("%s: unverified = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The enforce outcome of the dev finding: an approved name dialled to the kube
// API or the kubelet falls to the default, before any upstream connection.
func TestEnforceOnTLSWithAnApprovedNameToAnInClusterAddress(t *testing.T) {
	var h v1alpha1.HTTPSection
	if err := yaml.UnmarshalStrict([]byte(`
default: {llm: deny, mcp: deny, other: deny}
rules:
  - name: r/allow-names
    target: {host: [api.example.com]}
    action: allow
`), &h); err != nil {
		t.Fatal(err)
	}
	s := plugin.PolicySection{Ref: plugin.PolicyRef{UID: "uid-sni", Generation: 1}, Mode: "enforce", HTTP: h}
	dns := &fakeDNS{answers: map[string][]netip.Addr{"api.example.com": addrs("203.0.113.5")}}
	c := newHostCache(dns.resolve, nil)
	e := evaluator.New(oneProvider{})
	for _, tc := range []struct{ dst, action, rule string }{
		{"203.0.113.5:443", "allow", "r/allow-names"},
		{"172.20.0.1:443", "deny", "default/other"},
		{"10.21.0.22:10250", "deny", "default/other"},
	} {
		unverified := c.hostUnverified(context.Background(), "api.example.com", "api.example.com", tc.dst)
		v := e.Evaluate(context.Background(), plugin.Request{Host: "api.example.com", Method: "GET", Path: "/version",
			Sections: []plugin.PolicySection{s}, HostUnverified: unverified})
		if v.Action != tc.action || v.Rule != tc.rule || v.Mode != "enforce" {
			t.Errorf("%s: got %s/%s/%s, want %s/%s", tc.dst, v.Action, v.Rule, v.Mode, tc.action, tc.rule)
		}
	}
}

// The processor reads the destination of an SNI connection from Envoy's attributes.
func TestAnSNIConnectionToTheKubeAPIIsRecordedUnverified(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]netip.Addr{"api.example.com": addrs("203.0.113.5")}}
	f := allowAll()
	_, h := start(t, Config{Evaluator: f, Resolve: dns.resolve})
	send := func(dst string) {
		t.Helper()
		st := h.stream(t)
		must(t, st.Send(&extprocv3.ProcessingRequest{
			Attributes: tlsAttrs(testSource, dst, "api.example.com"),
			Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
				Headers: hdrs(":method", "POST", ":path", "/v1/messages", ":authority", "api.example.com")}}}))
		if r := recv(t, st); r.GetImmediateResponse() == nil {
			sendBody(t, st, reqBody, true)
			recv(t, st)
		}
		must(t, st.CloseSend())
	}
	send("172.20.0.1:443")
	if rec := h.waitRecords(t, 1)[0]; !rec.HostUnverified || !f.lastRequest().HostUnverified {
		t.Fatalf("record %v, evaluator %v", rec.HostUnverified, f.lastRequest().HostUnverified)
	}
	// Negative control: the same SNI to a public address.
	send("198.51.100.1:443")
	if rec := h.waitRecords(t, 2)[1]; rec.HostUnverified || f.lastRequest().HostUnverified {
		t.Fatalf("public destination: record %v, evaluator %v", rec.HostUnverified, f.lastRequest().HostUnverified)
	}
}

// A two-label name tries itself and then name.svc.<domain>; both share one
// resolveTimeout, which is what HeaderAnswerBudget counts.
func TestATwoTryNameSharesOneDeadline(t *testing.T) {
	c := newHostCache(func(ctx context.Context, _ string) ([]netip.Addr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}, nil)
	start := time.Now()
	if !c.hostUnverified(context.Background(), "service.namespace", "service.namespace", "10.96.0.10:443") {
		t.Fatal("a name that never resolves was verified")
	}
	if took := time.Since(start); took > resolveTimeout+500*time.Millisecond {
		t.Fatalf("took %v, want at most one resolveTimeout (%v)", took, resolveTimeout)
	}
}
