package extproc

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/types/known/structpb"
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
	dns := &fakeDNS{answers: map[string][]netip.Addr{"example.org": addrs("203.0.113.5", "2001:db8::5")}}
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
