package ads

import (
	"context"
	"io"
	"log/slog"
	"net"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/kubescape/sandbox-gateway/internal/ca"
)

type rig struct {
	srv    *Server
	minter *Minter
	clk    *clock
	issuer *ca.SelfSigned
	client discoveryv3.AggregatedDiscoveryServiceClient
}

// newRig serves a server over bufconn. The minter runs on a fake clock that
// sleeps for real, so rate-limit delays are real time.
func newRig(t *testing.T, cfg MinterConfig) *rig {
	t.Helper()
	clk := newClock()
	a, issuer := authority(t, clk, time.Hour)
	return newRigOn(t, cfg, clk, a, issuer)
}

// newRigOn is newRig over a given authority; issuer may be nil.
func newRigOn(t *testing.T, cfg MinterConfig, clk *clock, a *ca.Authority, issuer *ca.SelfSigned) *rig {
	t.Helper()
	cfg.Now = clk.now
	if cfg.Rate == 0 {
		cfg.Rate = -1
	}
	if cfg.IdleJitter == 0 {
		cfg.IdleJitter = -1
	}
	m := NewMinter(a, cfg)
	srv := New(m, slog.New(slog.NewTextHandler(io.Discard, nil)))
	lis := bufconn.Listen(1 << 20)
	g := grpc.NewServer()
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(g, srv)
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(g.Stop)
	conn, err := grpc.NewClient("passthrough:///buf",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &rig{srv: srv, minter: m, clk: clk, issuer: issuer, client: discoveryv3.NewAggregatedDiscoveryServiceClient(conn)}
}

// envoy is one client stream; responses arrive on a channel.
type envoy struct {
	t    *testing.T
	st   discoveryv3.AggregatedDiscoveryService_DeltaAggregatedResourcesClient
	resp chan *discoveryv3.DeltaDiscoveryResponse
}

func (r *rig) connect(t *testing.T) *envoy {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	st, err := r.client.DeltaAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e := &envoy{t: t, st: st, resp: make(chan *discoveryv3.DeltaDiscoveryResponse, 1024)}
	go func() {
		for {
			resp, err := st.Recv()
			if err != nil {
				close(e.resp)
				return
			}
			e.resp <- resp
		}
	}()
	return e
}

func (e *envoy) send(req *discoveryv3.DeltaDiscoveryRequest) {
	e.t.Helper()
	if err := e.st.Send(req); err != nil {
		e.t.Fatal(err)
	}
}

func (e *envoy) ask(names ...string) {
	e.t.Helper()
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: SecretTypeURL, ResourceNamesSubscribe: names})
}

// outcome is how one name was answered.
type outcome struct {
	leaf    *tlsv3.Secret
	version string
	refused bool
	at      time.Duration
}

// answers collects secret answers until every name has one or the wait ends.
// It returns what arrived, so a test can tell silence from an answer.
func (e *envoy) answers(wait time.Duration, names ...string) map[string]outcome {
	e.t.Helper()
	start := time.Now()
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	got := map[string]outcome{}
	deadline := time.After(wait)
	for len(got) < len(want) {
		select {
		case resp, ok := <-e.resp:
			if !ok {
				return got
			}
			if resp.GetTypeUrl() != SecretTypeURL {
				continue
			}
			for _, n := range resp.GetRemovedResources() {
				if want[n] {
					got[n] = outcome{refused: true, at: time.Since(start)}
				}
			}
			for _, r := range resp.GetResources() {
				if !want[r.GetName()] {
					continue
				}
				var sec tlsv3.Secret
				if err := r.GetResource().UnmarshalTo(&sec); err != nil {
					e.t.Fatal(err)
				}
				got[r.GetName()] = outcome{leaf: &sec, version: r.GetVersion(), at: time.Since(start)}
			}
		case <-deadline:
			return got
		}
	}
	return got
}

// next returns the next response of type typ, or nil if none comes in wait.
func (e *envoy) next(typ string, wait time.Duration) *discoveryv3.DeltaDiscoveryResponse {
	e.t.Helper()
	deadline := time.After(wait)
	for {
		select {
		case resp, ok := <-e.resp:
			if !ok {
				return nil
			}
			if resp.GetTypeUrl() == typ {
				return resp
			}
		case <-deadline:
			return nil
		}
	}
}

func TestEveryAskIsAnswered(t *testing.T) {
	r := newRig(t, MinterConfig{Cap: 3, Rate: 5, Burst: 2, MaxDelay: 250 * time.Millisecond})
	e := r.connect(t)
	names := []string{DefaultName, "ip-10-0-0-1.nosni.invalid", "10.0.0.1"}
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		names = append(names, n+".example.com")
	}
	e.ask(names...)
	got := e.answers(3*time.Second, names...)
	if len(got) != len(names) {
		var silent []string
		for _, n := range names {
			if _, ok := got[n]; !ok {
				silent = append(silent, n)
			}
		}
		t.Fatalf("no answer for %v", silent)
	}
	leaves := 0
	for _, o := range got {
		if !o.refused {
			leaves++
		}
	}
	if leaves != 3 || !got[DefaultName].refused || !got["ip-10-0-0-1.nosni.invalid"].refused || !got["10.0.0.1"].refused {
		t.Fatalf("leaves = %d, default refused %v", leaves, got[DefaultName].refused)
	}
}

// Negative control for TestEveryAskIsAnswered: when the leaf source never
// returns, the same collector reports silence.
func TestTheAnswerCollectorSeesSilence(t *testing.T) {
	r := newRig(t, MinterConfig{})
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	r.minter.leaves = hangingLeaves{block}
	e := r.connect(t)
	e.ask("a.example.com")
	if got := e.answers(200*time.Millisecond, "a.example.com"); len(got) != 0 {
		t.Fatalf("an answer arrived from a source that never returns: %v", got)
	}
}

type hangingLeaves struct{ block chan struct{} }

func (h hangingLeaves) Leaf(string) (ca.Leaf, error) {
	<-h.block
	return ca.Leaf{}, ca.ErrNoIntermediate
}
func (hangingLeaves) Forget(string)        {}
func (hangingLeaves) Signable(string) bool { return true }

func TestALeafIsSignedForTheNameAsked(t *testing.T) {
	r := newRig(t, MinterConfig{})
	e := r.connect(t)
	e.ask("api.example.com")
	o := e.answers(2*time.Second, "api.example.com")["api.example.com"]
	if o.leaf == nil {
		t.Fatalf("outcome = %+v", o)
	}
	cert := leafCert(t, ca.Leaf{CertPEM: o.leaf.GetTlsCertificate().GetCertificateChain().GetInlineBytes()})
	if !slices.Equal(cert.DNSNames, []string{"api.example.com"}) {
		t.Fatalf("SANs = %v", cert.DNSNames)
	}
	if o.version == "" || o.leaf.GetName() != "api.example.com" {
		t.Fatalf("resource name %q version %q", o.leaf.GetName(), o.version)
	}
}

func TestTheRateLimitDelaysAndThenRefusesOnTheStream(t *testing.T) {
	r := newRig(t, MinterConfig{Rate: 5, Burst: 1, MaxDelay: 300 * time.Millisecond})
	e := r.connect(t)
	e.ask("a.example.com")
	if o := e.answers(time.Second, "a.example.com")["a.example.com"]; o.leaf == nil {
		t.Fatal("first name not minted")
	}
	e.ask("b.example.com", "c.example.com")
	got := e.answers(2*time.Second, "b.example.com", "c.example.com")
	b, c := got["b.example.com"], got["c.example.com"]
	var delayed, refused outcome
	switch {
	case b.leaf != nil && c.refused:
		delayed, refused = b, c
	case c.leaf != nil && b.refused:
		delayed, refused = c, b
	default:
		t.Fatalf("want one delayed leaf and one refusal, got b=%+v c=%+v", b, c)
	}
	if delayed.at < 150*time.Millisecond {
		t.Fatalf("the second name was answered after %v, before its token", delayed.at)
	}
	if refused.at > 150*time.Millisecond {
		t.Fatalf("the refusal took %v; it must not wait", refused.at)
	}
	if n := r.minter.Counts(); n.RateLimited != 2 || n.RefusedRate != 1 {
		t.Fatalf("counts = %+v", n)
	}
}

// Negative control: no limit, the same asks are all minted at once.
func TestWithoutTheRateLimitTheStreamMintsAtOnce(t *testing.T) {
	r := newRig(t, MinterConfig{Rate: -1})
	e := r.connect(t)
	e.ask("a.example.com", "b.example.com", "c.example.com")
	got := e.answers(time.Second, "a.example.com", "b.example.com", "c.example.com")
	for n, o := range got {
		if o.leaf == nil || o.at > 150*time.Millisecond {
			t.Fatalf("%s: %+v", n, o)
		}
	}
	if len(got) != 3 {
		t.Fatalf("answers = %d", len(got))
	}
}

func TestOverTheCapIsRefusedAndCounted(t *testing.T) {
	r := newRig(t, MinterConfig{Cap: 1})
	e := r.connect(t)
	e.ask("a.example.com")
	e.answers(time.Second, "a.example.com")
	e.ask("b.example.com")
	if o := e.answers(time.Second, "b.example.com")["b.example.com"]; !o.refused {
		t.Fatalf("over the cap: %+v", o)
	}
	if n := r.minter.Counts(); n.RefusedOverCap != 1 || n.Cached != 1 {
		t.Fatalf("counts = %+v", n)
	}
	// A refused name is asked again on the next handshake, and refused again.
	e.ask("b.example.com")
	if o := e.answers(time.Second, "b.example.com")["b.example.com"]; !o.refused {
		t.Fatalf("asked again: %+v", o)
	}
}

func TestAnIdleNameIsReleasedAndMintedAgainWhenAsked(t *testing.T) {
	r := newRig(t, MinterConfig{IdleAfter: 10 * time.Minute})
	e := r.connect(t)
	e.ask("a.example.com", "b.example.com")
	first := e.answers(time.Second, "a.example.com", "b.example.com")
	r.clk.add(6 * time.Minute)
	r.minter.Touch("b.example.com")
	r.clk.add(5 * time.Minute)
	r.srv.Maintain()
	resp := e.next(SecretTypeURL, time.Second)
	if resp == nil || !slices.Equal(resp.GetRemovedResources(), []string{"a.example.com"}) || len(resp.GetResources()) != 0 {
		t.Fatalf("release = %v", resp)
	}
	if r.srv.Stats.Released.Load() != 1 {
		t.Fatal("release not counted")
	}
	e.ask("a.example.com")
	again := e.answers(time.Second, "a.example.com")["a.example.com"]
	if again.leaf == nil || again.version == first["a.example.com"].version {
		t.Fatalf("re-ask after release: %+v", again)
	}
}

func TestARenewedLeafIsPushedBeforeItExpires(t *testing.T) {
	r := newRig(t, MinterConfig{IdleAfter: -1})
	e := r.connect(t)
	e.ask("a.example.com")
	first := e.answers(time.Second, "a.example.com")["a.example.com"]
	r.clk.add(29 * time.Minute)
	r.srv.Maintain()
	if resp := e.next(SecretTypeURL, 200*time.Millisecond); resp != nil {
		t.Fatalf("pushed before half its life: %v", resp)
	}
	r.clk.add(2 * time.Minute)
	r.srv.Maintain()
	resp := e.next(SecretTypeURL, time.Second)
	if resp == nil || len(resp.GetResources()) != 1 || resp.GetResources()[0].GetVersion() == first.version {
		t.Fatalf("renewal = %v", resp)
	}
	var sec tlsv3.Secret
	if err := resp.GetResources()[0].GetResource().UnmarshalTo(&sec); err != nil {
		t.Fatal(err)
	}
	cert := leafCert(t, ca.Leaf{CertPEM: sec.GetTlsCertificate().GetCertificateChain().GetInlineBytes()})
	if !cert.NotAfter.After(r.clk.now().Add(50 * time.Minute)) {
		t.Fatalf("renewed leaf expires %v", cert.NotAfter)
	}
	if r.srv.Stats.Renewed.Load() != 1 {
		t.Fatal("renewal not counted")
	}
}

func TestAnExpiredIntermediateRefusesInsteadOfServingExpiredLeaves(t *testing.T) {
	r := newRig(t, MinterConfig{IdleAfter: -1})
	e := r.connect(t)
	e.ask("a.example.com", "b.example.com")
	if got := e.answers(time.Second, "a.example.com", "b.example.com"); got["a.example.com"].leaf == nil || got["b.example.com"].leaf == nil {
		t.Fatalf("first answers = %+v", got)
	}
	// Negative control: before expiry, maintenance refuses nothing.
	r.clk.add(47 * time.Hour)
	r.srv.Maintain()
	for resp := e.next(SecretTypeURL, 300*time.Millisecond); resp != nil; resp = e.next(SecretTypeURL, 300*time.Millisecond) {
		if len(resp.GetRemovedResources()) != 0 {
			t.Fatalf("refused before expiry: %v", resp.GetRemovedResources())
		}
	}
	r.clk.add(2 * time.Hour) // past the stand-in's 48 hours
	r.srv.Maintain()
	got := e.answers(time.Second, "a.example.com", "b.example.com")
	for _, n := range []string{"a.example.com", "b.example.com"} {
		if !got[n].refused {
			t.Fatalf("%s after expiry: %+v, want a refusal", n, got[n])
		}
	}
	e.ask("a.example.com", "c.example.com")
	got = e.answers(time.Second, "a.example.com", "c.example.com")
	if !got["a.example.com"].refused || !got["c.example.com"].refused {
		t.Fatalf("asks after expiry = %+v, want refusals", got)
	}
	// A new intermediate serves the cached name again.
	if err := r.issuer.Issue(); err != nil {
		t.Fatal(err)
	}
	e.ask("a.example.com")
	if o := e.answers(time.Second, "a.example.com")["a.example.com"]; o.leaf == nil {
		t.Fatalf("after a new intermediate: %+v", o)
	}
}

func TestANewIntermediateRepushesEveryLeaf(t *testing.T) {
	r := newRig(t, MinterConfig{})
	e := r.connect(t)
	e.ask("a.example.com", "b.example.com")
	first := e.answers(time.Second, "a.example.com", "b.example.com")
	if err := r.issuer.Issue(); err != nil {
		t.Fatal(err)
	}
	r.srv.Maintain()
	resp := e.next(SecretTypeURL, time.Second)
	if resp == nil || len(resp.GetResources()) != 2 {
		t.Fatalf("push = %v", resp)
	}
	for _, res := range resp.GetResources() {
		if res.GetVersion() == first[res.GetName()].version {
			t.Fatalf("%s kept its old leaf", res.GetName())
		}
	}
}

func TestReconnectAdoptsHeldNamesWithoutTheRateLimit(t *testing.T) {
	r := newRig(t, MinterConfig{Rate: 1, Burst: 1, MaxDelay: time.Millisecond})
	e := r.connect(t)
	held := map[string]string{"a.example.com": "old-a", "b.example.com": "old-b", "c.example.com": "old-c"}
	e.send(&discoveryv3.DeltaDiscoveryRequest{
		TypeUrl:                 SecretTypeURL,
		ResourceNamesSubscribe:  []string{"a.example.com", "b.example.com", "c.example.com", "new1.example.com", "new2.example.com"},
		InitialResourceVersions: held,
	})
	got := e.answers(2*time.Second, "a.example.com", "b.example.com", "c.example.com", "new1.example.com", "new2.example.com")
	for n := range held {
		if got[n].leaf == nil {
			t.Fatalf("%s held across the reconnect: %+v", n, got[n])
		}
	}
	// The two pending names are new: one token, so one leaf and one refusal.
	if (got["new1.example.com"].leaf == nil) == (got["new2.example.com"].leaf == nil) {
		t.Fatalf("pending names: %+v %+v", got["new1.example.com"], got["new2.example.com"])
	}
	if n := r.minter.Counts(); n.Cached != 4 {
		t.Fatalf("counts = %+v", n)
	}
}

func TestAHeldNameWithTheCurrentVersionIsNotSentAgain(t *testing.T) {
	r := newRig(t, MinterConfig{})
	e := r.connect(t)
	e.ask("a.example.com")
	v := e.answers(time.Second, "a.example.com")["a.example.com"].version
	e2 := r.connect(t)
	e2.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: SecretTypeURL,
		ResourceNamesSubscribe: []string{"a.example.com"}, InitialResourceVersions: map[string]string{"a.example.com": v}})
	if resp := e2.next(SecretTypeURL, 200*time.Millisecond); resp != nil {
		t.Fatalf("resent a current leaf: %v", resp)
	}
	// It is still tracked: a renewal reaches the new stream.
	if err := r.issuer.Issue(); err != nil {
		t.Fatal(err)
	}
	r.srv.Maintain()
	if resp := e2.next(SecretTypeURL, time.Second); resp == nil || len(resp.GetResources()) != 1 {
		t.Fatalf("renewal on the new stream = %v", resp)
	}
}

func listener(name string, port uint32) *listenerv3.Listener {
	return &listenerv3.Listener{Name: name, Address: &corev3.Address{Address: &corev3.Address_SocketAddress{
		SocketAddress: &corev3.SocketAddress{Address: "0.0.0.0", PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: port}}}}}
}

func names(rs []*discoveryv3.Resource) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.GetName())
	}
	sort.Strings(out)
	return out
}

func TestListenersAreSentAsDeltas(t *testing.T) {
	r := newRig(t, MinterConfig{})
	e := r.connect(t)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL})
	if resp := e.next(ListenerTypeURL, 200*time.Millisecond); resp != nil {
		t.Fatalf("listeners sent before any were set: %v", resp)
	}
	if _, err := r.srv.SetListeners(listener("egress", 18443), listener("health", 18444)); err != nil {
		t.Fatal(err)
	}
	resp := e.next(ListenerTypeURL, time.Second)
	if resp == nil || !slices.Equal(names(resp.GetResources()), []string{"egress", "health"}) {
		t.Fatalf("first push = %v", resp)
	}
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL, ResponseNonce: resp.GetNonce()})
	current, _, _, _ := r.srv.Version()
	waitFor(t, func() bool { _, acked, _, _ := r.srv.Version(); return acked == current })

	if changed, _ := r.srv.SetListeners(listener("egress", 18443), listener("health", 18444)); changed {
		t.Fatal("the same listeners counted as a change")
	}
	if _, err := r.srv.SetListeners(listener("egress", 18450)); err != nil {
		t.Fatal(err)
	}
	resp = e.next(ListenerTypeURL, time.Second)
	if resp == nil || !slices.Equal(names(resp.GetResources()), []string{"egress"}) || !slices.Equal(resp.GetRemovedResources(), []string{"health"}) {
		t.Fatalf("second push = %v", resp)
	}
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL, ResponseNonce: resp.GetNonce(),
		ErrorDetail: &statuspb.Status{Message: "bad port"}})
	waitFor(t, func() bool { _, _, _, reason := r.srv.Version(); return reason == "bad port" })
}

func TestAReconnectingEnvoyGetsOnlyTheListenersItLacks(t *testing.T) {
	r := newRig(t, MinterConfig{})
	if _, err := r.srv.SetListeners(listener("egress", 18443), listener("health", 18444)); err != nil {
		t.Fatal(err)
	}
	e := r.connect(t)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL})
	first := e.next(ListenerTypeURL, time.Second)
	held := map[string]string{}
	for _, res := range first.GetResources() {
		held[res.GetName()] = res.GetVersion()
	}
	held["egress"] = "stale"
	e2 := r.connect(t)
	e2.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL, InitialResourceVersions: held})
	resp := e2.next(ListenerTypeURL, time.Second)
	if resp == nil || !slices.Equal(names(resp.GetResources()), []string{"egress"}) {
		t.Fatalf("reconnect push = %v", resp)
	}
}

func TestAReconnectHoldingEveryCurrentListenerCountsAsAccepted(t *testing.T) {
	r := newRig(t, MinterConfig{})
	if _, err := r.srv.SetListeners(listener("egress", 18443), listener("health", 18444)); err != nil {
		t.Fatal(err)
	}
	e := r.connect(t)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL})
	held := map[string]string{}
	for _, res := range e.next(ListenerTypeURL, time.Second).GetResources() {
		held[res.GetName()] = res.GetVersion()
	}
	// A restarted node controller: a new server, the same listeners, never acked.
	r2 := newRig(t, MinterConfig{})
	if _, err := r2.srv.SetListeners(listener("egress", 18443), listener("health", 18444)); err != nil {
		t.Fatal(err)
	}
	e2 := r2.connect(t)
	e2.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL, InitialResourceVersions: held})
	current, _, _, _ := r2.srv.Version()
	waitFor(t, func() bool { _, acked, _, _ := r2.srv.Version(); return acked == current })
	if resp := e2.next(ListenerTypeURL, 200*time.Millisecond); resp != nil {
		t.Fatalf("resent listeners Envoy holds: %v", resp)
	}
	// Negative control: holding a stale version is not an acceptance.
	r3 := newRig(t, MinterConfig{})
	if _, err := r3.srv.SetListeners(listener("egress", 18443), listener("health", 18444)); err != nil {
		t.Fatal(err)
	}
	held["egress"] = "stale"
	e3 := r3.connect(t)
	e3.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL, InitialResourceVersions: held})
	if e3.next(ListenerTypeURL, time.Second) == nil {
		t.Fatal("the stale listener was not sent")
	}
	if _, acked, _, _ := r3.srv.Version(); acked != "" {
		t.Fatalf("acked %q before any ACK", acked)
	}
}

func TestConnectedOnlyWhileAStreamIsOpen(t *testing.T) {
	r := newRig(t, MinterConfig{})
	if r.srv.Connected() {
		t.Fatal("connected with no stream")
	}
	ctx, cancel := context.WithCancel(context.Background())
	st, err := r.client.DeltaAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, r.srv.Connected)
	cancel()
	waitFor(t, func() bool { return !r.srv.Connected() })
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func routes(name, cluster string) *routev3.RouteConfiguration {
	return &routev3.RouteConfiguration{Name: name, VirtualHosts: []*routev3.VirtualHost{{Name: "all", Domains: []string{"*"},
		Routes: []*routev3.Route{{Match: &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}},
			Action: &routev3.Route_Route{Route: &routev3.RouteAction{ClusterSpecifier: &routev3.RouteAction_Cluster{Cluster: cluster}}}}}}}}
}

func TestRoutesGoOnlyToSubscribedNamesAsDeltas(t *testing.T) {
	r := newRig(t, MinterConfig{})
	if _, err := r.srv.SetRoutes(routes("egress_tls", "a"), routes("egress_http", "a")); err != nil {
		t.Fatal(err)
	}
	e := r.connect(t)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL})
	if resp := e.next(RouteTypeURL, 200*time.Millisecond); resp != nil {
		t.Fatalf("routes sent before Envoy asked: %v", resp)
	}
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResourceNamesSubscribe: []string{"egress_tls"}})
	resp := e.next(RouteTypeURL, time.Second)
	if resp == nil || !slices.Equal(names(resp.GetResources()), []string{"egress_tls"}) {
		t.Fatalf("first push = %v", resp)
	}
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResponseNonce: resp.GetNonce()})
	current, _, _, _ := r.srv.RouteVersion()
	waitFor(t, func() bool { _, acked, _, _ := r.srv.RouteVersion(); return acked == current })

	// Negative control: a change to a name Envoy did not subscribe to sends nothing.
	if _, err := r.srv.SetRoutes(routes("egress_tls", "a"), routes("egress_http", "b")); err != nil {
		t.Fatal(err)
	}
	if resp := e.next(RouteTypeURL, 200*time.Millisecond); resp != nil {
		t.Fatalf("an unsubscribed route was sent: %v", resp)
	}
	if _, err := r.srv.SetRoutes(routes("egress_tls", "b"), routes("egress_http", "b")); err != nil {
		t.Fatal(err)
	}
	resp = e.next(RouteTypeURL, time.Second)
	if resp == nil || !slices.Equal(names(resp.GetResources()), []string{"egress_tls"}) {
		t.Fatalf("second push = %v", resp)
	}
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResponseNonce: resp.GetNonce(),
		ErrorDetail: &statuspb.Status{Message: "bad route"}})
	waitFor(t, func() bool { _, _, _, reason := r.srv.RouteVersion(); return reason == "bad route" })
	if _, _, _, reason := r.srv.Version(); reason != "" {
		t.Fatalf("a route NACK was counted against the listeners: %q", reason)
	}
}

// A route change reaches Envoy over RDS alone; the listeners stay.
func TestARouteChangePushesNoListener(t *testing.T) {
	r := newRig(t, MinterConfig{})
	if _, err := r.srv.SetListeners(listener("egress", 18443)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.srv.SetRoutes(routes("egress_tls", "a")); err != nil {
		t.Fatal(err)
	}
	e := r.connect(t)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL})
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResourceNamesSubscribe: []string{"egress_tls"}})
	if e.next(ListenerTypeURL, time.Second) == nil || e.next(RouteTypeURL, time.Second) == nil {
		t.Fatal("no first push")
	}
	if _, err := r.srv.SetRoutes(routes("egress_tls", "b")); err != nil {
		t.Fatal(err)
	}
	if resp := e.next(RouteTypeURL, time.Second); resp == nil || !slices.Equal(names(resp.GetResources()), []string{"egress_tls"}) {
		t.Fatalf("route push = %v", resp)
	}
	if resp := e.next(ListenerTypeURL, 200*time.Millisecond); resp != nil {
		t.Fatalf("a route change pushed the listeners: %v", resp)
	}
	// Negative control: a listener change does push the listener.
	if _, err := r.srv.SetListeners(listener("egress", 18450)); err != nil {
		t.Fatal(err)
	}
	if e.next(ListenerTypeURL, time.Second) == nil {
		t.Fatal("a listener change pushed nothing")
	}
}

func TestAReconnectingEnvoyKeepsTheRoutesItHolds(t *testing.T) {
	r := newRig(t, MinterConfig{})
	if _, err := r.srv.SetRoutes(routes("egress_tls", "a"), routes("egress_http", "a")); err != nil {
		t.Fatal(err)
	}
	e := r.connect(t)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResourceNamesSubscribe: []string{"egress_tls", "egress_http"}})
	held := map[string]string{}
	for _, res := range e.next(RouteTypeURL, time.Second).GetResources() {
		held[res.GetName()] = res.GetVersion()
	}
	e2 := r.connect(t)
	e2.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, InitialResourceVersions: held,
		ResourceNamesSubscribe: []string{"egress_tls", "egress_http"}})
	if resp := e2.next(RouteTypeURL, 200*time.Millisecond); resp != nil {
		t.Fatalf("resent routes Envoy holds: %v", resp)
	}
	// Negative control: a stale version is sent again.
	held["egress_http"] = "stale"
	e3 := r.connect(t)
	e3.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, InitialResourceVersions: held,
		ResourceNamesSubscribe: []string{"egress_tls", "egress_http"}})
	if resp := e3.next(RouteTypeURL, time.Second); resp == nil || !slices.Equal(names(resp.GetResources()), []string{"egress_http"}) {
		t.Fatalf("reconnect push = %v", resp)
	}
}

func TestARefusedRouteSetIsReportedAndKicked(t *testing.T) {
	r := newRig(t, MinterConfig{})
	kicked := make(chan string, 1)
	r.srv.OnReject = func(typeURL string) { kicked <- typeURL }
	bad := routes("egress_tls", "bad")
	if _, err := r.srv.SetRoutes(bad); err != nil {
		t.Fatal(err)
	}
	e := r.connect(t)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResourceNamesSubscribe: []string{"egress_tls"}})
	resp := e.next(RouteTypeURL, time.Second)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResponseNonce: resp.GetNonce(), ErrorDetail: &statuspb.Status{Message: "regex too big"}})
	if got := <-kicked; got != RouteTypeURL {
		t.Fatalf("kicked for %s", got)
	}
	if !r.srv.RoutesRejected(bad) {
		t.Fatal("the refused set is not reported")
	}
	// Negative control: another set is not the refused one.
	if r.srv.RoutesRejected(routes("egress_tls", "good")) {
		t.Fatal("a different set counts as refused")
	}
}

func TestRoutesArePushedBeforeListeners(t *testing.T) {
	r := newRig(t, MinterConfig{})
	if _, err := r.srv.SetRoutes(routes("egress_tls", "a")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.srv.SetListeners(listener("egress", 18443)); err != nil {
		t.Fatal(err)
	}
	e := r.connect(t)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL})
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResourceNamesSubscribe: []string{"egress_tls"}})
	if e.next(ListenerTypeURL, time.Second) == nil || e.next(RouteTypeURL, time.Second) == nil {
		t.Fatal("no first push")
	}
	// Both change between a pass's route push and its listener push, the window CI hit.
	var once sync.Once
	hook := func() {
		once.Do(func() {
			if _, err := r.srv.SetRoutes(routes("egress_tls", "b")); err != nil {
				t.Error(err)
			}
			if _, err := r.srv.SetListeners(listener("egress", 18450)); err != nil {
				t.Error(err)
			}
		})
	}
	betweenPushes.Store(&hook)
	t.Cleanup(func() { betweenPushes.Store(nil) })
	// Wake the stream for a pass: Envoy subscribes to a route name not set yet.
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResourceNamesSubscribe: []string{"egress_http"}})
	first := <-e.resp
	if first.GetTypeUrl() != RouteTypeURL {
		t.Fatalf("first push after both changed is %s", first.GetTypeUrl())
	}
	// Negative control: the listener change does follow.
	if e.next(ListenerTypeURL, time.Second) == nil {
		t.Fatal("the listener change was not pushed")
	}
}

// A reconnect holding only some route configurations has not accepted the whole set.
func TestAPartialRouteReconnectIsNotAcceptedUntilEveryRouteIsHeld(t *testing.T) {
	r := newRig(t, MinterConfig{})
	if _, err := r.srv.SetRoutes(routes("egress_tls", "a"), routes("egress_http", "a")); err != nil {
		t.Fatal(err)
	}
	e := r.connect(t)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResourceNamesSubscribe: []string{"egress_tls", "egress_http"}})
	held := map[string]string{}
	for _, res := range e.next(RouteTypeURL, time.Second).GetResources() {
		held[res.GetName()] = res.GetVersion()
	}
	current, _, _, _ := r.srv.RouteVersion()
	// A restarted node controller; Envoy comes back holding egress_tls only.
	r2 := newRig(t, MinterConfig{})
	if _, err := r2.srv.SetRoutes(routes("egress_tls", "a"), routes("egress_http", "a")); err != nil {
		t.Fatal(err)
	}
	e2 := r2.connect(t)
	e2.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResourceNamesSubscribe: []string{"egress_tls"},
		InitialResourceVersions: map[string]string{"egress_tls": held["egress_tls"]}})
	time.Sleep(200 * time.Millisecond)
	if _, acked, _, _ := r2.srv.RouteVersion(); acked != "" {
		t.Fatalf("acked %q holding only egress_tls", acked)
	}
	// Once egress_http is subscribed, sent and ACKed, the set is accepted.
	e2.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResourceNamesSubscribe: []string{"egress_http"}})
	resp := e2.next(RouteTypeURL, time.Second)
	if resp == nil || !slices.Equal(names(resp.GetResources()), []string{"egress_http"}) {
		t.Fatalf("push = %v", resp)
	}
	e2.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResponseNonce: resp.GetNonce()})
	waitFor(t, func() bool { _, acked, _, _ := r2.srv.RouteVersion(); return acked == current })
	// Negative control: a reconnect holding both is accepted with nothing sent.
	r3 := newRig(t, MinterConfig{})
	if _, err := r3.srv.SetRoutes(routes("egress_tls", "a"), routes("egress_http", "a")); err != nil {
		t.Fatal(err)
	}
	e3 := r3.connect(t)
	e3.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: RouteTypeURL, ResourceNamesSubscribe: []string{"egress_tls", "egress_http"}, InitialResourceVersions: held})
	waitFor(t, func() bool { _, acked, _, _ := r3.srv.RouteVersion(); return acked == current })
}
