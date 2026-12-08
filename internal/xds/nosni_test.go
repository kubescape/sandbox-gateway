package xds

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	dynamicmodulelistenerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/dynamic_modules/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	staticnamev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/cert_mappers/static_name/v3"
	ondemandv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/cert_selectors/on_demand_secret/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func dsts(s ...string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range s {
		out = append(out, netip.MustParseAddrPort(a))
	}
	return out
}

var noSNIConfig = Config{ListenerFilter: ListenerFilterModule, NoSNI: true}

// pickName walks the matcher with a server name set, as the sniff filter sets one.
func pickName(t *testing.T, l *listenerv3.Listener, source, serverName string) string {
	t.Helper()
	inputs := map[string]string{"source-ip": source, "transport-protocol": "tls", "server-name": serverName}
	m := l.GetFilterChainMatcher()
	for m != nil {
		tree := m.GetMatcherTree()
		on, ok := tree.GetExactMatchMap().GetMap()[inputs[tree.GetInput().GetName()]]
		if !ok {
			on = m.GetOnNoMatch()
		}
		if on == nil {
			return ""
		}
		if sub := on.GetMatcher(); sub != nil {
			m = sub
			continue
		}
		return chainOf(t, l, on)
	}
	return ""
}

func chainByName(l *listenerv3.Listener, name string) *listenerv3.FilterChain {
	for _, fc := range l.GetFilterChains() {
		if fc.GetName() == name {
			return fc
		}
	}
	return nil
}

func TestEachNoSNIDestinationGetsAChainOfItsOwn(t *testing.T) {
	l, err := noSNIConfig.Egress(pods(), dsts("172.30.0.30:443", "[2001:db8::7]:8443"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"tls", "http", "l4-audit", "l4-enforce", "nosni", "nosni-ip-172-30-0-30-p443", "nosni-ip6-2001-db8--7-p8443"}
	if got := chainNames(l); !slices.Equal(got, want) {
		t.Fatalf("chains = %v", got)
	}
	fc := chainByName(l, "nosni-ip-172-30-0-30-p443")
	if fc.GetFilterChainMatch() != nil {
		t.Fatal("a no-SNI chain carries a filter_chain_match; the matcher picks it")
	}
	// The leaf: on demand, for the made-up name, which the minter gives an IP SAN.
	var dtc tlsv3.DownstreamTlsContext
	if err := fc.GetTransportSocket().GetTypedConfig().UnmarshalTo(&dtc); err != nil {
		t.Fatal(err)
	}
	var sel ondemandv3.Config
	if err := dtc.GetCommonTlsContext().GetCustomTlsCertificateSelector().GetTypedConfig().UnmarshalTo(&sel); err != nil {
		t.Fatal(err)
	}
	var mapper staticnamev3.StaticName
	if err := sel.GetCertificateMapper().GetTypedConfig().UnmarshalTo(&mapper); err != nil {
		t.Fatal(err)
	}
	if mapper.GetName() != "ip-172-30-0-30-p443.nosni.invalid" {
		t.Fatalf("secret %q", mapper.GetName())
	}
	if fc.GetTransportSocketConnectTimeout().AsDuration() != 5*time.Second {
		t.Fatalf("handshake bound %v", fc.GetTransportSocketConnectTimeout().AsDuration())
	}
	// One stat prefix and one route configuration for every no-SNI chain.
	var hcm hcmv3.HttpConnectionManager
	if err := fc.GetFilters()[0].GetTypedConfig().UnmarshalTo(&hcm); err != nil {
		t.Fatal(err)
	}
	if hcm.GetStatPrefix() != "egress_nosni" || hcm.GetRds().GetRouteConfigName() != RouteName(NoSNIChain) {
		t.Fatalf("stat prefix %q, routes %q", hcm.GetStatPrefix(), hcm.GetRds().GetRouteConfigName())
	}
	// The TLS chain's connection manager is the same but for those two.
	var tlsHCM hcmv3.HttpConnectionManager
	if err := chainByName(l, TLSChain).GetFilters()[0].GetTypedConfig().UnmarshalTo(&tlsHCM); err != nil {
		t.Fatal(err)
	}
	hcm.StatPrefix, hcm.GetRds().RouteConfigName = tlsHCM.GetStatPrefix(), tlsHCM.GetRds().GetRouteConfigName()
	if !proto.Equal(&hcm, &tlsHCM) {
		t.Fatal("the no-SNI chain's connection manager differs from the TLS chain's")
	}
}

func TestTheRoutesAreSubscribedBeforeTheFirstDestination(t *testing.T) {
	// Envoy warms a listener whose new chain names routes it has not subscribed to, and ACKs it
	// before the chain is live; a chain that is always there keeps egress_nosni subscribed.
	l, err := noSNIConfig.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	fc := chainByName(l, NoSNIChain)
	if fc == nil {
		t.Fatalf("no warm chain: %v", chainNames(l))
	}
	var hcm hcmv3.HttpConnectionManager
	if err := fc.GetFilters()[0].GetTypedConfig().UnmarshalTo(&hcm); err != nil {
		t.Fatal(err)
	}
	if hcm.GetRds().GetRouteConfigName() != RouteName(NoSNIChain) {
		t.Fatalf("warm chain routes %q", hcm.GetRds().GetRouteConfigName())
	}
	// Only the bare suffix reaches it: the sniff filter closes a ClientHello that sends it and never makes it.
	if got := pickName(t, l, "10.0.0.1", "nosni.invalid"); got != NoSNIChain {
		t.Fatalf("bare suffix: %q", got)
	}
	// Negative control: with no-SNI chains off there is no such chain.
	off, err := Config{ListenerFilter: ListenerFilterModule}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if chainByName(off, NoSNIChain) != nil {
		t.Fatal("a warm chain with no-SNI chains off")
	}
}

func TestTheMatcherSendsOnlyTheMadeUpNameToItsChain(t *testing.T) {
	l, err := noSNIConfig.Egress(pods(), dsts("172.30.0.30:443", "[2001:db8::7]:8443"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ source, name, want string }{
		{"10.0.0.1", "ip-172-30-0-30-p443.nosni.invalid", "nosni-ip-172-30-0-30-p443"},
		{"fd00::1", "ip-172-30-0-30-p443.nosni.invalid", "nosni-ip-172-30-0-30-p443"},
		{"fd00::1", "ip6-2001-db8--7-p8443.nosni.invalid", "nosni-ip6-2001-db8--7-p8443"},
		{"10.0.0.1", "ip6-2001-db8--7-p8443.nosni.invalid", "nosni-ip6-2001-db8--7-p8443"},
		{"fd00::1", "ip6-2001-db8--7-p443.nosni.invalid", "tls"},
		// SNI traffic to the same destination, and other made-up names: the TLS chain.
		{"10.0.0.1", "api.example.com", "tls"},
		{"10.0.0.1", "", "tls"},
		{"10.0.0.1", "ip-172-30-0-31-p443.nosni.invalid", "tls"},
		// Not a pod: nothing.
		{"10.0.0.99", "ip-172-30-0-30-p443.nosni.invalid", ""},
	} {
		if got := pickName(t, l, c.source, c.name); got != c.want {
			t.Errorf("%s %q: chain %q, want %q", c.source, c.name, got, c.want)
		}
	}
	// Plain HTTP and L4 are unchanged.
	if got := pick(t, l, "10.0.0.2", "raw_buffer", "'http/1.1'"); got != "http" {
		t.Errorf("http: %q", got)
	}
}

func TestAddingANoSNIChainLeavesTheOtherChainsAlone(t *testing.T) {
	before, err := noSNIConfig.Egress(pods(), dsts("172.30.0.30:443"))
	if err != nil {
		t.Fatal(err)
	}
	after, err := noSNIConfig.Egress(pods(), dsts("172.30.0.30:443", "172.30.0.30:8443"))
	if err != nil {
		t.Fatal(err)
	}
	// Envoy drains only chains that changed or went; every chain of before is in after as it was.
	for _, fc := range before.GetFilterChains() {
		if !proto.Equal(fc, chainByName(after, fc.GetName())) {
			t.Errorf("chain %s changed", fc.GetName())
		}
	}
	if !proto.Equal(before.GetListenerFilters()[1], after.GetListenerFilters()[1]) {
		t.Error("the sniff filter's config changed; that would replace the whole listener")
	}
	// Negative control: the sources' order does not matter, the destinations' does not either.
	again, err := noSNIConfig.Egress(pods(), dsts("172.30.0.30:443", "172.30.0.30:8443"))
	if err != nil || !proto.Equal(after, again) {
		t.Fatal("the same input built a different listener")
	}
}

func TestTheSniffFilterIsToldWhereToAsk(t *testing.T) {
	l, err := Config{ListenerFilter: ListenerFilterModule, NoSNI: true, ListenerFilterTimeout: 800 * time.Millisecond}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var f dynamicmodulelistenerv3.DynamicModuleListenerFilter
	if err := l.GetListenerFilters()[1].GetTypedConfig().UnmarshalTo(&f); err != nil {
		t.Fatal(err)
	}
	var s wrapperspb.StringValue
	if err := f.GetFilterConfig().UnmarshalTo(&s); err != nil {
		t.Fatal(err)
	}
	var got struct {
		NoSNI struct {
			Cluster   string `json:"cluster"`
			TimeoutMs int64  `json:"timeout_ms"`
			CacheMs   int64  `json:"cache_ms"`
			RefusedMs int64  `json:"refused_ms"`
		} `json:"nosni"`
	}
	dec := json.NewDecoder(strings.NewReader(s.GetValue()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.NoSNI.Cluster != "node_controller" || got.NoSNI.TimeoutMs != 600 || got.NoSNI.CacheMs != 10000 || got.NoSNI.RefusedMs != 2000 {
		t.Fatalf("sniff config %s", s.GetValue())
	}
	// Negative control: with no-SNI chains off, the filter gets no config, as before.
	off, err := Config{ListenerFilter: ListenerFilterModule}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var g dynamicmodulelistenerv3.DynamicModuleListenerFilter
	if err := off.GetListenerFilters()[1].GetTypedConfig().UnmarshalTo(&g); err != nil {
		t.Fatal(err)
	}
	if g.GetFilterConfig() != nil {
		t.Fatalf("config with no-SNI chains off: %v", g.GetFilterConfig())
	}
}

func TestNoSNIChainsNeedTheModule(t *testing.T) {
	if _, err := (Config{ListenerFilter: ListenerFilterStock, NoSNI: true}).Egress(pods(), nil); err == nil {
		t.Fatal("no-SNI chains with the stock inspectors")
	}
	if _, err := (Config{ListenerFilter: ListenerFilterModule}).Egress(pods(), dsts("10.0.0.9:443")); err == nil {
		t.Fatal("a no-SNI chain with no-SNI chains off")
	}
	if _, err := (Config{ListenerFilter: ListenerFilterModule, NoSNI: true, NoSNICluster: "bad name"}).Egress(pods(), nil); err == nil {
		t.Fatal("a bad no-SNI cluster name")
	}
}

func TestTheSniffSettingsAreCheckedAtStartup(t *testing.T) {
	for _, c := range []Config{
		{ListenerFilter: ListenerFilterModule, NoSNI: true, ListenerFilterTimeout: time.Millisecond},
		{ListenerFilter: ListenerFilterModule, NoSNI: true, ListenerFilterTimeout: 81 * time.Second},
		{ListenerFilter: ListenerFilterModule, NoSNI: true, NoSNICache: 61 * time.Minute},
		{ListenerFilter: ListenerFilterModule, NoSNI: true, NoSNIRefusedCache: 61 * time.Second},
	} {
		if _, err := c.Egress(pods(), nil); err == nil {
			t.Errorf("%+v: no error; Envoy's sniff filter would refuse the listener", c)
		}
	}
	// Negative control: the edges are taken.
	for _, c := range []Config{
		{ListenerFilter: ListenerFilterModule, NoSNI: true, ListenerFilterTimeout: 2 * time.Millisecond},
		{ListenerFilter: ListenerFilterModule, NoSNI: true, ListenerFilterTimeout: 80 * time.Second, NoSNICache: time.Hour},
	} {
		if _, err := c.Egress(pods(), nil); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestTheNoSNIRoutesExistOnlyWithNoSNIChains(t *testing.T) {
	on, err := noSNIConfig.Routes(RouteInput{})
	if err != nil || len(on) != 3 || on[2].GetName() != RouteName(NoSNIChain) {
		t.Fatalf("on: %v, %v", on, err)
	}
	off, err := Config{ListenerFilter: ListenerFilterModule}.Routes(RouteInput{})
	if err != nil || len(off) != 2 {
		t.Fatalf("off: %d route configurations, %v", len(off), err)
	}
}

func TestNoSNIChainsAndPodModesInOneListener(t *testing.T) {
	// 10.0.0.1 starts in audit and moves to enforce; 10.0.0.2 stays in enforce.
	sources := func(flipped bool) []Source {
		return append(modeSources(flipped, []string{"10.0.0.1"}), enforced("10.0.0.2")...)
	}
	build := func(flipped bool, d ...string) *listenerv3.Listener {
		t.Helper()
		l, err := noSNIConfig.Egress(sources(flipped), dsts(d...))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	const name, chain = "ip-172-30-0-30-p443.nosni.invalid", "nosni-ip-172-30-0-30-p443"
	before := build(false, "172.30.0.30:443")
	after := build(true, "172.30.0.30:443")
	for _, c := range []struct {
		l     *listenerv3.Listener
		what  string
		l4of1 string
	}{{before, "before the flip", L4AuditChain}, {after, "after the flip", L4EnforceChain}} {
		for _, src := range []string{"10.0.0.1", "10.0.0.2"} {
			if got := pickName(t, c.l, src, name); got != chain {
				t.Errorf("%s, %s, made-up name: %q", c.what, src, got)
			}
			if got := pickName(t, c.l, src, "api.example.com"); got != TLSChain {
				t.Errorf("%s, %s, real SNI: %q", c.what, src, got)
			}
		}
		if got := pick(t, c.l, "10.0.0.1", "raw_buffer", ""); got != c.l4of1 {
			t.Errorf("%s, 10.0.0.1 L4: %q, want %q", c.what, got, c.l4of1)
		}
		if got := pick(t, c.l, "10.0.0.2", "raw_buffer", ""); got != L4EnforceChain {
			t.Errorf("%s, 10.0.0.2 L4: %q", c.what, got)
		}
	}
	// A mode flip changes the matcher only.
	b, a := proto.Clone(before).(*listenerv3.Listener), proto.Clone(after).(*listenerv3.Listener)
	if proto.Equal(b.GetFilterChainMatcher(), a.GetFilterChainMatcher()) {
		t.Fatal("the flip did not reach the matcher")
	}
	b.FilterChainMatcher, a.FilterChainMatcher = nil, nil
	if !proto.Equal(b, a) {
		t.Fatal("a mode flip changed more than the matcher")
	}
	// A new destination leaves every earlier chain and the sniff filter's config as they were.
	more := build(true, "172.30.0.30:443", "172.30.0.30:8443")
	for _, fc := range after.GetFilterChains() {
		if !proto.Equal(fc, chainByName(more, fc.GetName())) {
			t.Errorf("chain %s changed when a destination was added", fc.GetName())
		}
	}
	if !proto.Equal(after.GetListenerFilters()[1], more.GetListenerFilters()[1]) {
		t.Error("the sniff filter's config changed when a destination was added")
	}
	if got := pickName(t, more, "10.0.0.1", "ip-172-30-0-30-p8443.nosni.invalid"); got != "nosni-ip-172-30-0-30-p8443" {
		t.Errorf("the new destination: %q", got)
	}
}
