package xds

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	matcherv3 "github.com/cncf/xds/go/xds/type/matcher/v3"
	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	grpcaccesslogv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/grpc/v3"
	dynamicmodulelistenerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/dynamic_modules/v3"
	dynamicmodulenetworkv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/dynamic_modules/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/kubescape/sandbox-gateway/internal/accesslog"
	"github.com/kubescape/sandbox-gateway/internal/ads"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// stable renders a listener as indented JSON. protojson's own spacing is not
// stable between runs, so the output goes through encoding/json.
func stable(t *testing.T, l *listenerv3.Listener) []byte {
	t.Helper()
	raw, err := protojson.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		t.Fatal(err)
	}
	return append(buf.Bytes(), '\n')
}

// audited and enforced are redirect listener sources in one mode.
func audited(s ...string) []Source  { return modeSources(false, s) }
func enforced(s ...string) []Source { return modeSources(true, s) }

func modeSources(enforce bool, s []string) []Source {
	var out []Source
	for _, a := range addrs(s...) {
		out = append(out, Source{Addr: a, Enforce: enforce})
	}
	return out
}

// pods is two audited pods and an enforced one.
func pods() []Source { return append(audited("10.0.0.2", "fd00::1"), enforced("10.0.0.1")...) }

func TestEgressGolden(t *testing.T) {
	for _, c := range []struct{ filter, path string }{
		{ListenerFilterStock, "testdata/egress.golden.json"},
		{ListenerFilterModule, "testdata/egress-module.golden.json"},
	} {
		l, err := Config{ListenerFilter: c.filter}.Egress(pods(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.ValidateAll(); err != nil {
			t.Fatalf("%s: the listener does not validate: %v", c.filter, err)
		}
		if l.GetBypassOverloadManager() {
			t.Error("the redirect listener must shed under overload")
		}
		got := stable(t, l)
		if *update {
			if err := os.WriteFile(c.path, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(c.path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("listener differs from %s; run go test ./internal/xds -update and review the diff", c.path)
		}
	}
}

func filterNames(l *listenerv3.Listener) []string {
	var out []string
	for _, f := range l.GetListenerFilters() {
		out = append(out, f.GetName())
	}
	return out
}

func TestTheModuleReplacesBothInspectors(t *testing.T) {
	// The default is stock: today's listener, which any Envoy image accepts.
	def, err := Config{}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	stockGolden, err := Config{ListenerFilter: ListenerFilterStock}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(def, stockGolden) {
		t.Fatal("the default listener must be the stock one")
	}
	module, err := Config{ListenerFilter: ListenerFilterModule}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := filterNames(module), []string{"envoy.filters.listener.original_dst", "sandbox_gateway.sniff"}; !slices.Equal(got, want) {
		t.Fatalf("module listener filters = %v, want %v", got, want)
	}
	cfg := &dynamicmodulelistenerv3.DynamicModuleListenerFilter{}
	if err := module.GetListenerFilters()[1].GetTypedConfig().UnmarshalTo(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.GetDynamicModuleConfig().GetName() != "sandbox_gateway" || cfg.GetFilterName() != "sniff" || !cfg.GetDynamicModuleConfig().GetDoNotClose() {
		t.Fatalf("module filter config = %v", cfg)
	}
	if cfg.GetFilterConfig() != nil {
		t.Fatal("sniff takes no config: the module refuses any")
	}
	stock, err := Config{ListenerFilter: ListenerFilterStock}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := filterNames(stock), []string{"envoy.filters.listener.original_dst", "envoy.filters.listener.tls_inspector", "envoy.filters.listener.http_inspector"}; !slices.Equal(got, want) {
		t.Fatalf("stock listener filters = %v, want %v", got, want)
	}
	// The TLS and HTTP chains and the timeout are the same either way; the module splits L4 by mode.
	strip := func(l *listenerv3.Listener) *listenerv3.Listener {
		c := proto.Clone(l).(*listenerv3.Listener)
		c.ListenerFilters, c.FilterChainMatcher = nil, nil
		c.FilterChains = c.FilterChains[:2]
		return c
	}
	if !proto.Equal(strip(module), strip(stock)) {
		t.Fatal("the two modes differ outside the listener filters and the L4 chains")
	}
	// Routing is the same too: every input reaches the same chain, with L4 split by the pod's mode.
	l4ByMode := map[string]string{"10.0.0.1": L4EnforceChain, "10.0.0.2": L4AuditChain, "fd00::1": L4AuditChain}
	for _, src := range []string{"10.0.0.1", "10.0.0.2", "fd00::1", "10.0.0.99"} {
		for _, in := range [][2]string{{"tls", ""}, {"tls", "'h2'"}, {"raw_buffer", "'http/1.1'"}, {"", "'http/1.0'"}, {"", "'h2c'"}, {"raw_buffer", ""}, {"", ""}} {
			want := pick(t, stock, src, in[0], in[1])
			if want == L4Chain {
				want = l4ByMode[src]
			}
			if got := pick(t, module, src, in[0], in[1]); got != want {
				t.Errorf("%s %q %q: module chain %q, stock gives %q", src, in[0], in[1], got, want)
			}
		}
	}
	if _, err := (Config{ListenerFilter: "inspector"}).Egress(pods(), nil); err == nil {
		t.Fatal("an unknown listener filter must be refused")
	}
}

func TestSameSourcesGiveAnEqualListener(t *testing.T) {
	a, err := Config{}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Config{}.Egress(append(enforced("10.0.0.1"), audited("fd00::1", "10.0.0.2")...), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(a, b) {
		t.Fatal("order of the sources must not change the listener")
	}
}

func chainNames(l *listenerv3.Listener) []string {
	var out []string
	for _, fc := range l.GetFilterChains() {
		out = append(out, fc.GetName())
	}
	return out
}

func TestThreeChainsWithNoMatchOfTheirOwn(t *testing.T) {
	l, err := Config{}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := chainNames(l); !slices.Equal(got, []string{"tls", "http", "l4"}) {
		t.Fatalf("chains = %v", got)
	}
	for _, fc := range l.GetFilterChains() {
		// Sources live in the matcher. A chain that carried them would be
		// replaced, and its streams cut, when a pod came or went.
		if fc.GetFilterChainMatch() != nil {
			t.Errorf("chain %s has a filter_chain_match", fc.GetName())
		}
	}
	if l.GetDefaultFilterChain() != nil {
		t.Error("there is no default chain: an unknown source must get none")
	}
}

// pick walks the matcher the way Envoy does, with the inputs given, and
// returns the chain name, or "" when nothing matches.
func pick(t *testing.T, l *listenerv3.Listener, source, transport, app string) string {
	t.Helper()
	inputs := map[string]string{"source-ip": source, "transport-protocol": transport, "application-protocol": app}
	m := l.GetFilterChainMatcher()
	for depth := 0; m != nil; depth++ {
		tree := m.GetMatcherTree()
		on, ok := tree.GetExactMatchMap().GetMap()[inputs[tree.GetInput().GetName()]]
		if !ok {
			if depth == 0 && m.GetOnNoMatch() != nil {
				t.Fatal("the top level must have no on_no_match")
			}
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

func chainOf(t *testing.T, l *listenerv3.Listener, on *matcherv3.Matcher_OnMatch) string {
	t.Helper()
	// The action is a StringValue holding the chain name.
	raw := string(on.GetAction().GetTypedConfig().GetValue())
	for _, n := range chainNames(l) {
		if strings.HasSuffix(raw, n) {
			return n
		}
	}
	t.Fatalf("action %q names no chain of the listener", raw)
	return ""
}

func TestTheMatcherPicksTheChainByProtocol(t *testing.T) {
	l, err := Config{}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ source, transport, app, want string }{
		{"10.0.0.1", "tls", "'h2','http/1.1'", "tls"},
		{"fd00::1", "tls", "", "tls"},
		{"10.0.0.2", "raw_buffer", "'http/1.1'", "http"},
		{"10.0.0.2", "raw_buffer", "'http/1.0'", "http"},
		{"10.0.0.2", "", "'h2c'", "http"},
		// Neither: SSH, a server-first protocol, or nothing before the timeout.
		{"10.0.0.2", "raw_buffer", "", "l4"},
		{"10.0.0.2", "", "", "l4"},
		// Not a pod on this node: no chain at all.
		{"10.0.0.99", "tls", "", ""},
		{"192.168.1.10", "raw_buffer", "'http/1.1'", ""},
	} {
		if got := pick(t, l, c.source, c.transport, c.app); got != c.want {
			t.Errorf("%s %q %q: chain %q, want %q", c.source, c.transport, c.app, got, c.want)
		}
	}
}

func TestSourceChangesTouchOnlyTheMatcher(t *testing.T) {
	before, err := Config{}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	after, err := Config{}.Egress(audited("10.0.0.1", "10.0.0.7"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if proto.Equal(before.GetFilterChainMatcher(), after.GetFilterChainMatcher()) {
		t.Fatal("the matcher should have changed")
	}
	for i := range before.GetFilterChains() {
		if !proto.Equal(before.GetFilterChains()[i], after.GetFilterChains()[i]) {
			t.Fatalf("chain %s changed when only pods did; Envoy would drain it", before.GetFilterChains()[i].GetName())
		}
	}
	// Everything outside the chains and the matcher is listener-wide and fixed.
	strip := func(l *listenerv3.Listener) *listenerv3.Listener {
		c := proto.Clone(l).(*listenerv3.Listener)
		c.FilterChains, c.FilterChainMatcher = nil, nil
		return c
	}
	if !proto.Equal(strip(before), strip(after)) {
		t.Fatal("a listener-wide field changed")
	}
}

func TestModuleL4ChainsRunLateBytesInTheirMode(t *testing.T) {
	l, err := Config{ListenerFilter: ListenerFilterModule}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := chainNames(l); !slices.Equal(got, []string{"tls", "http", "l4-audit", "l4-enforce"}) {
		t.Fatalf("chains = %v", got)
	}
	for i, mode := range []string{"audit", "enforce"} {
		fc := l.GetFilterChains()[2+i]
		if fc.GetFilterChainMatch() != nil {
			t.Errorf("chain %s has a filter_chain_match", fc.GetName())
		}
		filters := fc.GetFilters()
		if len(filters) != 2 || filters[0].GetName() != "sandbox_gateway.late_bytes" || filters[1].GetName() != "envoy.filters.network.tcp_proxy" {
			t.Fatalf("%s filters = %v", fc.GetName(), filters)
		}
		cfg := &dynamicmodulenetworkv3.DynamicModuleNetworkFilter{}
		if err := filters[0].GetTypedConfig().UnmarshalTo(cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.GetDynamicModuleConfig().GetName() != "sandbox_gateway" || !cfg.GetDynamicModuleConfig().GetDoNotClose() || cfg.GetFilterName() != "late_bytes" {
			t.Fatalf("%s late_bytes config = %v", fc.GetName(), cfg)
		}
		// The module reads the mode as the filter config's bytes.
		v := &wrapperspb.StringValue{}
		if err := cfg.GetFilterConfig().UnmarshalTo(v); err != nil || v.GetValue() != mode {
			t.Fatalf("%s mode = %q (%v), want %q", fc.GetName(), v.GetValue(), err, mode)
		}
		one := proto.Clone(l).(*listenerv3.Listener)
		one.FilterChains = []*listenerv3.FilterChain{fc}
		js := string(stable(t, one))
		for _, want := range []string{`"cluster": "orig_dst"`, `"statPrefix": "egress_` + fc.GetName() + `"`, `%DYNAMIC_METADATA(sandbox_gateway:late_proto)%`} {
			if !strings.Contains(js, want) {
				t.Errorf("chain %s lacks %s", fc.GetName(), want)
			}
		}
	}
	// The stock L4 chain has no module filter: stock Envoy would refuse the listener.
	stock, err := Config{}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if js := string(stable(t, stock)); strings.Contains(js, "late_bytes") || strings.Contains(js, "late_proto") {
		t.Fatal("the stock listener names the module")
	}
}

func TestTheModuleMatcherPicksTheL4ChainByMode(t *testing.T) {
	l, err := Config{ListenerFilter: ListenerFilterModule}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ source, transport, app, want string }{
		{"10.0.0.2", "raw_buffer", "", "l4-audit"},
		{"fd00::1", "", "", "l4-audit"},
		{"10.0.0.1", "raw_buffer", "", "l4-enforce"},
		// TLS and HTTP are the same chains in either mode.
		{"10.0.0.1", "tls", "", "tls"},
		{"10.0.0.2", "tls", "", "tls"},
		{"10.0.0.1", "", "'http/1.1'", "http"},
		{"10.0.0.2", "", "'h2c'", "http"},
		{"10.0.0.99", "raw_buffer", "", ""},
	} {
		if got := pick(t, l, c.source, c.transport, c.app); got != c.want {
			t.Errorf("%s %q %q: chain %q, want %q", c.source, c.transport, c.app, got, c.want)
		}
	}
	// An address listed in both modes is enforced, whichever comes first.
	for _, s := range [][]Source{
		append(audited("10.0.0.5"), enforced("10.0.0.5")...),
		append(enforced("10.0.0.5"), audited("10.0.0.5")...),
	} {
		both, err := Config{ListenerFilter: ListenerFilterModule}.Egress(s, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := pick(t, both, "10.0.0.5", "", ""); got != "l4-enforce" {
			t.Errorf("%v: chain %q", s, got)
		}
	}
}

func TestAModeChangeTouchesOnlyTheMatcher(t *testing.T) {
	cfg := Config{ListenerFilter: ListenerFilterModule}
	before, err := cfg.Egress(append(audited("10.0.0.1"), enforced("10.0.0.2")...), nil)
	if err != nil {
		t.Fatal(err)
	}
	after, err := cfg.Egress(append(enforced("10.0.0.1"), audited("10.0.0.2")...), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := pick(t, after, "10.0.0.1", "", ""); got != "l4-enforce" {
		t.Fatalf("after the change 10.0.0.1 gets %q", got)
	}
	// Chains are compared by value: Envoy keeps an identical chain, and its connections, in place.
	for i := range before.GetFilterChains() {
		if !proto.Equal(before.GetFilterChains()[i], after.GetFilterChains()[i]) {
			t.Fatalf("chain %s changed with a mode; Envoy would drain it", before.GetFilterChains()[i].GetName())
		}
	}
	strip := func(l *listenerv3.Listener) *listenerv3.Listener {
		c := proto.Clone(l).(*listenerv3.Listener)
		c.FilterChainMatcher = nil
		return c
	}
	if !proto.Equal(strip(before), strip(after)) {
		t.Fatal("a mode change touched more than the matcher")
	}
	if proto.Equal(before.GetFilterChainMatcher(), after.GetFilterChainMatcher()) {
		t.Fatal("the matcher should have changed")
	}
}

func TestNoSourcesStillBuilds(t *testing.T) {
	l, err := Config{}.Egress(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.ValidateAll(); err != nil {
		t.Fatal(err)
	}
	if got := pick(t, l, "10.0.0.1", "tls", ""); got != "" {
		t.Fatalf("with no pods nothing matches, got %q", got)
	}
}

func TestTheTLSChainMintsOnDemandAndBoundsTheHandshake(t *testing.T) {
	l, err := Config{}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	tls := l.GetFilterChains()[0]
	if got := tls.GetTransportSocketConnectTimeout().AsDuration(); got != 5*time.Second {
		t.Fatalf("transport_socket_connect_timeout = %v", got)
	}
	js := string(stable(t, l))
	// Only the observer, which decides nothing, may fail open.
	if strings.Count(js, `"failureModeAllow": true`) != strings.Count(js, `"observabilityMode": true`) {
		t.Error("ext_proc must fail closed")
	}
	for _, want := range []string{
		`"name": "envoy.tls.certificate_selectors.on_demand_secret"`,
		`"name": "envoy.tls.certificate_mappers.sni"`,
		`"defaultValue": "` + ads.DefaultName + `"`,
		`"ads": {}`,
		`"disableStatelessSessionResumption": true`,
		`"disableStatefulSessionResumption": true`,
		`"requestBodyMode": "FULL_DUPLEX_STREAMED"`,
		`"responseBodyMode": "FULL_DUPLEX_STREAMED"`,
		`"useRemoteAddress": true`,
		`"skipXffAppend": true`,
		`"upgradeType": "websocket"`,
		`"routeConfigName": "egress_tls"`,
		`"messageTimeout": "15s"`,
		`"statPrefix": "egress_tls"`,
		`"connection.requested_server_name"`,
		`"destination.address"`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("the listener lacks %s", want)
		}
	}
	if ads.Mintable(ads.DefaultName) {
		t.Fatal("the no-SNI default must be a name the node controller refuses")
	}
	if strings.Contains(js, "proxy_protocol") {
		t.Error("the listener must not parse PROXY protocol")
	}
	if strings.Contains(js, "tlsCertificateSdsSecretConfigs") {
		t.Error("no per-name SDS secret: leaves come on demand")
	}
}

func TestTimeoutsAreConfigurable(t *testing.T) {
	l, err := Config{TLSConnectTimeout: 2500 * time.Millisecond, ListenerFilterTimeout: 800 * time.Millisecond}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := l.GetFilterChains()[0].GetTransportSocketConnectTimeout().AsDuration(); got != 2500*time.Millisecond {
		t.Fatalf("transport_socket_connect_timeout = %v", got)
	}
	if got := l.GetListenerFiltersTimeout().AsDuration(); got != 800*time.Millisecond {
		t.Fatalf("listener_filters_timeout = %v", got)
	}
}

func TestEveryConnectionGoesToItsOriginalDestination(t *testing.T) {
	l, err := Config{}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// original_dst runs first, so the address is restored for every connection.
	if filters := filterNames(l); len(filters) == 0 || filters[0] != "envoy.filters.listener.original_dst" {
		t.Fatalf("listener filters = %v", filters)
	}
	if got := l.GetListenerFiltersTimeout().AsDuration(); got != time.Second || !l.GetContinueOnListenerFiltersTimeout() {
		t.Fatalf("listener filter timeout %v, continue %v", got, l.GetContinueOnListenerFiltersTimeout())
	}
	if l.GetUseOriginalDst().GetValue() {
		t.Fatal("use_original_dst must stay unset")
	}
	// The HTTP chains take their upstream from their routes (routes_test.go); L4 names it.
	for _, fc := range l.GetFilterChains()[1:] {
		one := proto.Clone(l).(*listenerv3.Listener)
		one.FilterChains = []*listenerv3.FilterChain{fc}
		want := `"cluster": "orig_dst"`
		if fc.GetName() == HTTPChain {
			want = `"routeConfigName": "egress_http"`
		}
		if js := string(stable(t, one)); !strings.Contains(js, want) {
			t.Errorf("chain %s lacks %s", fc.GetName(), want)
		}
	}
	// Nothing may pick a destination from the SNI or the Host.
	js := string(stable(t, l))
	for _, banned := range []string{"sni_dynamic_forward_proxy", "sni_cluster", "dynamic_forward_proxy"} {
		if strings.Contains(js, banned) {
			t.Errorf("the listener contains %s", banned)
		}
	}
}

func TestHealthListener(t *testing.T) {
	l, err := Config{}.Health(addrs("10.0.0.5", "192.168.1.10", "::ffff:10.0.0.6"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.ValidateAll(); err != nil {
		t.Fatal(err)
	}
	if got := l.GetAddress().GetSocketAddress().GetPortValue(); got != 18444 {
		t.Fatalf("port %d", got)
	}
	if !l.GetBypassOverloadManager() {
		t.Error("the health listener must bypass the overload manager, or shedding fails the probes")
	}
	// Only on-node sources reach the chain; loopback always does.
	for _, src := range []string{"10.0.0.5", "192.168.1.10", "10.0.0.6", "127.0.0.1"} {
		if got := pick(t, l, src, "", ""); got != "health" {
			t.Errorf("%s: chain %q, want health", src, got)
		}
	}
	if got := pick(t, l, "203.0.113.9", "", ""); got != "" {
		t.Errorf("an address that is not on the node reached chain %q", got)
	}
	js := string(stable(t, l))
	for _, want := range []string{
		`"path": "/healthz/envoy"`, `"path": "/healthz/processor"`, `"path": "/healthz/certs"`,
		`"cluster": "processor_health"`, `"cluster": "node_controller"`, `"timeout": "0.300s"`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("the health listener lacks %s", want)
		}
	}
	// The same sources in another order give an equal listener.
	again, _ := Config{}.Health(addrs("192.168.1.10", "10.0.0.6", "10.0.0.5"))
	if !proto.Equal(l, again) {
		t.Fatal("order of the sources must not change the listener")
	}
}

// Every HTTP stream is logged to the node controller with its chain, and a long one before it ends.
func TestTheRedirectListenerLogsToTheAccessLogService(t *testing.T) {
	c := Config{AccessLogFlushInterval: 90 * time.Second}
	l, err := c.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	grpcLog := func(where string, logs []*accesslogv3.AccessLog, cfg interface {
		proto.Message
		GetCommonConfig() *grpcaccesslogv3.CommonGrpcAccessLogConfig
	}, wantName string) {
		t.Helper()
		for _, al := range logs {
			if al.GetTypedConfig().MessageIs(cfg) {
				if err := al.GetTypedConfig().UnmarshalTo(cfg); err != nil {
					t.Fatal(err)
				}
				cc := cfg.GetCommonConfig()
				if cc.GetLogName() != wantName || cc.GetGrpcService().GetEnvoyGrpc().GetClusterName() != (Config{}).withDefaults().AccessLogCluster {
					t.Errorf("%s: log %q to %q", where, cc.GetLogName(), cc.GetGrpcService().GetEnvoyGrpc().GetClusterName())
				}
				tags := cc.GetCustomTags()
				if len(tags) != 1 || tags[0].GetTag() != accesslog.ChainTag || tags[0].GetValue() != "%FILTER_CHAIN_NAME%" {
					t.Errorf("%s: custom tags %v", where, tags)
				}
				return
			}
		}
		t.Errorf("%s: no %T access log", where, cfg)
	}
	// The listener's log is HTTP-typed: Envoy never drops TCP entries, so an old bootstrap without the cluster would grow memory.
	if len(l.GetAccessLog()) != 1 {
		t.Fatalf("the listener has access logs %v, want one", l.GetAccessLog())
	}
	if l.GetAccessLog()[0].GetTypedConfig().MessageIs(&grpcaccesslogv3.TcpGrpcAccessLogConfig{}) {
		t.Error("the listener logs TCP entries, which Envoy never drops")
	}
	grpcLog("listener", l.GetAccessLog(), &grpcaccesslogv3.HttpGrpcAccessLogConfig{}, ConnLog)
	var conn grpcaccesslogv3.HttpGrpcAccessLogConfig
	if err := l.GetAccessLog()[0].GetTypedConfig().UnmarshalTo(&conn); err != nil {
		t.Fatal(err)
	}
	if got := conn.GetCommonConfig().GetBufferSizeBytes().GetValue(); got != ConnLogBufferBytes || got == 0 {
		t.Errorf("listener log buffer %d bytes, want %d", got, ConnLogBufferBytes)
	}
	n := 0
	for _, fc := range l.GetFilterChains() {
		for _, f := range fc.GetFilters() {
			var hcm hcmv3.HttpConnectionManager
			if f.GetTypedConfig().UnmarshalTo(&hcm) != nil {
				continue
			}
			n++
			grpcLog(fc.GetName(), hcm.GetAccessLog(), &grpcaccesslogv3.HttpGrpcAccessLogConfig{}, HTTPLog)
			if got := hcm.GetAccessLogOptions().GetAccessLogFlushInterval().AsDuration(); got != 90*time.Second {
				t.Errorf("chain %s: access_log_flush_interval %v", fc.GetName(), got)
			}
			// The stdout line stays one per request.
			for _, al := range hcm.GetAccessLog() {
				if al.GetName() == "envoy.access_loggers.stdout" {
					f := al.GetFilter().GetLogTypeFilter()
					if !f.GetExclude() || !slices.Contains(f.GetTypes(), datav3.AccessLogType_DownstreamPeriodic) {
						t.Errorf("chain %s: stdout logs periodic entries", fc.GetName())
					}
				}
			}
		}
	}
	if n < 2 {
		t.Fatalf("%d HTTP connection managers, want the TLS and HTTP chains", n)
	}
	if h, err := c.Health(nil); err != nil || len(h.GetAccessLog()) != 0 {
		t.Errorf("the health listener logs nothing to the node controller: %v, %v", h.GetAccessLog(), err)
	}
}

// Envoy refuses a flush interval under 1ms, which would NACK every listener update.
func TestAFlushIntervalUnderAMillisecondIsRefused(t *testing.T) {
	for _, d := range []time.Duration{time.Nanosecond, 999 * time.Microsecond} {
		if _, err := (Config{AccessLogFlushInterval: d}).Egress(pods(), nil); err == nil {
			t.Errorf("%v: accepted", d)
		}
	}
	// Negative control: 1ms is Envoy's floor and renders as 0.001s.
	l, err := Config{AccessLogFlushInterval: time.Millisecond}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var hcm hcmv3.HttpConnectionManager
	if err := l.GetFilterChains()[0].GetFilters()[0].GetTypedConfig().UnmarshalTo(&hcm); err != nil {
		t.Fatal(err)
	}
	if got := hcm.GetAccessLogOptions().GetAccessLogFlushInterval().AsDuration(); got != time.Millisecond {
		t.Fatalf("flush interval %v, want 1ms", got)
	}
}

// Both listeners take IPv4 and IPv6 on one [::] socket; a node with no IPv6 binds 0.0.0.0.
func TestListenersBindDualStack(t *testing.T) {
	for _, c := range []struct {
		cfg    Config
		addr   string
		compat bool
	}{
		{Config{}, "::", true},
		{Config{IPv4Only: true}, "0.0.0.0", false},
	} {
		egress, err := c.cfg.Egress(pods(), nil)
		if err != nil {
			t.Fatal(err)
		}
		health, err := c.cfg.Health(addrs("10.0.0.5"))
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range []*listenerv3.Listener{egress, health} {
			if err := l.ValidateAll(); err != nil {
				t.Fatal(err)
			}
			sa := l.GetAddress().GetSocketAddress()
			if sa.GetAddress() != c.addr || sa.GetIpv4Compat() != c.compat {
				t.Errorf("%s (IPv4Only %v): binds %s ipv4_compat=%v, want %s ipv4_compat=%v",
					l.GetName(), c.cfg.IPv4Only, sa.GetAddress(), sa.GetIpv4Compat(), c.addr, c.compat)
			}
		}
	}
}

// Envoy reports an IPv4 client of the [::] listener as a.b.c.d, so a pod listed in either spelling is keyed that way.
func TestMappedAndPlainIPv4SourcesAreOneKey(t *testing.T) {
	mapped, err := Config{}.Egress(append(audited("::ffff:10.0.0.2", "fd00::1"), enforced("::ffff:10.0.0.1")...), nil)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := Config{}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(mapped, plain) {
		t.Fatal("a mapped pod address must give the same listener as the plain one")
	}
	for _, src := range []string{"::ffff:10.0.0.1", "::ffff:10.0.0.2"} {
		if _, ok := mapped.GetFilterChainMatcher().GetMatcherTree().GetExactMatchMap().GetMap()[src]; ok {
			t.Errorf("%s is a key; Envoy never reports that spelling", src)
		}
	}
	// One pod listed in both spellings and both modes is one enforced key.
	both, err := Config{}.Egress(append(audited("10.0.0.3"), enforced("::ffff:10.0.0.3")...), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := pick(t, both, "10.0.0.3", "raw_buffer", ""); got != "l4" {
		t.Fatalf("chain %q", got)
	}
	if n := len(both.GetFilterChainMatcher().GetMatcherTree().GetExactMatchMap().GetMap()); n != 1 {
		t.Fatalf("%d keys for one pod", n)
	}
}

// IPv6 pods are matched in Envoy's spelling (RFC 5952), and each gets its protocol and mode like an IPv4 pod.
func TestIPv6PodsPickTheirChains(t *testing.T) {
	l, err := Config{ListenerFilter: ListenerFilterModule}.Egress(append(
		audited("2001:db8:0:0:0:0:0:a", "10.0.0.2"), enforced("FD00:0:0:1::B")...), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ source, transport, app, want string }{
		{"2001:db8::a", "tls", "", "tls"},
		{"2001:db8::a", "raw_buffer", "'http/1.1'", "http"},
		{"2001:db8::a", "raw_buffer", "", "l4-audit"},
		{"fd00:0:0:1::b", "raw_buffer", "", "l4-enforce"},
		{"fd00:0:0:1::b", "tls", "", "tls"},
		{"10.0.0.2", "raw_buffer", "", "l4-audit"},
		// Another address on the same network, and a pod's address in another family's form: no chain.
		{"2001:db8::b", "tls", "", ""},
		{"::ffff:10.0.0.2", "tls", "", ""},
	} {
		if got := pick(t, l, c.source, c.transport, c.app); got != c.want {
			t.Errorf("%s %q %q: chain %q, want %q", c.source, c.transport, c.app, got, c.want)
		}
	}
}

// A dual-stack pod changing mode moves both its addresses, in the matcher only.
func TestADualStackModeChangeTouchesOnlyTheMatcher(t *testing.T) {
	c := Config{ListenerFilter: ListenerFilterModule}
	before, err := c.Egress(audited("10.0.0.2", "fd00::2"), nil)
	if err != nil {
		t.Fatal(err)
	}
	after, err := c.Egress(enforced("10.0.0.2", "fd00::2"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"10.0.0.2", "fd00::2"} {
		if b, a := pick(t, before, src, "", ""), pick(t, after, src, "", ""); b != "l4-audit" || a != "l4-enforce" {
			t.Errorf("%s: %s -> %s, want l4-audit -> l4-enforce", src, b, a)
		}
	}
	strip := func(l *listenerv3.Listener) *listenerv3.Listener {
		c := proto.Clone(l).(*listenerv3.Listener)
		c.FilterChainMatcher = nil
		return c
	}
	if !proto.Equal(strip(before), strip(after)) {
		t.Fatal("something outside the matcher changed; Envoy would drain it")
	}
}

func TestHealthListenerTakesIPv6NodeAddresses(t *testing.T) {
	l, err := Config{}.Health(addrs("2001:db8::5", "fd00::7", "10.0.0.5"))
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"2001:db8::5", "fd00::7", "10.0.0.5", "::1", "127.0.0.1"} {
		if got := pick(t, l, src, "", ""); got != "health" {
			t.Errorf("%s: chain %q, want health", src, got)
		}
	}
	for _, src := range []string{"2001:db8::6", "::ffff:10.0.0.5", "::"} {
		if got := pick(t, l, src, "", ""); got != "" {
			t.Errorf("%s is not on the node but reached chain %q", src, got)
		}
	}
}
