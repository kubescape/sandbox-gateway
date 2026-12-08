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
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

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

func pods() []netip.Addr { return addrs("10.0.0.2", "10.0.0.1", "fd00::1") }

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
	// The chains, the matcher and the timeout are the same either way.
	strip := func(l *listenerv3.Listener) *listenerv3.Listener {
		c := proto.Clone(l).(*listenerv3.Listener)
		c.ListenerFilters = nil
		return c
	}
	if !proto.Equal(strip(module), strip(stock)) {
		t.Fatal("the two modes differ outside the listener filters")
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
	b, err := Config{}.Egress(addrs("fd00::1", "10.0.0.1", "10.0.0.2"), nil)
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
	after, err := Config{}.Egress(addrs("10.0.0.1", "10.0.0.7"), nil)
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
	if strings.Contains(js, `"failureModeAllow": true`) {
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
	// No listener TCP log yet: Envoy never drops TCP entries, so an old bootstrap without the cluster would grow memory.
	if len(l.GetAccessLog()) != 0 {
		t.Errorf("the listener has access logs %v", l.GetAccessLog())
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
