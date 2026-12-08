// Package xds builds the listeners the node controller serves Envoy.
//
// The redirect listener has three chains: TLS, which terminates every
// ClientHello with a leaf minted for its SNI; plain HTTP; and L4 for the
// rest. Which one a connection gets is decided by the listener's matcher:
// first the source, which must be a pod on this node, then the protocol the
// listener filters detected.
//
// Pod addresses live in the matcher and never in a chain. A change to the
// matcher is applied in place and drains nothing; a change to a chain
// replaces the chain and cuts the streams on it.
package xds

import (
	"bytes"
	"embed"
	"fmt"
	"net/netip"
	"regexp"
	"text/template"
	"time"

	xdscorev3 "github.com/cncf/xds/go/xds/core/v3"
	matcherv3 "github.com/cncf/xds/go/xds/type/matcher/v3"
	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	networkinputsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/matching/common_inputs/network/v3"
	tracingv3 "github.com/envoyproxy/go-control-plane/envoy/type/tracing/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"sigs.k8s.io/yaml"

	"github.com/kubescape/sandbox-gateway/internal/accesslog"
	"github.com/kubescape/sandbox-gateway/internal/ads"

	// The chain templates name these extensions by type URL.
	grpcaccesslogv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/grpc/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/stream/v3"
	dynamicmodulesv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/dynamic_modules/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	dynamicmodulelistenerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/dynamic_modules/v3"
	httpinspectorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/http_inspector/v3"
	originaldstv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/original_dst/v3"
	tlsinspectorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/cert_mappers/sni/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/cert_selectors/on_demand_secret/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
)

//go:embed templates/*.yaml
var templates embed.FS

var chainTemplates = template.Must(template.ParseFS(templates, "templates/*.yaml"))

// Names of the listeners and their chains.
const (
	EgressListener = "egress"
	TLSChain       = "tls"
	HTTPChain      = "http"
	L4Chain        = "l4"
	HealthListener = "health"
	HealthChain    = "health"
)

// Values of Config.ListenerFilter.
const (
	// ListenerFilterStock is Envoy's tls_inspector and http_inspector; it runs on any Envoy image.
	ListenerFilterStock = "stock"
	// ListenerFilterModule is the gateway's sniff filter (modules/filters); it needs the gateway's Envoy image.
	ListenerFilterModule = "module"
)

// The dynamic module Envoy loads from its module search path, and its listener filter.
const (
	moduleName  = "sandbox_gateway"
	sniffFilter = "sniff"
)

// application protocols the listener filter sets, as the matcher input quotes them.
var httpProtocols = []string{"'http/1.1'", "'http/1.0'", "'h2c'"}

// Config holds what is the same for every build of the listener. These are
// listener-wide settings: changing one means a new listener and a restart.
type Config struct {
	// Port the redirect listener binds on every IPv4 address. Default 18443.
	Port uint32
	// HealthPort is the health listener's port. Default 18444.
	HealthPort uint32
	// ListenerFilterTimeout is how long the listener filters wait for the
	// client's first bytes before the connection goes to the L4 chain.
	// Default 1s.
	ListenerFilterTimeout time.Duration
	// TLSConnectTimeout bounds a TLS handshake, the wait for its leaf
	// included. Default 5s.
	TLSConnectTimeout time.Duration
	// ListenerFilter detects the protocol: ListenerFilterStock (default) or
	// ListenerFilterModule.
	ListenerFilter string
	// AccessLogFlushInterval is how often a long HTTP stream is logged before it ends. Default 1m.
	AccessLogFlushInterval time.Duration
	// Clusters defined in Envoy's bootstrap.
	ExtProcCluster, TLSCluster, PlainCluster      string
	ProcessorHealthCluster, NodeControllerCluster string
	// AccessLogCluster is the node controller's access log service.
	AccessLogCluster string
}

func (c Config) withDefaults() Config {
	if c.Port == 0 {
		c.Port = 18443
	}
	if c.HealthPort == 0 {
		c.HealthPort = 18444
	}
	if c.ListenerFilterTimeout <= 0 {
		c.ListenerFilterTimeout = time.Second
	}
	if c.TLSConnectTimeout <= 0 {
		c.TLSConnectTimeout = 5 * time.Second
	}
	if c.ListenerFilter == "" {
		c.ListenerFilter = ListenerFilterStock
	}
	if c.AccessLogFlushInterval <= 0 {
		c.AccessLogFlushInterval = time.Minute
	}
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	def(&c.ExtProcCluster, "ext_proc")
	def(&c.TLSCluster, "orig_dst_tls")
	def(&c.PlainCluster, "orig_dst")
	def(&c.ProcessorHealthCluster, "processor_health")
	def(&c.NodeControllerCluster, "node_controller")
	def(&c.AccessLogCluster, "access_log")
	return c
}

// StatPrefix is the stat prefix of a redirect listener chain.
func StatPrefix(chain string) string { return "egress_" + chain }

// clusterName is what a cluster flag may hold.
var clusterName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Egress builds the redirect listener. Only connections from sources reach a
// chain; any other source is reset. The same sources always give an equal
// listener, so an unchanged node pushes nothing.
func (c Config) Egress(sources []netip.Addr) (*listenerv3.Listener, error) {
	c = c.withDefaults()
	if err := c.checkClusters(); err != nil {
		return nil, err
	}
	var chains []*listenerv3.FilterChain
	for _, ch := range []struct{ file, name, cluster string }{
		{"tls_chain.yaml", TLSChain, c.TLSCluster},
		{"http_chain.yaml", HTTPChain, c.PlainCluster},
		{"l4_chain.yaml", L4Chain, c.PlainCluster},
	} {
		fc, err := c.chain(ch.file, ch.name, ch.cluster)
		if err != nil {
			return nil, err
		}
		chains = append(chains, fc)
	}
	type filter struct {
		name string
		msg  proto.Message
	}
	// Restores the address the pod was connecting to, which the kernel answers
	// from the connection table. Every chain forwards there. It does not hand
	// the connection to another listener (use_original_dst is unset).
	detect := []filter{{"envoy.filters.listener.original_dst", &originaldstv3.OriginalDst{}}}
	switch c.ListenerFilter {
	case ListenerFilterModule:
		// Closes TLS-looking first bytes that are not a ClientHello it accepts, instead of sending them to L4.
		detect = append(detect, filter{moduleName + "." + sniffFilter, &dynamicmodulelistenerv3.DynamicModuleListenerFilter{
			DynamicModuleConfig: &dynamicmodulesv3.DynamicModuleConfig{Name: moduleName, DoNotClose: true},
			FilterName:          sniffFilter,
		}})
	case ListenerFilterStock:
		detect = append(detect,
			filter{"envoy.filters.listener.tls_inspector", &tlsinspectorv3.TlsInspector{}},
			filter{"envoy.filters.listener.http_inspector", &httpinspectorv3.HttpInspector{}})
	default:
		return nil, fmt.Errorf("xds: listener filter %q is neither %q nor %q", c.ListenerFilter, ListenerFilterModule, ListenerFilterStock)
	}
	var filters []*listenerv3.ListenerFilter
	for _, f := range detect {
		a, err := anypb.New(f.msg)
		if err != nil {
			return nil, err
		}
		filters = append(filters, &listenerv3.ListenerFilter{Name: f.name, ConfigType: &listenerv3.ListenerFilter_TypedConfig{TypedConfig: a}})
	}
	m, err := sourceMatcher(sources)
	if err != nil {
		return nil, err
	}
	accessLog, err := c.listenerAccessLog()
	if err != nil {
		return nil, err
	}
	return &listenerv3.Listener{
		Name: EgressListener,
		Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
			Address: "0.0.0.0", PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: c.Port},
		}}},
		// No proxy_protocol filter, on purpose: it would replace the remote address with
		// one the pod writes, and the pod's identity is keyed on that address.
		ListenerFilters: filters,
		// A client that sends nothing in time (a server-first protocol) goes to L4 with
		// no bytes lost.
		ListenerFiltersTimeout:           durationpb.New(c.ListenerFilterTimeout),
		ContinueOnListenerFiltersTimeout: true,
		FilterChains:                     chains,
		FilterChainMatcher:               m,
		AccessLog:                        accessLog,
	}, nil
}

// Log names of the egress listener's two access logs.
const (
	ListenerLog = "egress_listener"
	HTTPLog     = "egress_http"
)

// listenerAccessLog logs every connection when it closes, failed handshakes and refused sources included.
func (c Config) listenerAccessLog() ([]*accesslogv3.AccessLog, error) {
	a, err := anypb.New(&grpcaccesslogv3.TcpGrpcAccessLogConfig{CommonConfig: &grpcaccesslogv3.CommonGrpcAccessLogConfig{
		LogName:             ListenerLog,
		TransportApiVersion: corev3.ApiVersion_V3,
		GrpcService: &corev3.GrpcService{TargetSpecifier: &corev3.GrpcService_EnvoyGrpc_{
			EnvoyGrpc: &corev3.GrpcService_EnvoyGrpc{ClusterName: c.AccessLogCluster},
		}},
		CustomTags: []*tracingv3.CustomTag{{Tag: accesslog.ChainTag, Type: &tracingv3.CustomTag_Value{Value: "%FILTER_CHAIN_NAME%"}}},
	}})
	if err != nil {
		return nil, err
	}
	return []*accesslogv3.AccessLog{{Name: "envoy.access_loggers.tcp_grpc", ConfigType: &accesslogv3.AccessLog_TypedConfig{TypedConfig: a}}}, nil
}

func (c Config) checkClusters() error {
	for _, cl := range []string{c.ExtProcCluster, c.TLSCluster, c.PlainCluster, c.ProcessorHealthCluster, c.NodeControllerCluster, c.AccessLogCluster} {
		if !clusterName.MatchString(cl) {
			return fmt.Errorf("xds: %q is not a cluster name", cl)
		}
	}
	return nil
}

// Health builds the health listener. It accepts connections only from the
// source addresses given, which are the addresses on this node: its pods,
// the node itself and loopback. Any other source gets no chain and is reset.
//
// Like the redirect listener, the sources are in the matcher, so a pod
// coming or going is applied in place. It bypasses the overload manager.
func (c Config) Health(sources []netip.Addr) (*listenerv3.Listener, error) {
	c = c.withDefaults()
	if err := c.checkClusters(); err != nil {
		return nil, err
	}
	fc, err := c.chain("health_chain.yaml", HealthChain, "")
	if err != nil {
		return nil, err
	}
	source, err := input("source-ip", &networkinputsv3.SourceIPInput{})
	if err != nil {
		return nil, err
	}
	health, err := chainAction(HealthChain)
	if err != nil {
		return nil, err
	}
	// Loopback is always on the node, and keeps the exact map from being empty.
	byAddr := map[string]*matcherv3.Matcher_OnMatch{"127.0.0.1": health}
	for _, a := range sources {
		byAddr[a.Unmap().String()] = health
	}
	return &listenerv3.Listener{
		Name: HealthListener,
		Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
			Address: "0.0.0.0", PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: c.HealthPort},
		}}},
		FilterChains: []*listenerv3.FilterChain{fc},
		// Overload actions shed requests on every other listener. A loaded gateway
		// still answers its probes, so node-agent keeps the redirect.
		BypassOverloadManager: true,
		FilterChainMatcher: &matcherv3.Matcher{
			MatcherType: &matcherv3.Matcher_MatcherTree_{MatcherTree: &matcherv3.Matcher_MatcherTree{
				Input:    source,
				TreeType: &matcherv3.Matcher_MatcherTree_ExactMatchMap{ExactMatchMap: &matcherv3.Matcher_MatcherTree_MatchMap{Map: byAddr}},
			}},
		},
	}, nil
}

func (c Config) chain(file, name, cluster string) (*listenerv3.FilterChain, error) {
	var buf bytes.Buffer
	err := chainTemplates.ExecuteTemplate(&buf, file, struct {
		Name, StatPrefix, Cluster, DefaultSecret, TLSConnectTimeout   string
		ExtProcCluster, ProcessorHealthCluster, NodeControllerCluster string
		AccessLogCluster, AccessLogFlushInterval, HTTPLog, ChainTag   string
	}{name, StatPrefix(name), cluster, ads.DefaultName, seconds(c.TLSConnectTimeout),
		c.ExtProcCluster, c.ProcessorHealthCluster, c.NodeControllerCluster,
		c.AccessLogCluster, seconds(c.AccessLogFlushInterval), HTTPLog, accesslog.ChainTag})
	if err != nil {
		return nil, fmt.Errorf("xds: %s: %w", file, err)
	}
	js, err := yaml.YAMLToJSON(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("xds: %s: %w", file, err)
	}
	fc := &listenerv3.FilterChain{}
	if err := protojson.Unmarshal(js, fc); err != nil {
		return nil, fmt.Errorf("xds: %s: %w", file, err)
	}
	if err := fc.ValidateAll(); err != nil {
		return nil, fmt.Errorf("xds: %s: %w", file, err)
	}
	return fc, nil
}

func seconds(d time.Duration) string { return fmt.Sprintf("%.3fs", d.Seconds()) }

func input(name string, msg proto.Message) (*xdscorev3.TypedExtensionConfig, error) {
	a, err := anypb.New(msg)
	if err != nil {
		return nil, err
	}
	return &xdscorev3.TypedExtensionConfig{Name: name, TypedConfig: a}, nil
}

func chainAction(chain string) (*matcherv3.Matcher_OnMatch, error) {
	a, err := anypb.New(wrapperspb.String(chain))
	if err != nil {
		return nil, err
	}
	return &matcherv3.Matcher_OnMatch{OnMatch: &matcherv3.Matcher_OnMatch_Action{
		Action: &xdscorev3.TypedExtensionConfig{Name: "chain", TypedConfig: a},
	}}, nil
}

// sourceMatcher builds the tree: the source must be one of sources, then
// TLS goes to the TLS chain, HTTP to the HTTP chain and the rest to L4.
func sourceMatcher(sources []netip.Addr) (*matcherv3.Matcher, error) {
	source, err := input("source-ip", &networkinputsv3.SourceIPInput{})
	if err != nil {
		return nil, err
	}
	transport, err := input("transport-protocol", &networkinputsv3.TransportProtocolInput{})
	if err != nil {
		return nil, err
	}
	application, err := input("application-protocol", &networkinputsv3.ApplicationProtocolInput{})
	if err != nil {
		return nil, err
	}
	tlsAction, err := chainAction(TLSChain)
	if err != nil {
		return nil, err
	}
	httpAction, err := chainAction(HTTPChain)
	if err != nil {
		return nil, err
	}
	l4Action, err := chainAction(L4Chain)
	if err != nil {
		return nil, err
	}
	byApp := map[string]*matcherv3.Matcher_OnMatch{}
	for _, p := range httpProtocols {
		byApp[p] = httpAction
	}
	plain := &matcherv3.Matcher{
		MatcherType: &matcherv3.Matcher_MatcherTree_{MatcherTree: &matcherv3.Matcher_MatcherTree{
			Input:    application,
			TreeType: &matcherv3.Matcher_MatcherTree_ExactMatchMap{ExactMatchMap: &matcherv3.Matcher_MatcherTree_MatchMap{Map: byApp}},
		}},
		OnNoMatch: l4Action,
	}
	byProtocol := &matcherv3.Matcher_OnMatch{OnMatch: &matcherv3.Matcher_OnMatch_Matcher{Matcher: &matcherv3.Matcher{
		MatcherType: &matcherv3.Matcher_MatcherTree_{MatcherTree: &matcherv3.Matcher_MatcherTree{
			Input: transport,
			TreeType: &matcherv3.Matcher_MatcherTree_ExactMatchMap{ExactMatchMap: &matcherv3.Matcher_MatcherTree_MatchMap{
				Map: map[string]*matcherv3.Matcher_OnMatch{"tls": tlsAction},
			}},
		}},
		OnNoMatch: &matcherv3.Matcher_OnMatch{OnMatch: &matcherv3.Matcher_OnMatch_Matcher{Matcher: plain}},
	}}}
	byAddr := map[string]*matcherv3.Matcher_OnMatch{}
	for _, a := range sources {
		byAddr[a.Unmap().String()] = byProtocol
	}
	if len(byAddr) == 0 {
		// An exact map needs an entry. This one is the unspecified address,
		// which is never a connection's source; it maps to L4 only.
		byAddr["0.0.0.0"] = l4Action
	}
	return &matcherv3.Matcher{
		MatcherType: &matcherv3.Matcher_MatcherTree_{MatcherTree: &matcherv3.Matcher_MatcherTree{
			Input:    source,
			TreeType: &matcherv3.Matcher_MatcherTree_ExactMatchMap{ExactMatchMap: &matcherv3.Matcher_MatcherTree_MatchMap{Map: byAddr}},
		}},
		// No on_no_match: a source that is no pod on this node gets no chain.
	}, nil
}
