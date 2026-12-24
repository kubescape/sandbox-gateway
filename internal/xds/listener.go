// Package xds builds the listeners the node controller serves Envoy.
//
// The redirect listener has three kinds of chain: TLS, which terminates every
// ClientHello with a leaf minted for its SNI; plain HTTP; and L4 for the
// rest. Which one a connection gets is decided by the listener's matcher:
// first the source, which must be a pod on this node, then the protocol the
// listener filters detected. With the module, L4 is two chains, one per
// mode, and the source picks between them.
//
// Pod addresses live in the matcher and never in a chain. A change to the
// matcher is applied in place and drains nothing; a change to a chain
// replaces the chain and cuts the streams on it.
package xds

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"text/template"
	"time"

	xdscorev3 "github.com/cncf/xds/go/xds/core/v3"
	matcherv3 "github.com/cncf/xds/go/xds/type/matcher/v3"
	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	grpcaccesslogv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/grpc/v3"
	setfilterstatecommonv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/common/set_filter_state/v3"
	setfilterstatev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/set_filter_state/v3"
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
	"github.com/kubescape/sandbox-gateway/internal/nosni"

	// The chain templates name these extensions by type URL.
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/stream/v3"
	dynamicmodulesv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/dynamic_modules/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	dynamicmodulelistenerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/dynamic_modules/v3"
	httpinspectorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/http_inspector/v3"
	originaldstv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/original_dst/v3"
	tlsinspectorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/dynamic_modules/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/cert_mappers/sni/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/cert_mappers/static_name/v3"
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
	// NoSNIChain names the no-SNI chains' stats and routes; each chain is NoSNIChain-<destination>.
	NoSNIChain = "nosni"
	// L4AuditChain and L4EnforceChain replace L4Chain with the module, one per pod mode.
	L4AuditChain   = "l4-audit"
	L4EnforceChain = "l4-enforce"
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

// The dynamic module Envoy loads from its module search path, its listener filter and its network filter.
const (
	moduleName      = "sandbox_gateway"
	sniffFilter     = "sniff"
	lateBytesFilter = "late_bytes"
)

// application protocols the listener filter sets, as the matcher input quotes them.
var httpProtocols = []string{"'http/1.1'", "'http/1.0'", "'h2c'"}

// Config holds what is the same for every build of the listener. These are
// listener-wide settings: changing one means a new listener and a restart.
type Config struct {
	// Port the redirect listener binds on every address, IPv4 and IPv6. Default 18443.
	Port uint32
	// IPv4Only binds 0.0.0.0 instead of [::], for a node with no IPv6 in its kernel.
	IPv4Only bool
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
	// NoSNI gives a ClientHello with no SNI a chain per destination (package nosni); it needs ListenerFilterModule.
	NoSNI bool
	// NoSNICache is how long the sniff filter uses a confirmed chain without asking again; keep it under the idle release. Default 10s.
	NoSNICache time.Duration
	// NoSNIRefusedCache is how long the filter closes a pod's connections to a destination the cap refused it. Default 2s.
	NoSNIRefusedCache time.Duration
	// AccessLogFlushInterval is how often a long HTTP stream is logged before it ends; at least 1ms. Default 1m.
	AccessLogFlushInterval time.Duration
	// Clusters defined in Envoy's bootstrap; NoSNICluster stays the real TLS one in test stacks, since its certificate check verifies a named Host.
	ExtProcCluster, TLSCluster, PlainCluster, NoSNICluster string
	ProcessorHealthCluster, NodeControllerCluster          string
	// AccessLogCluster is the node controller's access log service.
	AccessLogCluster string
	// NetnsUpstream opens every upstream connection in the source pod's network namespace, through the netns shim.
	NetnsUpstream bool
	// NetnsLinkDir is the virtual directory the filter state names; the shim intercepts it. Default DefaultNetnsLinkDir.
	NetnsLinkDir string
}

// DefaultNetnsLinkDir is the shim's default NETNS_SHIM_PREFIX.
const DefaultNetnsLinkDir = "/run/kubescape-sandbox/netns"

// The bootstrap's upstream clusters: the node's identity, and the source pod's network namespace.
const (
	OrigDstCluster         = "orig_dst"
	OrigDstTLSCluster      = "orig_dst_tls"
	OrigDstNetnsCluster    = "orig_dst_netns"
	OrigDstTLSNetnsCluster = "orig_dst_tls_netns"
	// HTTP/1.1-only twins of the TLS clusters, for upgrade requests.
	OrigDstTLSH1Cluster      = "orig_dst_tls_h1"
	OrigDstTLSNetnsH1Cluster = "orig_dst_tls_netns_h1"
)

// upgradeCluster is where a chain sends upgrade requests: the HTTP/1.1 twin of a bootstrap TLS cluster, else the chain's own.
func upgradeCluster(cluster string) string {
	switch cluster {
	case OrigDstTLSCluster:
		return OrigDstTLSH1Cluster
	case OrigDstTLSNetnsCluster:
		return OrigDstTLSNetnsH1Cluster
	}
	return cluster
}

// The filter state the bootstrap's netns clusters read their network namespace from.
const (
	netnsFilterStateKey = "envoy.network.upstream_bind_override.network_namespace"
	// Hashable, so HTTP connection pools are keyed on it and never hand one pod's connection to another.
	netnsFilterStateFactory = "envoy.hashable_string"
	netnsFilterName         = "envoy.filters.network.set_filter_state"
)

// NoSNICalloutTimeout is the sniff filter's budget from accept to the answer: under the listener filter timeout, so the filter decides.
func (c Config) NoSNICalloutTimeout() time.Duration {
	return c.withDefaults().ListenerFilterTimeout * 3 / 4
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
	if c.NoSNICache <= 0 {
		c.NoSNICache = 10 * time.Second
	}
	if c.NoSNIRefusedCache <= 0 {
		c.NoSNIRefusedCache = 2 * time.Second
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
	tls, plain := OrigDstTLSCluster, OrigDstCluster
	if c.NetnsUpstream {
		tls, plain = OrigDstTLSNetnsCluster, OrigDstNetnsCluster
		def(&c.NetnsLinkDir, DefaultNetnsLinkDir)
	}
	def(&c.TLSCluster, tls)
	def(&c.PlainCluster, plain)
	def(&c.NoSNICluster, tls)
	def(&c.ProcessorHealthCluster, "processor_health")
	def(&c.NodeControllerCluster, "node_controller")
	def(&c.AccessLogCluster, "access_log")
	return c
}

// Source is a pod address the redirect listener accepts.
type Source struct {
	// Addr is IPv4 or IPv6; an IPv4-mapped one is keyed as plain IPv4, the form Envoy matches on.
	Addr netip.Addr
	// Enforce picks the enforcing L4 chain; the stock listener has one L4 chain and ignores it.
	Enforce bool
}

// StatPrefix is the stat prefix of a redirect listener chain.
func StatPrefix(chain string) string { return "egress_" + chain }

// clusterName is what a cluster flag may hold.
var clusterName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Egress builds the redirect listener: only sources reach a chain, each of noSNI gets its own, equal input gives an equal listener, and a mode change touches only the matcher.
func (c Config) Egress(sources []Source, noSNI []netip.AddrPort) (*listenerv3.Listener, error) {
	c = c.withDefaults()
	if err := c.checkClusters(); err != nil {
		return nil, err
	}
	if c.NoSNI && c.ListenerFilter != ListenerFilterModule {
		return nil, fmt.Errorf("xds: no-SNI chains need listener filter %q", ListenerFilterModule)
	}
	if len(noSNI) > 0 && !c.NoSNI {
		return nil, fmt.Errorf("xds: %d no-SNI chains, but no-SNI chains are off", len(noSNI))
	}
	// Envoy refuses a flush interval under 1ms, and it would render as 0.000s.
	if c.AccessLogFlushInterval < time.Millisecond {
		return nil, fmt.Errorf("xds: access log flush interval %v is under 1ms", c.AccessLogFlushInterval)
	}
	type chainSpec struct{ file, name, cluster, lateBytes string }
	specs := []chainSpec{
		{"tls_chain.yaml", TLSChain, c.TLSCluster, ""},
		{"http_chain.yaml", HTTPChain, c.PlainCluster, ""},
	}
	l4 := l4Chains{audit: L4Chain, enforce: L4Chain}
	if c.ListenerFilter == ListenerFilterModule {
		l4 = l4Chains{audit: L4AuditChain, enforce: L4EnforceChain}
		specs = append(specs,
			chainSpec{"l4_chain.yaml", L4AuditChain, c.PlainCluster, "audit"},
			chainSpec{"l4_chain.yaml", L4EnforceChain, c.PlainCluster, "enforce"})
	} else {
		specs = append(specs, chainSpec{"l4_chain.yaml", L4Chain, c.PlainCluster, ""})
	}
	var chains []*listenerv3.FilterChain
	for _, ch := range specs {
		fc, err := c.chain(ch.file, chainData{Name: ch.name, StatPrefix: StatPrefix(ch.name), Cluster: ch.cluster, LateBytes: ch.lateBytes})
		if err != nil {
			return nil, err
		}
		chains = append(chains, fc)
	}
	byName := map[string]*matcherv3.Matcher_OnMatch{}
	if c.NoSNI {
		// Rendered and checked once; each destination only fills in its names.
		tmpl, _, err := c.render("nosni_chain.yaml", chainData{Name: noSNIChainSlot, StatPrefix: StatPrefix(NoSNIChain), ServerName: noSNINameSlot})
		if err != nil {
			return nil, err
		}
		// The warm chain keeps egress_nosni subscribed, so a new chain needs no warming and is live at the ACK.
		names := []string{noSNIWarmName}
		for _, dst := range noSNI {
			names = append(names, nosni.Name(dst))
		}
		for _, name := range names {
			chain := noSNIChainName(name)
			fc := &listenerv3.FilterChain{}
			js := strings.NewReplacer(noSNIChainSlot, chain, noSNINameSlot, name).Replace(string(tmpl))
			if err := protojson.Unmarshal([]byte(js), fc); err != nil {
				return nil, fmt.Errorf("xds: nosni_chain.yaml: %w", err)
			}
			chains = append(chains, fc)
			if byName[name], err = chainAction(chain); err != nil {
				return nil, err
			}
		}
	}
	if c.NetnsUpstream {
		// Every chain, or its upstream would leave from the node's own network namespace.
		netns, err := c.netnsFilter()
		if err != nil {
			return nil, err
		}
		for _, fc := range chains {
			fc.Filters = append([]*listenerv3.Filter{netns}, fc.Filters...)
		}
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
		sniff := &dynamicmodulelistenerv3.DynamicModuleListenerFilter{
			DynamicModuleConfig: &dynamicmodulesv3.DynamicModuleConfig{Name: moduleName, DoNotClose: true},
			FilterName:          sniffFilter,
		}
		if c.NoSNI {
			var err error
			if sniff.FilterConfig, err = c.sniffConfig(); err != nil {
				return nil, err
			}
		}
		detect = append(detect, filter{moduleName + "." + sniffFilter, sniff})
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
	m, err := sourceMatcher(sources, l4, byName)
	if err != nil {
		return nil, err
	}
	connLog, err := c.connLog()
	if err != nil {
		return nil, err
	}
	return &listenerv3.Listener{
		Name:    EgressListener,
		Address: c.bindAddress(c.Port),
		// No proxy_protocol filter, on purpose: it would replace the remote address with
		// one the pod writes, and the pod's identity is keyed on that address.
		ListenerFilters: filters,
		// A client that sends nothing in time (a server-first protocol) goes to L4 with
		// no bytes lost.
		ListenerFiltersTimeout:           durationpb.New(c.ListenerFilterTimeout),
		ContinueOnListenerFiltersTimeout: true,
		FilterChains:                     chains,
		FilterChainMatcher:               m,
		// One entry per connection when it closes, failed handshakes included: the failure reports.
		AccessLog: []*accesslogv3.AccessLog{connLog},
	}, nil
}

// ConnLog is the log name of the redirect listener's per-connection access log.
const ConnLog = "egress_conn"

// ConnLogBufferBytes is how much of the per-connection log one Envoy worker holds while the node controller cannot take it.
const ConnLogBufferBytes = 16 << 10

// connLog is HTTP-typed on purpose: Envoy drops an HTTP entry past the buffer when it cannot send, but keeps every TCP entry.
func (c Config) connLog() (*accesslogv3.AccessLog, error) {
	cfg, err := anypb.New(&grpcaccesslogv3.HttpGrpcAccessLogConfig{CommonConfig: &grpcaccesslogv3.CommonGrpcAccessLogConfig{
		LogName:             ConnLog,
		TransportApiVersion: corev3.ApiVersion_V3,
		GrpcService: &corev3.GrpcService{TargetSpecifier: &corev3.GrpcService_EnvoyGrpc_{
			EnvoyGrpc: &corev3.GrpcService_EnvoyGrpc{ClusterName: c.AccessLogCluster},
		}},
		BufferSizeBytes:     wrapperspb.UInt32(ConnLogBufferBytes),
		BufferFlushInterval: durationpb.New(time.Second),
		CustomTags:          []*tracingv3.CustomTag{{Tag: accesslog.ChainTag, Type: &tracingv3.CustomTag_Value{Value: "%FILTER_CHAIN_NAME%"}}},
	}})
	if err != nil {
		return nil, err
	}
	return &accesslogv3.AccessLog{Name: "envoy.access_loggers.http_grpc", ConfigType: &accesslogv3.AccessLog_TypedConfig{TypedConfig: cfg}}, nil
}

// Stand-ins for a no-SNI chain's names in its rendered template; neither can occur in a real name.
const (
	noSNIChainSlot = "NOSNI_CHAIN_SLOT"
	noSNINameSlot  = "NOSNI_NAME_SLOT"
)

// noSNIWarmName is the server name of the chain that is always there: the bare suffix, never a made-up name.
var noSNIWarmName = strings.TrimPrefix(nosni.Suffix, ".")

// noSNIChainName is a no-SNI chain's name: its made-up server name's first label, or NoSNIChain for the warm chain.
func noSNIChainName(serverName string) string {
	if serverName == noSNIWarmName {
		return NoSNIChain
	}
	label, _, _ := strings.Cut(serverName, ".")
	return NoSNIChain + "-" + label
}

// sniffConfig is the sniff filter's settings, checked against the bounds modules/filters/src/sniff.rs takes.
func (c Config) sniffConfig() (*anypb.Any, error) {
	type noSNI struct {
		Cluster   string `json:"cluster"`
		TimeoutMs int64  `json:"timeout_ms"`
		CacheMs   int64  `json:"cache_ms"`
		RefusedMs int64  `json:"refused_ms"`
	}
	n := noSNI{c.NodeControllerCluster, c.NoSNICalloutTimeout().Milliseconds(), c.NoSNICache.Milliseconds(), c.NoSNIRefusedCache.Milliseconds()}
	if n.TimeoutMs < 1 || n.TimeoutMs > 60_000 {
		return nil, fmt.Errorf("xds: no-SNI callout timeout %dms (3/4 of the listener filter timeout) is not 1ms to 60s", n.TimeoutMs)
	}
	if n.CacheMs > 3_600_000 {
		return nil, fmt.Errorf("xds: no-SNI cache %v is over an hour", c.NoSNICache)
	}
	if n.RefusedMs > 60_000 {
		return nil, fmt.Errorf("xds: no-SNI refused cache %v is over a minute", c.NoSNIRefusedCache)
	}
	js, err := json.Marshal(struct {
		NoSNI noSNI `json:"nosni"`
	}{n})
	if err != nil {
		return nil, err
	}
	return anypb.New(wrapperspb.String(string(js)))
}

// netnsFilter names the connection's source address and port, and this listener's port, under the shim's prefix, for the upstream connection only.
func (c Config) netnsFilter() (*listenerv3.Filter, error) {
	a, err := anypb.New(&setfilterstatev3.Config{OnNewConnection: []*setfilterstatecommonv3.FilterStateValue{{
		Key:        &setfilterstatecommonv3.FilterStateValue_ObjectKey{ObjectKey: netnsFilterStateKey},
		FactoryKey: netnsFilterStateFactory,
		Value: &setfilterstatecommonv3.FilterStateValue_FormatString{FormatString: &corev3.SubstitutionFormatString{
			Format: &corev3.SubstitutionFormatString_TextFormatSource{TextFormatSource: &corev3.DataSource{
				Specifier: &corev3.DataSource_InlineString{InlineString: fmt.Sprintf("%s/%%DOWNSTREAM_REMOTE_ADDRESS%% %d", c.NetnsLinkDir, c.Port)},
			}},
		}},
		SharedWithUpstream: setfilterstatecommonv3.FilterStateValue_ONCE,
	}}})
	if err != nil {
		return nil, err
	}
	return &listenerv3.Filter{Name: netnsFilterName, ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: a}}, nil
}

// HTTPLog is the log name of the HTTP chains' access log.
const HTTPLog = "egress_http"

func (c Config) checkClusters() error {
	for _, cl := range []string{c.ExtProcCluster, c.TLSCluster, c.PlainCluster, c.NoSNICluster, c.ProcessorHealthCluster, c.NodeControllerCluster, c.AccessLogCluster} {
		if !clusterName.MatchString(cl) {
			return fmt.Errorf("xds: %q is not a cluster name", cl)
		}
	}
	if !c.NetnsUpstream {
		// Without the namespace filter state, a netns cluster would quietly connect from the node's namespace.
		for _, cl := range []string{c.ExtProcCluster, c.TLSCluster, c.PlainCluster, c.NoSNICluster, c.ProcessorHealthCluster, c.NodeControllerCluster, c.AccessLogCluster} {
			if cl == OrigDstNetnsCluster || cl == OrigDstTLSNetnsCluster || cl == OrigDstTLSNetnsH1Cluster {
				return fmt.Errorf("xds: cluster %q needs netns upstream on", cl)
			}
		}
		return nil
	}
	for _, cl := range []string{c.TLSCluster, c.PlainCluster, c.NoSNICluster} {
		if cl == OrigDstCluster || cl == OrigDstTLSCluster || cl == OrigDstTLSH1Cluster {
			return fmt.Errorf("xds: cluster %q connects from the node's network namespace, not the pod's", cl)
		}
	}
	// The link dir goes into a format string, and Envoy follows it as a path.
	if d := c.NetnsLinkDir; !path.IsAbs(d) || path.Clean(d) != d || d == "/" || strings.ContainsAny(d, "%\x00") {
		return fmt.Errorf("xds: netns link dir (the shim prefix) %q is not a clean absolute path without %%", d)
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
	fc, err := c.chain("health_chain.yaml", chainData{Name: HealthChain, StatPrefix: StatPrefix(HealthChain)})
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
	byAddr := map[string]*matcherv3.Matcher_OnMatch{"127.0.0.1": health, "::1": health}
	for _, a := range sources {
		byAddr[a.Unmap().String()] = health
	}
	return &listenerv3.Listener{
		Name:         HealthListener,
		Address:      c.bindAddress(c.HealthPort),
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

// bindAddress is every address on port: [::] taking IPv4 too, whose clients Envoy reports unmapped, as a.b.c.d.
func (c Config) bindAddress(port uint32) *corev3.Address {
	addr, compat := "::", true
	if c.IPv4Only {
		addr, compat = "0.0.0.0", false
	}
	return &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
		Address: addr, Ipv4Compat: compat, PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: port},
	}}}
}

// chainData is what differs between the chains a template renders.
type chainData struct {
	Name, StatPrefix, Cluster string
	ServerName                string // no-SNI chains: the made-up name, also the leaf's
	LateBytes                 string // the late_bytes mode of an L4 chain, or empty
}

func (c Config) chain(file string, d chainData) (*listenerv3.FilterChain, error) {
	_, fc, err := c.render(file, d)
	return fc, err
}

// render executes a chain template and returns its JSON and the chain, checked against the schema.
func (c Config) render(file string, d chainData) ([]byte, *listenerv3.FilterChain, error) {
	var buf bytes.Buffer
	err := chainTemplates.ExecuteTemplate(&buf, file, struct {
		chainData
		DefaultSecret, TLSConnectTimeout                              string
		ExtProcCluster, ProcessorHealthCluster, NodeControllerCluster string
		AccessLogCluster, AccessLogFlushInterval, HTTPLog, ChainTag   string
		Module, LateBytesFilter                                       string
	}{d, ads.DefaultName, seconds(c.TLSConnectTimeout),
		c.ExtProcCluster, c.ProcessorHealthCluster, c.NodeControllerCluster,
		c.AccessLogCluster, seconds(c.AccessLogFlushInterval), HTTPLog, accesslog.ChainTag,
		moduleName, lateBytesFilter})
	if err != nil {
		return nil, nil, fmt.Errorf("xds: %s: %w", file, err)
	}
	js, err := yaml.YAMLToJSON(buf.Bytes())
	if err != nil {
		return nil, nil, fmt.Errorf("xds: %s: %w", file, err)
	}
	fc := &listenerv3.FilterChain{}
	if err := protojson.Unmarshal(js, fc); err != nil {
		return nil, nil, fmt.Errorf("xds: %s: %w", file, err)
	}
	if err := fc.ValidateAll(); err != nil {
		return nil, nil, fmt.Errorf("xds: %s: %w", file, err)
	}
	return js, fc, nil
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

// l4Chains names the L4 chain of each pod mode.
type l4Chains struct{ audit, enforce string }

func (l l4Chains) of(enforce bool) string {
	if enforce {
		return l.enforce
	}
	return l.audit
}

// sourceMatcher builds the tree: source, then TLS (a server name in noSNI to its own chain), HTTP, and the rest to the L4 chain of the pod's mode.
func sourceMatcher(sources []Source, l4 l4Chains, noSNI map[string]*matcherv3.Matcher_OnMatch) (*matcherv3.Matcher, error) {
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
	byApp := map[string]*matcherv3.Matcher_OnMatch{}
	for _, p := range httpProtocols {
		byApp[p] = httpAction
	}
	if len(noSNI) > 0 {
		serverName, err := input("server-name", &networkinputsv3.ServerNameInput{})
		if err != nil {
			return nil, err
		}
		// Only the sniff filter sets these names; it closes a ClientHello that sends one.
		tlsAction = &matcherv3.Matcher_OnMatch{OnMatch: &matcherv3.Matcher_OnMatch_Matcher{Matcher: &matcherv3.Matcher{
			MatcherType: &matcherv3.Matcher_MatcherTree_{MatcherTree: &matcherv3.Matcher_MatcherTree{
				Input:    serverName,
				TreeType: &matcherv3.Matcher_MatcherTree_ExactMatchMap{ExactMatchMap: &matcherv3.Matcher_MatcherTree_MatchMap{Map: noSNI}},
			}},
			OnNoMatch: tlsAction,
		}}}
	}
	// The protocol subtree, one per mode; they differ only in the L4 chain.
	byProtocol := map[bool]*matcherv3.Matcher_OnMatch{}
	for _, enforce := range []bool{false, true} {
		l4Action, err := chainAction(l4.of(enforce))
		if err != nil {
			return nil, err
		}
		plain := &matcherv3.Matcher{
			MatcherType: &matcherv3.Matcher_MatcherTree_{MatcherTree: &matcherv3.Matcher_MatcherTree{
				Input:    application,
				TreeType: &matcherv3.Matcher_MatcherTree_ExactMatchMap{ExactMatchMap: &matcherv3.Matcher_MatcherTree_MatchMap{Map: byApp}},
			}},
			OnNoMatch: l4Action,
		}
		byProtocol[enforce] = &matcherv3.Matcher_OnMatch{OnMatch: &matcherv3.Matcher_OnMatch_Matcher{Matcher: &matcherv3.Matcher{
			MatcherType: &matcherv3.Matcher_MatcherTree_{MatcherTree: &matcherv3.Matcher_MatcherTree{
				Input: transport,
				TreeType: &matcherv3.Matcher_MatcherTree_ExactMatchMap{ExactMatchMap: &matcherv3.Matcher_MatcherTree_MatchMap{
					Map: map[string]*matcherv3.Matcher_OnMatch{"tls": tlsAction},
				}},
			}},
			OnNoMatch: &matcherv3.Matcher_OnMatch{OnMatch: &matcherv3.Matcher_OnMatch_Matcher{Matcher: plain}},
		}}}
	}
	// An address listed twice in different modes is enforced.
	enforced := map[string]bool{}
	for _, s := range sources {
		key := s.Addr.Unmap().String()
		enforced[key] = enforced[key] || s.Enforce
	}
	byAddr := map[string]*matcherv3.Matcher_OnMatch{}
	for key, enforce := range enforced {
		byAddr[key] = byProtocol[enforce]
	}
	if len(byAddr) == 0 {
		// An exact map needs an entry. This one is the unspecified address,
		// which is never a connection's source; it maps to L4 only.
		l4Action, err := chainAction(l4.of(true))
		if err != nil {
			return nil, err
		}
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
