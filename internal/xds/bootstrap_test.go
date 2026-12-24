package xds

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"sigs.k8s.io/yaml"

	filterstateoverridev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/local_address_selectors/filter_state_override/v3"
	fixedheapv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/resource_monitors/fixed_heap/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	httpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
)

func loadBootstrap(t *testing.T) *bootstrapv3.Bootstrap {
	t.Helper()
	return loadBootstrapFile(t, "../../deploy/envoy/envoy.yaml")
}

func loadBootstrapFile(t *testing.T, path string) *bootstrapv3.Bootstrap {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	js, err := yaml.YAMLToJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	b := &bootstrapv3.Bootstrap{}
	if err := protojson.Unmarshal(js, b); err != nil {
		t.Fatal(err)
	}
	if err := b.ValidateAll(); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTheBootstrapUsesOneDeltaADSStream(t *testing.T) {
	b := loadBootstrap(t)
	ads := b.GetDynamicResources().GetAdsConfig()
	if ads.GetApiType() != corev3.ApiConfigSource_DELTA_GRPC || ads.GetGrpcServices()[0].GetEnvoyGrpc().GetClusterName() != "xds" {
		t.Fatalf("ads_config = %v", ads)
	}
	lds := b.GetDynamicResources().GetLdsConfig()
	if lds.GetAds() == nil || lds.GetInitialFetchTimeout().AsDuration() != 0 {
		t.Fatalf("lds_config = %v", lds)
	}
	if b.GetNode().GetId() == "" || b.GetNode().GetCluster() == "" {
		t.Fatal("node.id and node.cluster must be set")
	}
}

func TestTheBootstrapDropsPerNameStatsAndReleasesMemory(t *testing.T) {
	b := loadBootstrap(t)
	var patterns []string
	for _, p := range b.GetStatsConfig().GetStatsMatcher().GetExclusionList().GetPatterns() {
		patterns = append(patterns, p.GetSafeRegex().GetRegex())
	}
	if !slices.Equal(patterns, []string{`^sds\..*`, `.*on_demand_secret\.ssl\.certificate\..*`}) {
		t.Fatalf("stats exclusions = %v", patterns)
	}
	m := b.GetMemoryAllocatorManager()
	if m.GetBytesToRelease() == 0 || m.GetMemoryReleaseInterval().AsDuration() == 0 {
		t.Fatalf("memory_allocator_manager = %v", m)
	}
}

func TestTheBootstrapShedsRequestsNotConnections(t *testing.T) {
	b := loadBootstrap(t)
	om := b.GetOverloadManager()
	monitors := map[string]bool{}
	for _, m := range om.GetResourceMonitors() {
		monitors[m.GetName()] = true
	}
	if !monitors["envoy.resource_monitors.fixed_heap"] {
		t.Fatalf("no heap monitor: %v", om)
	}
	actions := map[string]float64{}
	for _, a := range om.GetActions() {
		for _, tr := range a.GetTriggers() {
			if !monitors[tr.GetName()] {
				t.Errorf("%s is triggered by %s, which is not a monitor", a.GetName(), tr.GetName())
			}
			actions[a.GetName()] = tr.GetThreshold().GetValue()
		}
	}
	shrink, shed := actions["envoy.overload_actions.shrink_heap"], actions["envoy.overload_actions.stop_accepting_requests"]
	if shrink == 0 || shed == 0 || shrink >= shed {
		t.Errorf("want shrink_heap before stop_accepting_requests: %v", actions)
	}
	for _, refused := range []string{"envoy.overload_actions.stop_accepting_connections", "envoy.overload_actions.reject_incoming_connections"} {
		if _, ok := actions[refused]; ok {
			t.Errorf("%s refuses connections; the gateway sheds requests only", refused)
		}
	}
}

func TestTheBootstrapHasTheClustersTheChainsName(t *testing.T) {
	b := loadBootstrap(t)
	have := map[string]bool{}
	for _, c := range b.GetStaticResources().GetClusters() {
		have[c.GetName()] = true
		if c.GetName() == "dfp" {
			t.Error("no dynamic forward proxy: the upstream is always the original destination")
		}
	}
	for _, netns := range []bool{false, true} {
		c := Config{NetnsUpstream: netns}.withDefaults()
		for _, want := range []string{c.ExtProcCluster, c.TLSCluster, upgradeCluster(c.TLSCluster), c.PlainCluster, c.NoSNICluster, c.ProcessorHealthCluster, c.NodeControllerCluster, c.AccessLogCluster, "xds"} {
			if !have[want] {
				t.Errorf("netns %v: the bootstrap has no cluster %q", netns, want)
			}
		}
	}
}

func bootstrapCluster(t *testing.T, b *bootstrapv3.Bootstrap, name string) *clusterv3.Cluster {
	t.Helper()
	for _, c := range b.GetStaticResources().GetClusters() {
		if c.GetName() == name {
			return c
		}
	}
	t.Fatalf("the bootstrap has no cluster %q", name)
	return nil
}

func TestTheNetnsClustersConnectFromThePodsNamespace(t *testing.T) {
	b := loadBootstrap(t)
	for node, netns := range map[string]string{OrigDstCluster: OrigDstNetnsCluster, OrigDstTLSCluster: OrigDstTLSNetnsCluster, OrigDstTLSH1Cluster: OrigDstTLSNetnsH1Cluster} {
		c := bootstrapCluster(t, b, netns)
		bind := c.GetUpstreamBindConfig()
		if bind.GetSourceAddress().GetAddress() != "0.0.0.0" || bind.GetSourceAddress().GetPortValue() != 0 {
			t.Errorf("%s: source_address = %v", netns, bind.GetSourceAddress())
		}
		if extra := bind.GetExtraSourceAddresses(); len(extra) != 1 || extra[0].GetAddress().GetAddress() != "::" {
			t.Errorf("%s: extra_source_addresses = %v", netns, extra)
		}
		sel := bind.GetLocalAddressSelector()
		if sel.GetName() != "envoy.upstream.local_address_selector.filter_state_override" || !sel.GetTypedConfig().MessageIs(&filterstateoverridev3.Config{}) {
			t.Errorf("%s: local_address_selector = %v", netns, sel)
		}
		if !c.GetConnectionPoolPerDownstreamConnection() {
			t.Errorf("%s: pools must be per downstream connection", netns)
		}
		ka := c.GetUpstreamConnectionOptions().GetTcpKeepalive()
		if ka.GetKeepaliveTime().GetValue() != 10 || ka.GetKeepaliveInterval().GetValue() != 5 || ka.GetKeepaliveProbes().GetValue() != 2 {
			t.Errorf("%s: tcp_keepalive = %v", netns, ka)
		}
		// Otherwise the same as the node's cluster: same TLS, same upstream check.
		same := proto.Clone(c).(*clusterv3.Cluster)
		same.Name, same.UpstreamBindConfig, same.ConnectionPoolPerDownstreamConnection = node, nil, false
		if !proto.Equal(same, bootstrapCluster(t, b, node)) {
			t.Errorf("%s differs from %s in more than the namespace settings", netns, node)
		}
		if bootstrapCluster(t, b, node).GetUpstreamBindConfig() != nil {
			t.Errorf("%s must stay as it was", node)
		}
	}
}

// An AWS NAT gateway forgets a connection idle for 350 s and resets the next packet; a pooled
// upstream connection reused after that fails the request with 503 UC.
func TestTheUpstreamClustersKeepIdleConnectionsAlive(t *testing.T) {
	b := loadBootstrap(t)
	for _, name := range []string{OrigDstCluster, OrigDstTLSCluster, OrigDstNetnsCluster, OrigDstTLSNetnsCluster, OrigDstTLSH1Cluster, OrigDstTLSNetnsH1Cluster} {
		ka := bootstrapCluster(t, b, name).GetUpstreamConnectionOptions().GetTcpKeepalive()
		if ka.GetKeepaliveTime().GetValue() != 10 || ka.GetKeepaliveInterval().GetValue() != 5 || ka.GetKeepaliveProbes().GetValue() != 2 {
			t.Errorf("%s: tcp_keepalive = %v", name, ka)
		}
	}
}

func protocolOptions(t *testing.T, c *clusterv3.Cluster) *httpv3.HttpProtocolOptions {
	t.Helper()
	o := &httpv3.HttpProtocolOptions{}
	a := c.GetTypedExtensionProtocolOptions()["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"]
	if a == nil || a.UnmarshalTo(o) != nil {
		t.Fatalf("%s: no HttpProtocolOptions", c.GetName())
	}
	return o
}

// gRPC over h2c needs HTTP/2 upstream, or its trailers are dropped; HTTP/1 requests stay HTTP/1.
func TestThePlainClustersKeepTheDownstreamsProtocol(t *testing.T) {
	b := loadBootstrap(t)
	for _, name := range []string{OrigDstCluster, OrigDstNetnsCluster} {
		d := protocolOptions(t, bootstrapCluster(t, b, name)).GetUseDownstreamProtocolConfig()
		if d.GetHttpProtocolOptions() == nil || d.GetHttp2ProtocolOptions() == nil {
			t.Errorf("%s: want use_downstream_protocol_config with HTTP/1 and HTTP/2, got %v", name, d)
		}
	}
}

// An upgrade over h2 needs extended CONNECT, which most servers lack: the h1 clusters offer only HTTP/1.1.
func TestTheH1ClustersAreTheTLSClustersOverHTTP1(t *testing.T) {
	b := loadBootstrap(t)
	for tls, h1 := range map[string]string{OrigDstTLSCluster: OrigDstTLSH1Cluster, OrigDstTLSNetnsCluster: OrigDstTLSNetnsH1Cluster} {
		c := bootstrapCluster(t, b, h1)
		o := protocolOptions(t, c)
		if o.GetExplicitHttpConfig().GetHttpProtocolOptions() == nil || !o.GetUpstreamHttpProtocolOptions().GetAutoSni() || !o.GetUpstreamHttpProtocolOptions().GetAutoSanValidation() {
			t.Errorf("%s: protocol options %v", h1, o)
		}
		ctx := &tlsv3.UpstreamTlsContext{}
		if err := c.GetTransportSocket().GetTypedConfig().UnmarshalTo(ctx); err != nil {
			t.Fatal(err)
		}
		if alpn := ctx.GetCommonTlsContext().GetAlpnProtocols(); !slices.Equal(alpn, []string{"http/1.1"}) {
			t.Errorf("%s: ALPN %v", h1, alpn)
		}
		// Otherwise the TLS cluster: same certificate check, keepalive and namespace settings.
		same, want := proto.Clone(c).(*clusterv3.Cluster), proto.Clone(bootstrapCluster(t, b, tls)).(*clusterv3.Cluster)
		same.Name, same.TypedExtensionProtocolOptions, want.TypedExtensionProtocolOptions = tls, nil, nil
		ctx.CommonTlsContext.AlpnProtocols = []string{"h2", "http/1.1"}
		if err := same.GetTransportSocket().GetTypedConfig().MarshalFrom(ctx); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(same, want) {
			t.Errorf("%s differs from %s in more than the protocol", h1, tls)
		}
	}
}

// Over TLS 1.2 BoringSSL refuses a server key on a curve the client did not offer (BAD_ECC_CERT).
func TestTheTLSClustersOfferP384(t *testing.T) {
	b := loadBootstrap(t)
	for _, name := range []string{OrigDstTLSCluster, OrigDstTLSNetnsCluster, OrigDstTLSH1Cluster, OrigDstTLSNetnsH1Cluster} {
		ctx := &tlsv3.UpstreamTlsContext{}
		if err := bootstrapCluster(t, b, name).GetTransportSocket().GetTypedConfig().UnmarshalTo(ctx); err != nil {
			t.Fatal(err)
		}
		// Envoy's default list, then P-384.
		if curves := ctx.GetCommonTlsContext().GetTlsParams().GetEcdhCurves(); !slices.Equal(curves, []string{"X25519MLKEM768", "X25519", "P-256", "P-384"}) {
			t.Errorf("%s: ecdh_curves %v", name, curves)
		}
	}
}

// runEnvoy runs run-envoy.sh with a fake cgroup and a stand-in Envoy that prints its
// arguments, and returns the heap limit it rendered and Envoy's arguments.
func runEnvoy(t *testing.T, cgroupFile, cgroupValue string, env ...string) (heap uint64, args string, err error) {
	t.Helper()
	dir := t.TempDir()
	cg := filepath.Join(dir, "cgroup")
	if cgroupFile != "" {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(cg, cgroupFile)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cg, cgroupFile), []byte(cgroupValue+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Stands in for Envoy: prints the shim's variables, then its arguments.
	stub, shim := filepath.Join(dir, "envoy"), filepath.Join(dir, "libnetns_shim.so")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\necho \"[${LD_PRELOAD:-}|${NETNS_SHIM_CONNECTOR:-}|${NETNS_SHIM_PREFIX:-}]\" \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shim, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	rendered := filepath.Join(dir, "envoy.yaml")
	cmd := exec.Command("sh", "../../deploy/envoy/run-envoy.sh", "--log-level", "info")
	// The connector and shim checks pass at once unless env sets others.
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "CGROUP_DIR=" + cg, "ENVOY_BIN=" + stub, "ENVOY_NETNS_SHIM=" + shim,
		"ENVOY_BOOTSTRAP=../../deploy/envoy/envoy.yaml", "ENVOY_RENDERED=" + rendered, "NETNS_CONNECTOR_CHECK=true", "NETNS_SHIM_CHECK=true"}, env...)
	out, err := cmd.Output()
	if err != nil {
		return 0, "", err
	}
	for _, m := range loadBootstrapFile(t, rendered).GetOverloadManager().GetResourceMonitors() {
		cfg := &fixedheapv3.FixedHeapConfig{}
		if err := m.GetTypedConfig().UnmarshalTo(cfg); err == nil {
			heap = cfg.GetMaxHeapSizeBytes()
		}
	}
	return heap, strings.TrimSpace(string(out)), nil
}

func TestRunEnvoySetsTheHeapFromTheMemoryLimit(t *testing.T) {
	for _, tt := range []struct {
		name, file, value string
		env               []string
		want              uint64
	}{
		{"cgroup v2", "memory.max", "2147483648", nil, 2147483648 / 100 * 80},
		{"cgroup v1", "memory/memory.limit_in_bytes", "1073741824", nil, 1073741824 / 100 * 80},
		{"another share", "memory.max", "1000000000", []string{"ENVOY_HEAP_PERCENT=50"}, 500000000},
		{"no limit, given", "memory.max", "max", []string{"ENVOY_MAX_HEAP_BYTES=123456789"}, 123456789},
		{"given under the limit", "memory.max", "1000000000", []string{"ENVOY_MAX_HEAP_BYTES=900000000"}, 900000000},
		{"v1 unlimited, given", "memory/memory.limit_in_bytes", "9223372036854771712", []string{"ENVOY_MAX_HEAP_BYTES=5000000"}, 5000000},
	} {
		heap, args, err := runEnvoy(t, tt.file, tt.value, tt.env...)
		if err != nil || heap != tt.want {
			t.Errorf("%s: heap %d, err %v; want %d", tt.name, heap, err, tt.want)
		}
		if !strings.HasPrefix(args, "[||] -c ") || !strings.HasSuffix(args, "--disable-hot-restart --log-level info") {
			t.Errorf("%s: envoy got %q", tt.name, args)
		}
	}
}

func TestRunEnvoyLoadsTheShimOnlyForNetns(t *testing.T) {
	const defaults = "|/run/kubescape-sandbox-connector/connector.sock|/run/kubescape-sandbox/netns] -c "
	for _, tt := range []struct {
		env  []string
		want string
	}{
		{nil, "[||] -c "},
		{[]string{"SANDBOX_GATEWAY_NETNS_UPSTREAM=false", "NETNS_SHIM_CONNECTOR=/x.sock"}, "[|/x.sock|] -c "},
		{[]string{"SANDBOX_GATEWAY_NETNS_UPSTREAM=true"}, "SHIM" + defaults},
		{[]string{"SANDBOX_GATEWAY_NETNS_UPSTREAM=true", "NETNS_SHIM_CONNECTOR=/c/s.sock", "NETNS_SHIM_PREFIX=/p"}, "SHIM|/c/s.sock|/p] -c "},
	} {
		_, args, err := runEnvoy(t, "memory.max", "1000000000", tt.env...)
		if i := strings.Index(args, "libnetns_shim.so"); i > 0 && strings.HasPrefix(args, "[/") {
			args = "SHIM" + args[i+len("libnetns_shim.so"):]
		}
		if err != nil || !strings.HasPrefix(args, tt.want) || !strings.HasSuffix(args, "--disable-hot-restart --log-level info") {
			t.Errorf("%v: got %q, err %v; want it to start %q", tt.env, args, err, tt.want)
		}
	}
	if _, _, err := runEnvoy(t, "memory.max", "1000000000", "SANDBOX_GATEWAY_NETNS_UPSTREAM=yes"); err == nil {
		t.Error("SANDBOX_GATEWAY_NETNS_UPSTREAM=yes was accepted")
	}
	var exit *exec.ExitError
	// Without the shim Envoy would open the virtual paths itself and fail every connection: refuse to start.
	_, _, err := runEnvoy(t, "memory.max", "1000000000", "SANDBOX_GATEWAY_NETNS_UPSTREAM=true", "ENVOY_NETNS_SHIM=/nonexistent.so")
	if !errors.As(err, &exit) || !strings.Contains(string(exit.Stderr), "needs the shim") {
		t.Errorf("missing shim: got %v", err)
	}
	_, _, err = runEnvoy(t, "memory.max", "max", "SANDBOX_GATEWAY_NETNS_UPSTREAM=true")
	if !errors.As(err, &exit) || !strings.Contains(string(exit.Stderr), "no container memory limit") {
		t.Errorf("no limit with netns upstream: got %v", err)
	}
}

// TestRunEnvoyWaitsForTheConnector: with netns upstream, Envoy starts only once the connector check
// passes, asked about the connector's socket; without netns upstream nothing is checked.
func TestRunEnvoyWaitsForTheConnector(t *testing.T) {
	dir := t.TempDir()
	check := filepath.Join(dir, "check")
	// Fails on the first call, passes on the second; records its argument.
	script := "#!/bin/sh\nn=$(cat " + dir + "/n 2>/dev/null || echo 0)\nn=$((n + 1))\necho $n >" + dir + "/n\necho \"$1\" >" + dir + "/arg\n" +
		"[ $n -ge 2 ] || { echo not yet >&2; exit 1; }\n"
	if err := os.WriteFile(check, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	_, _, err := runEnvoy(t, "memory.max", "1000000000", "SANDBOX_GATEWAY_NETNS_UPSTREAM=true", "NETNS_CONNECTOR_CHECK="+check, "ENVOY_BIN=/nonexistent")
	if !errors.As(err, &exit) || !strings.Contains(string(exit.Stderr), "waiting for node-agent's netns connector: not yet") ||
		!regexp.MustCompile(`the netns connector serves \(waited [12]s\)`).Match(exit.Stderr) {
		t.Errorf("got %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "arg")); strings.TrimSpace(string(b)) != "/run/kubescape-sandbox-connector/connector.sock" {
		t.Errorf("checked %q", b)
	}
	_ = os.Remove(filepath.Join(dir, "n"))
	if _, args, err := runEnvoy(t, "memory.max", "1000000000", "NETNS_CONNECTOR_CHECK=/nonexistent"); err != nil || !strings.HasPrefix(args, "[||] -c ") {
		t.Errorf("without netns upstream: %q, %v", args, err)
	}
}

// TestRunEnvoyChecksTheShimLoads: the shim check runs with "-shim" under LD_PRELOAD of the shim, and
// Envoy does not start when it fails (glibc ignores a preload it cannot load).
func TestRunEnvoyChecksTheShimLoads(t *testing.T) {
	dir := t.TempDir()
	check := filepath.Join(dir, "shimcheck")
	script := "#!/bin/sh\ncase \"$LD_PRELOAD\" in */libnetns_shim.so) ;; *) echo \"preload $LD_PRELOAD\" >&2; exit 1;; esac\n[ \"$1\" = -shim ] || exit 1\n"
	if err := os.WriteFile(check, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, args, err := runEnvoy(t, "memory.max", "1000000000", "SANDBOX_GATEWAY_NETNS_UPSTREAM=true", "NETNS_SHIM_CHECK="+check); err != nil || !strings.HasPrefix(args, "[/") {
		t.Errorf("shim check passing: %q, %v", args, err)
	}
	var exit *exec.ExitError
	_, _, err := runEnvoy(t, "memory.max", "1000000000", "SANDBOX_GATEWAY_NETNS_UPSTREAM=true", "NETNS_SHIM_CHECK=false")
	if !errors.As(err, &exit) || !strings.Contains(string(exit.Stderr), "does not load") {
		t.Errorf("shim check failing: got %v", err)
	}
}

func TestRunEnvoyRefusesWithoutALimit(t *testing.T) {
	for _, tt := range []struct {
		name, file, value string
		env               []string
		says              string
	}{
		{"no cgroup file", "", "", nil, "no container memory limit"},
		{"cgroup v2 unlimited", "memory.max", "max", nil, "no container memory limit"},
		{"cgroup v1 unlimited", "memory/memory.limit_in_bytes", "9223372036854771712", nil, "no container memory limit"},
		{"given over the limit", "memory.max", "1000000000", []string{"ENVOY_MAX_HEAP_BYTES=1000000000"}, "not under the memory limit"},
		{"given garbage", "memory.max", "max", []string{"ENVOY_MAX_HEAP_BYTES=1g"}, "bad heap limit"},
		{"share not a number", "memory.max", "1000000000", []string{"ENVOY_HEAP_PERCENT=8o"}, "is not a whole number"},
		{"share of 100", "memory.max", "1000000000", []string{"ENVOY_HEAP_PERCENT=100"}, "not between 1 and 99"},
		{"share of 0", "memory.max", "1000000000", []string{"ENVOY_HEAP_PERCENT=0"}, "not between 1 and 99"},
	} {
		_, _, err := runEnvoy(t, tt.file, tt.value, tt.env...)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || !strings.Contains(string(exit.Stderr), tt.says) {
			t.Errorf("%s: got %v, want a refusal that says %q", tt.name, err, tt.says)
		}
	}
}
