package xds

import (
	"os"
	"slices"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"sigs.k8s.io/yaml"

	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/resource_monitors/fixed_heap/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
)

func loadBootstrap(t *testing.T) *bootstrapv3.Bootstrap {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/envoy/envoy.yaml")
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
	c := Config{}.withDefaults()
	for _, want := range []string{c.ExtProcCluster, c.TLSCluster, c.PlainCluster, c.ProcessorHealthCluster, c.NodeControllerCluster, "xds"} {
		if !have[want] {
			t.Errorf("the bootstrap has no cluster %q", want)
		}
	}
}
