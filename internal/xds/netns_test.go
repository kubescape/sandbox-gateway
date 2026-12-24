package xds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	setfilterstatecommonv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/common/set_filter_state/v3"
	setfilterstatev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/set_filter_state/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// netnsConfigs is every listener shape the node controller builds, with netns upstreams on.
func netnsConfigs() map[string]Config {
	return map[string]Config{
		"stock":        {NetnsUpstream: true},
		"module":       {NetnsUpstream: true, ListenerFilter: ListenerFilterModule, Port: 28443},
		"module+nosni": {NetnsUpstream: true, ListenerFilter: ListenerFilterModule, NoSNI: true},
	}
}

// walkJSON calls visit on every object in m's JSON; parsed, since protojson's spacing varies between builds.
func walkJSON(t *testing.T, m proto.Message, visit func(map[string]any)) {
	t.Helper()
	js, err := protojson.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var tree any
	if err := json.Unmarshal(js, &tree); err != nil {
		t.Fatal(err)
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			visit(v)
			for _, x := range v {
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(tree)
}

// matcherChains is every chain name an action of the matcher names.
func matcherChains(t *testing.T, l *listenerv3.Listener) []string {
	t.Helper()
	var out []string
	walkJSON(t, l.GetFilterChainMatcher(), func(o map[string]any) {
		if o["@type"] == "type.googleapis.com/google.protobuf.StringValue" {
			out = append(out, o["value"].(string))
		}
	})
	slices.Sort(out)
	return slices.Compact(out)
}

func TestEveryChainOpensItsUpstreamInThePodsNamespace(t *testing.T) {
	for name, c := range netnsConfigs() {
		var noSNI = dsts("203.0.113.5:443", "[2001:db8::7]:8443")
		if !c.NoSNI {
			noSNI = nil
		}
		l, err := c.Egress(pods(), noSNI)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := l.ValidateAll(); err != nil {
			t.Fatalf("%s: the listener does not validate: %v", name, err)
		}
		chains := chainNames(l)
		// Every chain the matcher can pick is a chain of the listener, so the loop below sees them all.
		for _, m := range matcherChains(t, l) {
			if !slices.Contains(chains, m) {
				t.Fatalf("%s: the matcher picks %q, which is not among %v", name, m, chains)
			}
		}
		if len(chains) < 3 {
			t.Fatalf("%s: chains = %v", name, chains)
		}
		for _, fc := range l.GetFilterChains() {
			filters := fc.GetFilters()
			if len(filters) < 2 || filters[0].GetName() != "envoy.filters.network.set_filter_state" {
				t.Errorf("%s: chain %s does not set the namespace first: its upstream would leave from the node", name, fc.GetName())
				continue
			}
			cfg := &setfilterstatev3.Config{}
			if err := filters[0].GetTypedConfig().UnmarshalTo(cfg); err != nil {
				t.Fatal(err)
			}
			want := &setfilterstatev3.Config{OnNewConnection: []*setfilterstatecommonv3.FilterStateValue{{
				Key:        &setfilterstatecommonv3.FilterStateValue_ObjectKey{ObjectKey: "envoy.network.upstream_bind_override.network_namespace"},
				FactoryKey: "envoy.hashable_string",
				Value: &setfilterstatecommonv3.FilterStateValue_FormatString{FormatString: mustFormat(
					fmt.Sprintf("/run/kubescape-sandbox/netns/%%DOWNSTREAM_REMOTE_ADDRESS%% %d", c.withDefaults().Port))},
				SharedWithUpstream: setfilterstatecommonv3.FilterStateValue_ONCE,
			}}}
			if !proto.Equal(cfg, want) {
				t.Errorf("%s: chain %s sets %v", name, fc.GetName(), cfg)
			}
			for _, f := range filters[1:] {
				if f.GetName() == filters[0].GetName() {
					t.Errorf("%s: chain %s sets filter state twice", name, fc.GetName())
				}
			}
		}
	}
}

func mustFormat(s string) *corev3.SubstitutionFormatString {
	return &corev3.SubstitutionFormatString{Format: &corev3.SubstitutionFormatString_TextFormatSource{
		TextFormatSource: &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: s}},
	}}
}

func TestNetnsChainsGoOnlyToTheNetnsClusters(t *testing.T) {
	for name, c := range netnsConfigs() {
		var noSNI = dsts("203.0.113.5:443")
		if !c.NoSNI {
			noSNI = nil
		}
		l, err := c.Egress(pods(), noSNI)
		if err != nil {
			t.Fatal(err)
		}
		routes, err := c.Routes(RouteInput{})
		if err != nil {
			t.Fatal(err)
		}
		var used []string
		collect := func(m proto.Message) {
			walkJSON(t, m, func(o map[string]any) {
				if cl, ok := o["cluster"].(string); ok {
					used = append(used, cl)
				}
			})
		}
		collect(l)
		for _, rc := range routes {
			collect(rc)
		}
		slices.Sort(used)
		used = slices.Compact(used)
		want := []string{OrigDstNetnsCluster, OrigDstTLSNetnsCluster, OrigDstTLSNetnsH1Cluster}
		if !slices.Equal(used, want) {
			t.Errorf("%s: chains and routes go to %v, want %v", name, used, want)
		}
	}
}

func TestNetnsOffIsTodaysListener(t *testing.T) {
	for _, filter := range []string{ListenerFilterStock, ListenerFilterModule} {
		today, err := Config{ListenerFilter: filter}.Egress(pods(), nil)
		if err != nil {
			t.Fatal(err)
		}
		off, err := Config{ListenerFilter: filter, NetnsLinkDir: "/elsewhere"}.Egress(pods(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(today, off) {
			t.Errorf("%s: a link dir without -netns-upstream changed the listener", filter)
		}
		if strings.Contains(string(stable(t, off)), "set_filter_state") {
			t.Errorf("%s: set_filter_state with -netns-upstream off", filter)
		}
	}
}

func TestTheHealthListenerStaysInTheNodesNamespace(t *testing.T) {
	l, err := Config{NetnsUpstream: true}.Health(addrs("10.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stable(t, l)), "set_filter_state") {
		t.Fatal("the health listener's upstreams are the gateway's own sockets")
	}
}

func TestNetnsSettingsAreChecked(t *testing.T) {
	for _, c := range []Config{
		{NetnsUpstream: true, TLSCluster: OrigDstTLSCluster},
		{NetnsUpstream: true, PlainCluster: OrigDstCluster},
		{NetnsUpstream: true, NoSNICluster: OrigDstTLSCluster},
		{NetnsUpstream: true, NetnsLinkDir: "run/netns"},
		{NetnsUpstream: true, NetnsLinkDir: "/run/netns/"},
		{NetnsUpstream: true, NetnsLinkDir: "/run/../netns"},
		{NetnsUpstream: true, NetnsLinkDir: "/run/%START_TIME%"},
		{NetnsUpstream: true, NetnsLinkDir: "/"},
		{TLSCluster: OrigDstTLSNetnsCluster},
		{TLSCluster: OrigDstNetnsCluster},
		{PlainCluster: OrigDstNetnsCluster},
		{NoSNICluster: OrigDstTLSNetnsCluster},
		{ExtProcCluster: OrigDstNetnsCluster},
	} {
		if _, err := c.Egress(nil, nil); err == nil {
			t.Errorf("%+v: accepted", c)
		}
	}
	// A test stack's mock cluster is allowed: it is not the node's original destination.
	if _, err := (Config{NetnsUpstream: true, TLSCluster: "mock"}).Egress(nil, nil); err != nil {
		t.Fatal(err)
	}
	// With netns upstream off, Routes and Health refuse a netns cluster too.
	off := Config{TLSCluster: OrigDstTLSNetnsCluster}
	if _, err := off.Routes(RouteInput{}); err == nil {
		t.Error("Routes accepted orig_dst_tls_netns with netns upstream off")
	}
	if _, err := off.Health(nil); err == nil {
		t.Error("Health accepted orig_dst_tls_netns with netns upstream off")
	}
}

func TestEgressNetnsGolden(t *testing.T) {
	const path = "testdata/egress-netns.golden.json"
	l, err := Config{NetnsUpstream: true, ListenerFilter: ListenerFilterModule}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := stable(t, l)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("listener differs from %s; run go test ./internal/xds -update and review the diff", path)
	}
}
