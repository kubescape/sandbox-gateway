package xds

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/kubescape/sandbox-gateway/pkg/capture"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// modelRule is a policy rule that reads the model from the body.
func modelRule(hosts ...string) v1alpha1.HTTPSection {
	return v1alpha1.HTTPSection{Rules: []v1alpha1.HTTPRule{{
		Name: "m", Action: v1alpha1.ActionDeny,
		Target: v1alpha1.HTTPTarget{Host: hosts, LLM: &v1alpha1.HTTPLLMTarget{Model: []string{"gpt-*"}}},
	}}}
}

func cfg(def capture.Level, rules ...capture.Rule) *capture.Config {
	return &capture.Config{DefaultLevel: def, Rules: rules}
}

// routeCases is the matrix the golden file holds.
var routeCases = []struct {
	name string
	in   RouteInput
}{
	{"capture-config-unknown", RouteInput{}},
	{"empty-config", RouteInput{Capture: cfg("")}},
	{"default-full", RouteInput{Capture: cfg(capture.LevelFull)}},
	{"rules-mixed", RouteInput{Capture: cfg(capture.LevelHeaders,
		capture.Rule{HostPrefix: "api.", Level: capture.LevelFull},
		capture.Rule{Host: "api.example.com", Level: capture.LevelHeaders},
		capture.Rule{Protocol: "https", HostSuffix: ".openai.com", PathContains: "/v1/", Level: capture.LevelFull},
	)}},
	{"rule-matching-everything", RouteInput{Capture: cfg(capture.LevelFull,
		capture.Rule{Host: "a.example.com", Level: capture.LevelFull},
		capture.Rule{Level: capture.LevelNone},
		capture.Rule{Host: "b.example.com", Level: capture.LevelFull},
	)}},
	{"policy-model-rule-with-hosts", RouteInput{Capture: cfg(capture.LevelNone), Sections: []v1alpha1.HTTPSection{modelRule("api.openai.com", "*.openai.azure.com")}}},
	{"policy-model-rule-without-host", RouteInput{Capture: cfg(capture.LevelNone), Sections: []v1alpha1.HTTPSection{modelRule()}}},
	{"policy-mcp-method-rule", RouteInput{Capture: cfg(capture.LevelNone), Sections: []v1alpha1.HTTPSection{mcpMethodRule(nil, "mcp.example.com")}}},
	{"policy-mcp-confinement", RouteInput{Capture: cfg(capture.LevelHeaders), Sections: []v1alpha1.HTTPSection{{
		Default: v1alpha1.HTTPDefault{LLM: "allow", MCP: "deny", Other: "allow"},
		Rules: []v1alpha1.HTTPRule{{Name: "c", Action: v1alpha1.ActionDeny, Target: v1alpha1.HTTPTarget{DestClass: []string{"mcp"}},
			Except: []v1alpha1.HTTPException{{Target: &v1alpha1.HTTPTarget{MCP: &v1alpha1.HTTPMCPTarget{Server: []string{"mcp.example.com"}}}}}}},
	}}}},
}

// mcpMethodRule is a policy rule that reads the JSON-RPC method from the body.
func mcpMethodRule(hosts []string, servers ...string) v1alpha1.HTTPSection {
	return v1alpha1.HTTPSection{Rules: []v1alpha1.HTTPRule{{
		Name: "mcp", Action: v1alpha1.ActionAllow,
		Target: v1alpha1.HTTPTarget{Host: hosts, MCP: &v1alpha1.HTTPMCPTarget{Server: servers, Method: []string{"tools/list"}}},
	}}}
}

func TestRoutesGolden(t *testing.T) {
	got := map[string]json.RawMessage{}
	for _, c := range routeCases {
		rcs, err := Config{ListenerFilter: ListenerFilterModule, NoSNI: true}.Routes(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(rcs) != 3 || rcs[0].GetName() != "egress_tls" || rcs[1].GetName() != "egress_http" || rcs[2].GetName() != "egress_nosni" {
			t.Fatalf("%s: route configurations %v", c.name, rcs)
		}
		// The no-SNI chains route as the TLS chain does; only the name and cluster may differ.
		nosniRC := proto.Clone(rcs[2]).(*routev3.RouteConfiguration)
		nosniRC.Name = rcs[0].GetName()
		if !proto.Equal(nosniRC, rcs[0]) {
			t.Fatalf("%s: egress_nosni routes differ from egress_tls's", c.name)
		}
		raw, err := protojson.Marshal(rcs[0])
		if err != nil {
			t.Fatal(err)
		}
		got[c.name] = raw
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		t.Fatal(err)
	}
	buf.WriteByte('\n')
	const path = "testdata/routes.golden.json"
	if *update {
		if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("routes differ from %s; run go test ./internal/xds -update and review the diff", path)
	}
}

func TestEachChainRoutesToItsOriginalDestination(t *testing.T) {
	rcs, err := Config{}.Routes(RouteInput{Capture: cfg(capture.LevelNone, capture.Rule{Host: "a.example.com", Level: capture.LevelFull})})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"orig_dst_tls", "orig_dst"} {
		rc := rcs[i]
		upgrades := map[string]string{"orig_dst_tls": "orig_dst_tls_h1", "orig_dst": "orig_dst"}[want]
		if !slices.Equal(rc.GetResponseHeadersToRemove(), []string{"alt-svc"}) || !slices.Equal(rc.GetRequestHeadersToRemove(), []string{"x-envoy-external-address"}) {
			t.Errorf("%s: headers removed %v %v", rc.GetName(), rc.GetResponseHeadersToRemove(), rc.GetRequestHeadersToRemove())
		}
		vhs := rc.GetVirtualHosts()
		if len(vhs) != 1 || !slices.Equal(vhs[0].GetDomains(), []string{"*"}) {
			t.Fatalf("%s: one virtual host for every domain, got %v", rc.GetName(), vhs)
		}
		for _, r := range vhs[0].GetRoutes() {
			w := want
			if slices.ContainsFunc(r.GetMatch().GetHeaders(), func(h *routev3.HeaderMatcher) bool { return h.GetName() == "upgrade" }) {
				w = upgrades
			}
			if got := r.GetRoute().GetCluster(); got != w {
				t.Errorf("%s: route %v to %s, want %s", rc.GetName(), r.GetMatch(), got, w)
			}
		}
	}
}

// An upgrade (WebSocket) on the TLS chain goes to the HTTP/1.1 cluster, streamed (through the observer) exactly as the same request without it.
func TestUpgradeRequestsGoOverHTTP1(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	upgrade := map[string]string{"upgrade": "websocket"}
	for i := range 200 {
		c := randomConfig(r)
		rcs, err := Config{}.Routes(RouteInput{Capture: &c})
		if err != nil {
			t.Fatal(err)
		}
		tls, plain := rcs[0].GetVirtualHosts()[0].GetRoutes(), rcs[1].GetVirtualHosts()[0].GetRoutes()
		for _, h := range reqHosts {
			for _, p := range paths {
				req := request{"https", h, p}
				wantStreamed, j := pickRoute(t, tls, req)
				got, k := pickRouteWith(t, tls, req, upgrade)
				// A streamed upgrade must reach the observer: the main filter would hold the last frame back.
				if got && perRouteOf(t, tls[k], ObserverFilter) == nil {
					t.Fatalf("config %d %+v: streamed upgrade on route %d without the observer", i, req, k)
				}
				if got != wantStreamed || tls[k].GetRoute().GetCluster() != OrigDstTLSH1Cluster || tls[j].GetRoute().GetCluster() != OrigDstTLSCluster {
					t.Fatalf("config %d %+v, %+v: upgrade route %d (%s, streamed %v), plain route %d (%s, streamed %v)",
						i, c, req, k, tls[k].GetRoute().GetCluster(), got, j, tls[j].GetRoute().GetCluster(), wantStreamed)
				}
				// The plain HTTP chain keeps its cluster, which follows the downstream's protocol.
				wantStreamed, _ = pickRoute(t, plain, request{"http", h, p})
				if got, k := pickRouteWith(t, plain, request{"http", h, p}, upgrade); got != wantStreamed || plain[k].GetRoute().GetCluster() != OrigDstCluster ||
					(got && perRouteOf(t, plain[k], ObserverFilter) == nil) {
					t.Fatalf("plain chain: upgrade to %s, streamed %v, want %v", plain[k].GetRoute().GetCluster(), got, wantStreamed)
				}
			}
		}
	}
	// A TLS cluster a test stack names has no HTTP/1.1 twin, so its upgrades stay on it.
	rcs, err := Config{TLSCluster: "mock_tls"}.Routes(RouteInput{})
	if err != nil {
		t.Fatal(err)
	}
	if routes := rcs[0].GetVirtualHosts()[0].GetRoutes(); len(routes) != 2 || routes[0].GetRoute().GetCluster() != "mock_tls" || routes[1].GetRoute().GetCluster() != "mock_tls" {
		t.Fatalf("mock_tls: routes %v", routes)
	}
}

// streamed tells a streamed route from a headers-only one; neither or both fails. An upgrade route streams through the observer only.
func streamed(t *testing.T, r *routev3.Route) bool {
	t.Helper()
	identity := false
	for _, h := range r.GetRequestHeadersToAdd() {
		identity = identity || (h.GetHeader().GetKey() == "accept-encoding" && h.GetHeader().GetValue() == "identity")
	}
	main := perRouteOf(t, r, "envoy.filters.http.ext_proc")
	m := main.GetOverrides().GetProcessingMode()
	headersOnly := main != nil && m.GetRequestBodyMode() == extprocv3.ProcessingMode_NONE && m.GetResponseBodyMode() == extprocv3.ProcessingMode_NONE &&
		m.GetRequestHeaderMode() == extprocv3.ProcessingMode_SEND && m.GetResponseHeaderMode() == extprocv3.ProcessingMode_SEND &&
		m.GetResponseTrailerMode() == extprocv3.ProcessingMode_SEND // else Envoy ends the stream, and its slot, at the response headers
	marked := slices.ContainsFunc(main.GetOverrides().GetGrpcInitialMetadata(), func(h *corev3.HeaderValue) bool { return h.GetKey() == ObservedHeader })
	observer := perRouteOf(t, r, ObserverFilter)
	upgrade := slices.ContainsFunc(r.GetMatch().GetHeaders(), func(h *routev3.HeaderMatcher) bool { return h.GetName() == "upgrade" && h.GetPresentMatch() })
	if observer != nil {
		// The observer runs only on an upgrade route whose main filter sends headers only and tells the processor so.
		if !upgrade || !identity || !headersOnly || !marked || observer.GetOverrides() == nil || observer.GetOverrides().GetProcessingMode() != nil {
			t.Fatalf("route %v: observer %v, upgrade %v, identity %v, headers-only %v, marked %v", r.GetMatch(), observer, upgrade, identity, headersOnly, marked)
		}
		return true
	}
	if identity == headersOnly || marked {
		t.Fatalf("route %v: identity %v, headers-only %v, marked %v; want exactly one of the first two", r.GetMatch(), identity, headersOnly, marked)
	}
	if upgrade && identity {
		t.Fatalf("route %v: an upgrade streamed through the main filter", r.GetMatch())
	}
	return identity
}

// perRouteOf is a route's ExtProcPerRoute for one filter, or nil.
func perRouteOf(t *testing.T, r *routev3.Route, filter string) *extprocv3.ExtProcPerRoute {
	t.Helper()
	a := r.GetTypedPerFilterConfig()[filter]
	if a == nil {
		return nil
	}
	var per extprocv3.ExtProcPerRoute
	if err := a.UnmarshalTo(&per); err != nil {
		t.Fatal(err)
	}
	return &per
}

func TestIdentityOnlyWhereStreamed(t *testing.T) {
	var modes []bool
	for _, c := range routeCases {
		rcs, err := Config{}.Routes(c.in)
		if err != nil {
			t.Fatal(err)
		}
		for _, rc := range rcs {
			if len(rc.GetRequestHeadersToAdd()) > 0 {
				t.Fatalf("%s: %s adds headers to every route", c.name, rc.GetName())
			}
			for _, r := range rc.GetVirtualHosts()[0].GetRoutes() {
				modes = append(modes, streamed(t, r))
			}
		}
	}
	// Negative control: the matrix has both kinds, so the check above saw each.
	if !slices.Contains(modes, true) || !slices.Contains(modes, false) {
		t.Fatalf("modes seen: %v", modes)
	}
}

// request is what Envoy matches a route on.
type request struct{ scheme, authority, path string }

// pickRoute picks the first matching route as Envoy does; safe_regex is a full RE2 match.
func pickRoute(t *testing.T, routes []*routev3.Route, r request) (bool, int) {
	t.Helper()
	return pickRouteWith(t, routes, r, nil)
}

// pickRouteWith is pickRoute for a request with more headers, :method among them.
func pickRouteWith(t *testing.T, routes []*routev3.Route, r request, more map[string]string) (bool, int) {
	t.Helper()
	for i, rt := range routes {
		if rt.GetMatch().GetPrefix() != "/" {
			t.Fatalf("route %d: match %v", i, rt.GetMatch())
		}
		ok := true
		for _, h := range rt.GetMatch().GetHeaders() {
			value, present := more[h.GetName()]
			if v, ok := map[string]string{":scheme": r.scheme, ":authority": r.authority, ":path": r.path}[h.GetName()]; ok {
				value, present = v, true
			}
			sm := h.GetStringMatch()
			switch {
			case h.GetPresentMatch():
				ok = ok && present != h.GetInvertMatch()
			case sm.GetSafeRegex() != nil:
				ok = ok && regexp.MustCompile(`^(?:`+sm.GetSafeRegex().GetRegex()+`)$`).MatchString(value)
			case sm.GetExact() != "":
				ok = ok && (value == sm.GetExact() || (sm.GetIgnoreCase() && strings.EqualFold(value, sm.GetExact())))
			case sm.GetContains() != "":
				ok = ok && strings.Contains(value, sm.GetContains())
			default:
				t.Fatalf("matcher %v is not simulated", h)
			}
		}
		if ok {
			return streamed(t, rt), i
		}
	}
	t.Fatalf("no route matches %+v", r)
	return false, -1
}

var (
	ruleHosts = []string{"", "example.com", "api.example.com", "API.Example.com", "api.", "api", "com", ".com", "example.com.", "openai.com", "fd00:", "::1", "a.b", "::ffff:10.0.0.1", "[::ffff:10.0.0.1]"}
	reqHosts  = []string{"example.com", "api.example.com", "API.EXAMPLE.COM", "x.api.example.com", "apiexample.com", "api.", "api..", "api",
		"example.com.", "example.com..", "openai.com", "api.openai.com", "10.0.0.1", "[fd00::1]", "[::1]", "::1", "a.b.c", "", "xexample.com"}
	ports = []string{"", ":443", ":8080", ":"}
	paths = []string{"/", "/v1/messages", "/V1/messages", "/x?q=/v1/", "/api"}
)

func randomConfig(r *rand.Rand) capture.Config {
	levels := []capture.Level{"", capture.LevelNone, capture.LevelHeaders, capture.LevelFull}
	pickOne := func(s []string) string { return s[r.IntN(len(s))] }
	c := capture.Config{DefaultLevel: levels[r.IntN(len(levels))]}
	for range r.IntN(6) {
		rule := capture.Rule{Level: levels[1+r.IntN(3)]}
		if r.IntN(4) == 0 {
			rule.Protocol = pickOne([]string{"http", "https", "HTTPS"})
		}
		if r.IntN(2) == 0 {
			rule.Host = pickOne(ruleHosts)
		}
		if r.IntN(3) == 0 {
			rule.HostPrefix = pickOne(ruleHosts)
		}
		if r.IntN(3) == 0 {
			rule.HostSuffix = pickOne(ruleHosts)
		}
		if r.IntN(4) == 0 {
			rule.PathContains = pickOne([]string{"/v1/", "messages", "/"})
		}
		c.Rules = append(c.Rules, rule)
	}
	return c
}

// mismatches lists requests streamed unlike the capture level says; IPv6 literals always stream.
func mismatches(t *testing.T, c capture.Config, routes []*routev3.Route) []string {
	t.Helper()
	p := capture.NewPolicy(c, nil)
	var out []string
	for _, scheme := range []string{"http", "https"} {
		for _, h := range reqHosts {
			for _, port := range ports {
				if h == "" && port != "" {
					continue
				}
				for _, path := range paths {
					req := request{scheme, h + port, path}
					got, i := pickRoute(t, routes, req)
					want := p.Level(scheme, req.authority, path) == capture.LevelFull || strings.ContainsAny(req.authority, "[]") || strings.Count(req.authority, ":") > 1
					if got != want {
						out = append(out, fmt.Sprintf("%+v: route %d streams %v, capture level %s", req, i, got, p.Level(scheme, req.authority, path)))
					}
				}
			}
		}
	}
	return out
}

func tlsRoutes(t *testing.T, in RouteInput) []*routev3.Route {
	t.Helper()
	rcs, err := Config{}.Routes(in)
	if err != nil {
		t.Fatal(err)
	}
	return rcs[0].GetVirtualHosts()[0].GetRoutes()
}

func TestRoutesKeepTheCaptureConfigsFirstMatch(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 400 {
		c := randomConfig(r)
		if bad := mismatches(t, c, tlsRoutes(t, RouteInput{Capture: &c})); len(bad) > 0 {
			t.Fatalf("config %d %+v: %d mismatches, first: %s", i, c, len(bad), bad[0])
		}
	}
}

// envoyPrecedence orders rules as domain precedence would: exact, suffix, prefix, rest.
func envoyPrecedence(c capture.Config) capture.Config {
	rank := func(r capture.Rule) int {
		switch {
		case r.Host != "":
			return 0
		case r.HostSuffix != "":
			return 1
		case r.HostPrefix != "":
			return 2
		}
		return 3
	}
	c.Rules = slices.Clone(c.Rules)
	slices.SortStableFunc(c.Rules, func(a, b capture.Rule) int { return rank(a) - rank(b) })
	return c
}

// capture.NewPolicy reads an IPv4-mapped rule host as its IPv4 host; the routes must stream it the same way.
func TestAMappedRuleHostStreamsItsIPv4Host(t *testing.T) {
	for _, host := range []string{"::ffff:10.0.0.1", "[::ffff:10.0.0.1]"} {
		c := capture.Config{DefaultLevel: capture.LevelHeaders, Rules: []capture.Rule{{Host: host, Level: capture.LevelFull}}}
		routes := tlsRoutes(t, RouteInput{Capture: &c})
		for _, authority := range []string{"10.0.0.1", "10.0.0.1:8080"} {
			if got, _ := pickRoute(t, routes, request{"http", authority, "/v1/messages"}); !got {
				t.Errorf("rule %s: %s is headers-only, but capture records it in full", host, authority)
			}
		}
		if got, _ := pickRoute(t, routes, request{"http", "10.0.0.2", "/v1/messages"}); got {
			t.Errorf("rule %s: 10.0.0.2 streams", host)
		}
		if bad := mismatches(t, c, routes); len(bad) > 0 {
			t.Errorf("rule %s: %d mismatches, first: %s", host, len(bad), bad[0])
		}
	}
}

func TestFirstMatchWhereEnvoysPrecedenceWouldDiffer(t *testing.T) {
	// Capture: api.* is full, api.example.com only headers, since the prefix rule comes first.
	c := capture.Config{DefaultLevel: capture.LevelNone, Rules: []capture.Rule{
		{HostPrefix: "api.", Level: capture.LevelFull},
		{Host: "api.example.com", Level: capture.LevelHeaders},
	}}
	routes := tlsRoutes(t, RouteInput{Capture: &c})
	if got, _ := pickRoute(t, routes, request{"https", "api.example.com", "/v1/messages"}); !got {
		t.Fatal("api.example.com must stream: the prefix rule comes first")
	}
	if bad := mismatches(t, c, routes); len(bad) > 0 {
		t.Fatalf("%d mismatches, first: %s", len(bad), bad[0])
	}
	// Negative control: under domain precedence the exact name wins and the body is lost.
	precedence := envoyPrecedence(c)
	reordered := tlsRoutes(t, RouteInput{Capture: &precedence})
	if got, _ := pickRoute(t, reordered, request{"https", "api.example.com", "/v1/messages"}); got {
		t.Fatal("the control did not reorder the routes")
	}
	if len(mismatches(t, c, reordered)) == 0 {
		t.Fatal("the check cannot see a reordering")
	}
}

func TestPoliciesThatReadTheBodyStreamTheirHosts(t *testing.T) {
	headersOnly := cfg(capture.LevelHeaders)
	openai := request{"https", "api.openai.com", "/v1/chat/completions"}
	other := request{"https", "example.org", "/"}
	for _, c := range []struct {
		name          string
		sections      []v1alpha1.HTTPSection
		openai, other bool
	}{
		{"model rule on a host", []v1alpha1.HTTPSection{modelRule("api.openai.com")}, true, false},
		{"model rule on a pattern", []v1alpha1.HTTPSection{modelRule("*.openai.com")}, true, false},
		{"model rule without a host streams every route", []v1alpha1.HTTPSection{modelRule()}, true, true},
		{"account rule", []v1alpha1.HTTPSection{{Rules: []v1alpha1.HTTPRule{{Name: "a", Action: v1alpha1.ActionAllow,
			Target: v1alpha1.HTTPTarget{Host: []string{"api.openai.com"}, LLM: &v1alpha1.HTTPLLMTarget{Account: []string{"1"}}}}}}}, true, false},
		{"model in an exception", []v1alpha1.HTTPSection{{Rules: []v1alpha1.HTTPRule{{Name: "e", Action: v1alpha1.ActionDeny,
			Target: v1alpha1.HTTPTarget{Host: []string{"api.openai.com"}},
			Except: []v1alpha1.HTTPException{{Target: &v1alpha1.HTTPTarget{LLM: &v1alpha1.HTTPLLMTarget{Model: []string{"gpt-5"}}}}}}}}}, true, false},
		// Negative controls: rules decided from the host alone read no body.
		{"provider rule", []v1alpha1.HTTPSection{{Rules: []v1alpha1.HTTPRule{{Name: "p", Action: v1alpha1.ActionDeny,
			Target: v1alpha1.HTTPTarget{LLM: &v1alpha1.HTTPLLMTarget{Provider: []string{"openai"}}}}}}}, false, false},
		{"host rule", []v1alpha1.HTTPSection{{Rules: []v1alpha1.HTTPRule{{Name: "h", Action: v1alpha1.ActionDeny,
			Target: v1alpha1.HTTPTarget{Host: []string{"api.openai.com"}}}}}}, false, false},
	} {
		routes := tlsRoutes(t, RouteInput{Capture: headersOnly, Sections: c.sections})
		if got, _ := pickRoute(t, routes, openai); got != c.openai {
			t.Errorf("%s: api.openai.com streams %v, want %v", c.name, got, c.openai)
		}
		if got, _ := pickRoute(t, routes, other); got != c.other {
			t.Errorf("%s: example.org streams %v, want %v", c.name, got, c.other)
		}
	}
}

// Every host the evaluator matches a policy entry against must stream.
func TestPolicyHostsCoverWhatTheEvaluatorMatches(t *testing.T) {
	entries := []string{"api.openai.com", "API.OpenAI.com.", "*.openai.com", "bedrock-runtime.*.amazonaws.com", "*-aiplatform.googleapis.com",
		"*.a.b", "x*y.example.com", "*", "*.com", "example.com:443"}
	hosts := []string{"api.openai.com", "API.OPENAI.COM", "api.openai.com.", "api.openai.com..", "x.api.openai.com", "openai.com", ".openai.com",
		"bedrock-runtime.us-east-1.amazonaws.com", "bedrock-runtime..amazonaws.com", "us-aiplatform.googleapis.com", "-aiplatform.googleapis.com",
		"q.a.b", "xy.example.com", "xay.example.com", "example.com", "a.b"}
	ev := evaluator.New(nil)
	covered, matched := 0, 0
	for _, e := range entries {
		routes := tlsRoutes(t, RouteInput{Capture: cfg(capture.LevelNone), Sections: []v1alpha1.HTTPSection{modelRule(e)}})
		for _, h := range hosts {
			for _, port := range ports {
				v := ev.Evaluate(context.Background(), plugin.Request{Host: h + port, Sections: []plugin.PolicySection{{
					Mode: "enforce",
					HTTP: v1alpha1.HTTPSection{Default: v1alpha1.HTTPDefault{LLM: "allow", MCP: "allow", Other: "allow"},
						Rules: []v1alpha1.HTTPRule{{Name: "h", Action: v1alpha1.ActionDeny, Target: v1alpha1.HTTPTarget{Host: []string{e}}}}},
				}}})
				got, _ := pickRoute(t, routes, request{"https", h + port, "/"})
				if v.Action == plugin.ActionDeny {
					matched++
					if !got {
						t.Errorf("entry %q: the evaluator matches %q, which does not stream", e, h+port)
					}
				}
				if got {
					covered++
				}
			}
		}
	}
	// Negative control: the routes do not simply stream everything.
	if matched == 0 || covered >= len(entries)*len(hosts)*len(ports) {
		t.Fatalf("matched %d, streamed %d", matched, covered)
	}
}

// A policy host the routes cannot express streams everything rather than nothing.
func TestAnUntranslatablePolicyHostStreamsEverything(t *testing.T) {
	other := request{"https", "example.org", "/"}
	for _, h := range []string{strings.Repeat("*", 240) + "api.openai.com", "*", "[::1]"} {
		if got, _ := pickRoute(t, tlsRoutes(t, RouteInput{Capture: cfg(capture.LevelNone), Sections: []v1alpha1.HTTPSection{modelRule(h)}}), other); !got {
			t.Errorf("entry %q: example.org does not stream", h)
		}
	}
	// Negative control: a translatable entry streams its host only.
	if got, _ := pickRoute(t, tlsRoutes(t, RouteInput{Capture: cfg(capture.LevelNone), Sections: []v1alpha1.HTTPSection{modelRule("api.openai.com")}}), other); got {
		t.Error("api.openai.com streams example.org")
	}
}

func TestStreamAllStreamsEveryRoute(t *testing.T) {
	routes := tlsRoutes(t, RouteInput{Capture: cfg(capture.LevelNone), StreamAll: true})
	if len(routes) != 2 || !streamed(t, routes[0]) || !streamed(t, routes[1]) {
		t.Fatalf("routes = %v", routes)
	}
	// Negative control: without it, capture level none streams no ordinary host.
	if got, _ := pickRoute(t, tlsRoutes(t, RouteInput{Capture: cfg(capture.LevelNone)}), request{"https", "example.org", "/"}); got {
		t.Fatal("example.org streams at level none")
	}
}

// A wildcard pattern is written once with up to two trailing dots, so a long one still fits.
func TestALongWildcardPolicyHostFits(t *testing.T) {
	entry := strings.Repeat("x*", 120) + ".example.com" // 252 characters
	p, ok := policyHost(entry)
	if !ok {
		t.Fatalf("%q does not fit", entry)
	}
	re := regexp.MustCompile(`^(?:` + authorityRegex(p) + `)$`)
	for host, want := range map[string]bool{"xayx.example.com": false, strings.Repeat("x", 120) + ".example.com": true,
		strings.Repeat("x", 120) + ".example.com.": true, strings.Repeat("x", 120) + ".example.com..:443": true, strings.Repeat("x", 120) + ".example.com...": false} {
		if got := re.MatchString(host); got != want {
			t.Errorf("%s: match %v, want %v", host, got, want)
		}
	}
	// Negative control: the pattern written twice, once per trailing-dot form, does not fit.
	if fits(authorityRegex(hostPattern{nodot: p.twoDots, dot: p.twoDots + `\.`})) {
		t.Fatal("the duplicated form fits too; the test shows nothing")
	}
}

func TestHostsThatDoNotFitAreNeverRendered(t *testing.T) {
	long := strings.Repeat("a", maxHost-len(".com")) + ".com"
	if _, ok, err := ruleMatchers(capture.Rule{Host: long}); !ok || err != nil {
		t.Fatalf("a 253-character host is a valid name: %v %v", ok, err)
	}
	stars := strings.Repeat("x*", 125) + "." + long // over the DNS limit
	for _, r := range []capture.Rule{{Host: "a" + long}, {HostSuffix: "a" + long}} {
		if _, _, err := ruleMatchers(r); !errors.Is(err, errTooBig) {
			t.Fatalf("%+v: err %v, want errTooBig", r, err)
		}
	}
	if _, ok := policyHost(stars); ok {
		t.Fatal("a pattern over the DNS limit was rendered")
	}
	other := request{"https", "example.org", "/"}
	// A full rule that cannot be expressed streams everything; a headers rule is left out.
	if got, _ := pickRoute(t, tlsRoutes(t, RouteInput{Capture: cfg(capture.LevelNone, capture.Rule{Host: "a" + long, Level: capture.LevelFull})}), other); !got {
		t.Fatal("an unexpressible full rule does not stream everything")
	}
	if got, _ := pickRoute(t, tlsRoutes(t, RouteInput{Capture: cfg(capture.LevelFull, capture.Rule{Host: "a" + long, Level: capture.LevelHeaders})}), other); !got {
		t.Fatal("an unexpressible headers rule changed the default")
	}
	if got, _ := pickRoute(t, tlsRoutes(t, RouteInput{Capture: cfg(capture.LevelNone), Sections: []v1alpha1.HTTPSection{modelRule(stars)}}), other); !got {
		t.Fatal("an unexpressible policy pattern does not stream everything")
	}
	// Negative control: every regex in the golden matrix fits.
	for _, c := range routeCases {
		for _, r := range tlsRoutes(t, c.in) {
			for _, h := range r.GetMatch().GetHeaders() {
				if re := h.GetStringMatch().GetSafeRegex().GetRegex(); re != "" && !fits(re) {
					t.Fatalf("%s: %s does not fit", c.name, re)
				}
			}
		}
	}
	if fits(authorityRegex(hostPattern{nodot: strings.Repeat(`[^:.]*a`, 400)})) {
		t.Fatal("fits accepts a 400-wildcard regex")
	}
}

// MCP-shaped requests stream on any host, whatever the capture level.
func TestMCPRequestsAlwaysStream(t *testing.T) {
	sse := "application/json, text/event-stream"
	for _, level := range []capture.Level{capture.LevelNone, capture.LevelHeaders} {
		routes := tlsRoutes(t, RouteInput{Capture: cfg(level)})
		for _, c := range []struct {
			name    string
			headers map[string]string
			want    bool
		}{
			{"protocol version header", map[string]string{":method": "GET", "mcp-protocol-version": "2025-06-18"}, true},
			{"session header", map[string]string{":method": "DELETE", "mcp-session-id": "s-1"}, true},
			{"method header", map[string]string{":method": "POST", "accept": "application/json", "mcp-method": "tools/call"}, true},
			{"POST accepting an event stream", map[string]string{":method": "POST", "accept": sse}, true},
			{"accept in any case", map[string]string{":method": "POST", "accept": "Application/JSON, Text/Event-Stream"}, true},
			// Negative controls: a POST that accepts only JSON, and a GET that accepts an event stream, are not the MCP shape.
			{"POST accepting JSON", map[string]string{":method": "POST", "accept": "application/json"}, false},
			{"GET accepting an event stream", map[string]string{":method": "GET", "accept": sse}, false},
			{"no headers", nil, false},
		} {
			if got, _ := pickRouteWith(t, routes, request{"https", "mcp.unlisted.example.com", "/mcp"}, c.headers); got != c.want {
				t.Errorf("level %s, %s: streams %v, want %v", level, c.name, got, c.want)
			}
		}
	}
}

// A rule that reads the MCP method or names a server streams its hosts and servers; a method rule with neither streams every route.
func TestMCPMethodRulesStreamTheirHosts(t *testing.T) {
	server := request{"https", "mcp.example.com", "/mcp"}
	other := request{"https", "example.org", "/"}
	confine := v1alpha1.HTTPSection{Rules: []v1alpha1.HTTPRule{{Name: "c", Action: v1alpha1.ActionDeny,
		Target: v1alpha1.HTTPTarget{DestClass: []string{"mcp"}},
		Except: []v1alpha1.HTTPException{{Target: &v1alpha1.HTTPTarget{MCP: &v1alpha1.HTTPMCPTarget{Server: []string{"mcp.example.com"}}}}}}}}
	for _, c := range []struct {
		name          string
		section       v1alpha1.HTTPSection
		server, other bool
	}{
		{"method on a server", mcpMethodRule(nil, "mcp.example.com"), true, false},
		{"method on a server pattern", mcpMethodRule(nil, "*.example.com"), true, false},
		{"method on a host", mcpMethodRule([]string{"mcp.example.com"}), true, false},
		{"method with neither streams every route", mcpMethodRule(nil), true, true},
		// The compiled confinement names servers only: they stream, so a request without the MCP headers is MCP by its body.
		{"servers only", confine, true, false},
	} {
		routes := tlsRoutes(t, RouteInput{Capture: cfg(capture.LevelHeaders), Sections: []v1alpha1.HTTPSection{c.section}})
		if got, _ := pickRoute(t, routes, server); got != c.server {
			t.Errorf("%s: mcp.example.com streams %v, want %v", c.name, got, c.server)
		}
		if got, _ := pickRoute(t, routes, other); got != c.other {
			t.Errorf("%s: example.org streams %v, want %v", c.name, got, c.other)
		}
	}
}

// Under MCP confinement a POST whose body may be JSON streams on any host, so JSON-RPC without the MCP headers is still MCP.
func TestMCPConfinementStreamsJSONPosts(t *testing.T) {
	host := request{"https", "api.unlisted.example.com", "/rpc"}
	section := func(def v1alpha1.HTTPDefaultAction, rules ...v1alpha1.HTTPRule) []v1alpha1.HTTPSection {
		return []v1alpha1.HTTPSection{{Default: v1alpha1.HTTPDefault{LLM: "allow", MCP: def, Other: "allow"}, Rules: rules}}
	}
	confine := v1alpha1.HTTPRule{Name: "c", Action: v1alpha1.ActionDeny, Target: v1alpha1.HTTPTarget{DestClass: []string{"mcp"}},
		Except: []v1alpha1.HTTPException{{Target: &v1alpha1.HTTPTarget{MCP: &v1alpha1.HTTPMCPTarget{Server: []string{"mcp.example.com"}}}}}}
	serverAllow := v1alpha1.HTTPRule{Name: "s", Action: v1alpha1.ActionAllow, Target: v1alpha1.HTTPTarget{MCP: &v1alpha1.HTTPMCPTarget{Server: []string{"mcp.example.com"}}}}
	inExcept := v1alpha1.HTTPRule{Name: "e", Action: v1alpha1.ActionDeny, Target: v1alpha1.HTTPTarget{Host: []string{"x.example.com"}},
		Except: []v1alpha1.HTTPException{{Target: &v1alpha1.HTTPTarget{DestClass: []string{"mcp"}}}}}
	hostRule := v1alpha1.HTTPRule{Name: "h", Action: v1alpha1.ActionDeny, Target: v1alpha1.HTTPTarget{Host: []string{"x.example.com"}}}
	requests := []struct {
		name    string
		headers map[string]string
		want    bool // under confinement
	}{
		{"JSON POST", map[string]string{":method": "POST", "content-type": "application/json"}, true},
		{"JSON POST with a charset, any case", map[string]string{":method": "POST", "content-type": "Application/JSON; charset=utf-8"}, true},
		{"+json POST", map[string]string{":method": "POST", "content-type": "application/vnd.api+json"}, true},
		{"POST with no Content-Type", map[string]string{":method": "POST"}, true},
		// Negative controls: another type, and a JSON GET.
		{"text POST", map[string]string{":method": "POST", "content-type": "text/plain"}, false},
		{"JSON GET", map[string]string{":method": "GET", "content-type": "application/json"}, false},
	}
	for _, c := range []struct {
		name     string
		sections []v1alpha1.HTTPSection
		confined bool
	}{
		{"mcp default deny", section("deny"), true},
		{"mcp default audit", section("audit"), true},
		{"destClass mcp rule", section("allow", confine), true},
		{"mcp.server rule", section("allow", serverAllow), true},
		{"mcp.method rule", []v1alpha1.HTTPSection{mcpMethodRule([]string{"mcp.example.com"})}, true},
		{"destClass mcp in an exception", section("allow", inExcept), true},
		// Negative controls: no policy, an mcp default of allow, and rules that never name MCP.
		{"no policy", nil, false},
		{"mcp default allow", section("allow", hostRule), false},
		{"model rule", []v1alpha1.HTTPSection{modelRule("api.openai.com")}, false},
	} {
		routes := tlsRoutes(t, RouteInput{Capture: cfg(capture.LevelHeaders), Sections: c.sections})
		for _, r := range requests {
			if got, _ := pickRouteWith(t, routes, host, r.headers); got != (c.confined && r.want) {
				t.Errorf("%s, %s: streams %v, want %v", c.name, r.name, got, c.confined && r.want)
			}
		}
	}
}
