package xds

import (
	"errors"
	"net"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/kubescape/sandbox-gateway/internal/hostname"
	"github.com/kubescape/sandbox-gateway/pkg/capture"
)

// RouteName is the RDS route configuration a chain's connection manager asks for.
func RouteName(chain string) string { return StatPrefix(chain) }

// RouteInput decides which requests stream their bodies to the processor.
type RouteInput struct {
	Capture   *capture.Config        // nil: not known yet, so every request streams
	Sections  []v1alpha1.HTTPSection // http sections of the policies covering a pod on this node
	StreamAll bool                   // every request streams, for an evaluator that reads any body
}

// route is one planned route: matchers that must all hold, and whether it streams bodies.
type route struct {
	headers  []*routev3.HeaderMatcher
	streamed bool
}

// Routes builds the TLS and HTTP chains' route configurations, and the no-SNI chains' when on; only the cluster differs.
func (c Config) Routes(in RouteInput) ([]*routev3.RouteConfiguration, error) {
	c = c.withDefaults()
	if err := c.checkClusters(); err != nil {
		return nil, err
	}
	plan := plan(in)
	var out []*routev3.RouteConfiguration
	chains := []struct{ chain, cluster string }{{TLSChain, c.TLSCluster}, {HTTPChain, c.PlainCluster}}
	if c.NoSNI {
		// Only then does a listener name it; an unsubscribed route would never count as held on a reconnect.
		chains = append(chains, struct{ chain, cluster string }{NoSNIChain, c.NoSNICluster})
	}
	for _, ch := range chains {
		rc, err := routeConfig(RouteName(ch.chain), ch.cluster, upgradeCluster(ch.cluster), plan)
		if err != nil {
			return nil, err
		}
		out = append(out, rc)
	}
	return out, nil
}

// plan keeps the capture config's first match; stream-only routes go first, since extra streaming is safe.
func plan(in RouteInput) []route {
	if in.Capture == nil || in.StreamAll {
		return []route{{streamed: true}}
	}
	hosts, all := bodyHosts(in.Sections)
	if all {
		return []route{{streamed: true}}
	}
	// IPv6 literals and odd authorities always stream, so the host regexes see only names and IPv4.
	out := []route{{headers: []*routev3.HeaderMatcher{authority(unusualAuthority)}, streamed: true}}
	// MCP-shaped requests always stream, so a deny can answer the call and a method rule can read it.
	out = append(out, mcpRoutes...)
	if mcpConfined(in.Sections) {
		// A JSON-RPC POST without the MCP headers is MCP only by its body.
		out = append(out, jsonPostRoutes...)
	}
	for _, h := range hosts {
		// One route per host keeps each regex under Envoy's program size limit.
		out = append(out, route{headers: []*routev3.HeaderMatcher{authority(authorityRegex(h))}, streamed: true})
	}
	last := route{streamed: in.Capture.DefaultLevel == capture.LevelFull}
	for _, r := range in.Capture.Rules {
		headers, ok, err := ruleMatchers(r)
		if err != nil && r.Level == capture.LevelFull {
			return []route{{streamed: true}} // its hosts cannot be expressed, so stream them all
		}
		if !ok || err != nil {
			continue // matches nothing here, or a non-full rule: falling through only streams more
		}
		if len(headers) == 0 {
			last = route{streamed: r.Level == capture.LevelFull} // later rules and the default are unreachable
			break
		}
		out = append(out, route{headers: headers, streamed: r.Level == capture.LevelFull})
	}
	// A route just before the catch-all with the catch-all's mode changes nothing.
	for len(out) > 0 && out[len(out)-1].streamed == last.streamed {
		out = out[:len(out)-1]
	}
	return append(out, last)
}

// mcpRoutes match the MCP headers, and a POST that accepts an event stream as every MCP client POST does.
var mcpRoutes = []route{
	{headers: []*routev3.HeaderMatcher{present("mcp-protocol-version")}, streamed: true},
	{headers: []*routev3.HeaderMatcher{present("mcp-session-id")}, streamed: true},
	{headers: []*routev3.HeaderMatcher{present("mcp-method")}, streamed: true},
	{headers: []*routev3.HeaderMatcher{exact(":method", "POST"), regex("accept", `(?i).*text/event-stream.*`)}, streamed: true},
}

// jsonPostRoutes match a POST whose Content-Type mentions JSON, or has none, as the processor reads a body as JSON then.
var jsonPostRoutes = []route{
	{headers: []*routev3.HeaderMatcher{exact(":method", "POST"), regex("content-type", `(?i).*json.*`)}, streamed: true},
	{headers: []*routev3.HeaderMatcher{exact(":method", "POST"), absent("content-type")}, streamed: true},
}

// mcpConfined reports a policy that treats MCP apart: a destClass mcp or mcp part in a target or exception, or an mcp default other than allow.
func mcpConfined(sections []v1alpha1.HTTPSection) bool {
	names := func(t *v1alpha1.HTTPTarget) bool {
		return t != nil && (slices.Contains(t.DestClass, destClassMCP) ||
			(t.MCP != nil && len(t.MCP.Server)+len(t.MCP.Method) > 0))
	}
	for _, s := range sections {
		if s.Default.MCP != "" && s.Default.MCP != v1alpha1.HTTPDefaultAllow {
			return true
		}
		for _, r := range s.Rules {
			if names(&r.Target) || slices.ContainsFunc(r.Except, func(e v1alpha1.HTTPException) bool { return names(e.Target) }) {
				return true
			}
		}
	}
	return false
}

// destClassMCP is evaluator.DestClassMCP, kept here so the node controller does not import the evaluator.
const destClassMCP = "mcp"

func absent(name string) *routev3.HeaderMatcher {
	return &routev3.HeaderMatcher{Name: name, HeaderMatchSpecifier: &routev3.HeaderMatcher_PresentMatch{PresentMatch: true}, InvertMatch: true}
}

func present(name string) *routev3.HeaderMatcher {
	return &routev3.HeaderMatcher{Name: name, HeaderMatchSpecifier: &routev3.HeaderMatcher_PresentMatch{PresentMatch: true}}
}

func exact(name, value string) *routev3.HeaderMatcher {
	return &routev3.HeaderMatcher{Name: name, HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
		StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: value}}}}
}

func regex(name, re string) *routev3.HeaderMatcher {
	return &routev3.HeaderMatcher{Name: name, HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
		StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_SafeRegex{
			SafeRegex: &matcherv3.RegexMatcher{Regex: re}}}}}
}

// unusualAuthority has a bracket or two colons: an IPv6 literal, or a host not cut at one colon.
const unusualAuthority = `.*[\[\]].*|[^:]*:[^:]*:.*`

// bodyHosts returns the hosts of rules reading an llm model or account or an mcp method, and every mcp.server; all when one names no host or one not translated.
func bodyHosts(sections []v1alpha1.HTTPSection) (hosts []hostPattern, all bool) {
	readsBody := func(t *v1alpha1.HTTPTarget) bool {
		if t == nil {
			return false
		}
		llm := t.LLM != nil && (len(t.LLM.Model) > 0 || len(t.LLM.Account) > 0)
		return llm || (t.MCP != nil && len(t.MCP.Method) > 0)
	}
	servers := func(t *v1alpha1.HTTPTarget) []string {
		if t == nil || t.MCP == nil {
			return nil
		}
		return t.MCP.Server
	}
	seen := map[hostPattern]bool{}
	add := func(entries []string) bool {
		for _, h := range entries {
			p, ok := policyHost(h)
			if !ok {
				return false
			}
			if !seen[p] {
				seen[p] = true
				hosts = append(hosts, p)
			}
		}
		return true
	}
	for _, s := range sections {
		for _, r := range s.Rules {
			// An mcp.server is MCP only once the processor reads the body of a request without the MCP headers.
			if !add(servers(&r.Target)) {
				return nil, true
			}
			needs := readsBody(&r.Target)
			for _, e := range r.Except {
				needs = needs || readsBody(e.Target)
				if !add(servers(e.Target)) {
					return nil, true
				}
			}
			if !needs {
				continue
			}
			if len(r.Target.Host)+len(servers(&r.Target)) == 0 || !add(r.Target.Host) {
				return nil, true
			}
		}
	}
	return hosts, false
}

// hostPattern matches a normalized host: nodot one not ending in a dot, dot one that does.
type hostPattern struct {
	nodot, dot string
	twoDots    string // matches with up to two trailing dots, as the evaluator matches a pattern
}

// Parts of a host pattern. The host holds no colon: unusualAuthority took those.
const (
	anyChars    = `[^:]*`
	notDotChars = `[^:.]`
)

// authorityRegex matches an :authority (host and optional :port) whose host p matches.
func authorityRegex(p hostPattern) string {
	var alts []string
	if p.nodot != "" {
		alts = append(alts, p.nodot+`\.?`)
	}
	if p.dot != "" {
		alts = append(alts, p.dot+`\.`)
	}
	if p.twoDots != "" {
		alts = append(alts, p.twoDots+`\.{0,2}`)
	}
	return `(?i)(?:` + strings.Join(alts, "|") + `)(?::[^:]*)?`
}

func authority(re string) *routev3.HeaderMatcher { return regex(":authority", re) }

// maxHost is the DNS limit.
const maxHost = 253

// maxProgram bounds a regex's RE2 program size: half the bootstrap's re2.max_program_size.error_level.
const maxProgram = 1024

// errTooBig is a host the routes cannot express within maxProgram.
var errTooBig = errors.New("xds: host too long for a route regex")

// fits estimates the RE2 program size from Go's (measured on Envoy 1.40.2: at most about 1.3 times it).
func fits(re string) bool {
	parsed, err := syntax.Parse(re, syntax.Perl)
	if err != nil {
		return false
	}
	prog, err := syntax.Compile(parsed.Simplify())
	return err == nil && len(prog.Inst)*3/2+16 <= maxProgram
}

// plainHost reports whether s can be part of a host that unusualAuthority leaves.
func plainHost(s string) bool { return !strings.ContainsAny(s, ":[]") }

// literal quotes s for a regex, lowered.
func literal(s string) string { return regexp.QuoteMeta(strings.ToLower(s)) }

// split makes the pattern for x, which ends in a dot exactly when endsDot.
func split(x string, endsDot bool) hostPattern {
	if endsDot {
		return hostPattern{dot: x}
	}
	return hostPattern{nodot: x}
}

// ruleMatchers gives matchers that hold exactly when the rule matches; ok false if it can match nothing here, errTooBig if it cannot be expressed.
func ruleMatchers(r capture.Rule) (headers []*routev3.HeaderMatcher, ok bool, err error) {
	// As capture.NewPolicy does: an IPv4-mapped rule host is its IPv4 host.
	if ip, isIP := hostname.CanonicalIP(r.Host); isIP {
		r.Host = ip
	}
	if !plainHost(r.Host) || !plainHost(r.HostPrefix) || !plainHost(r.HostSuffix) {
		return nil, false, nil
	}
	if max(len(r.Host), len(r.HostPrefix), len(r.HostSuffix)) > maxHost {
		return nil, false, errTooBig
	}
	if r.Protocol != "" {
		headers = append(headers, &routev3.HeaderMatcher{Name: ":scheme", HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
			StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: r.Protocol}, IgnoreCase: true}}})
	}
	var hosts []hostPattern
	if h := strings.ToLower(r.Host); h != "" {
		// The host itself or a subdomain of it.
		hosts = append(hosts, split(`(?:`+anyChars+`\.)?`+literal(h), strings.HasSuffix(h, ".")))
	}
	if p := strings.ToLower(r.HostPrefix); p != "" {
		if strings.HasSuffix(p, ".") {
			hosts = append(hosts, hostPattern{nodot: literal(p) + anyChars + notDotChars, dot: literal(p) + `(?:` + anyChars + `\.)?`})
		} else {
			hosts = append(hosts, hostPattern{nodot: literal(p) + `(?:` + anyChars + notDotChars + `)?`, dot: literal(p) + anyChars + `\.`})
		}
	}
	if s := strings.ToLower(r.HostSuffix); s != "" {
		hosts = append(hosts, split(anyChars+literal(s), strings.HasSuffix(s, ".")))
	}
	for _, h := range hosts {
		re := authorityRegex(h)
		if !fits(re) {
			return nil, false, errTooBig
		}
		headers = append(headers, authority(re))
	}
	if r.PathContains != "" {
		headers = append(headers, &routev3.HeaderMatcher{Name: ":path", HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
			StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Contains{Contains: r.PathContains}}}})
	}
	return headers, true, nil
}

// policyHost turns a policy host entry into a pattern, as the evaluator matches it.
func policyHost(entry string) (hostPattern, bool) {
	p, ok := policyPattern(entry)
	return p, ok && len(entry) <= maxHost && fits(authorityRegex(p))
}

func policyPattern(entry string) (hostPattern, bool) {
	if !strings.Contains(entry, "*") {
		h := normalizeHost(entry)
		if h == "" || !plainHost(h) {
			return hostPattern{}, false
		}
		return split(literal(h), strings.HasSuffix(h, ".")), true
	}
	p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(entry), "."))
	if !plainHost(p) {
		return hostPattern{}, false
	}
	var prefix string
	if rest, ok := strings.CutPrefix(p, "*."); ok {
		prefix, p = anyChars+`\.`, rest
	}
	labels := strings.Split(p, ".")
	if len(labels) < 2 {
		return hostPattern{}, false
	}
	for i, l := range labels {
		if l == "" || (i >= len(labels)-2 && strings.Contains(l, "*")) {
			return hostPattern{}, false
		}
		parts := strings.Split(l, "*")
		for j := range parts {
			parts[j] = literal(parts[j])
		}
		labels[i] = strings.Join(parts, notDotChars+"*")
	}
	// The evaluator drops a trailing dot twice for a pattern, so up to two are allowed.
	return hostPattern{twoDots: prefix + strings.Join(labels, `\.`)}, true
}

// normalizeHost drops a port and a trailing dot and lowers the case, as capture does for names; an IPv6 literal stays as written (it streams every route), and an IPv4-mapped one is not unmapped.
func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// headersOnly sends the processor headers only; bodies pass straight through.
var headersOnly = &extprocv3.ExtProcPerRoute{Override: &extprocv3.ExtProcPerRoute_Overrides{Overrides: &extprocv3.ExtProcOverrides{
	ProcessingMode: headersOnlyMode,
}}}

var headersOnlyMode = &extprocv3.ProcessingMode{
	RequestHeaderMode:   extprocv3.ProcessingMode_SEND,
	ResponseHeaderMode:  extprocv3.ProcessingMode_SEND,
	RequestBodyMode:     extprocv3.ProcessingMode_NONE,
	ResponseBodyMode:    extprocv3.ProcessingMode_NONE,
	RequestTrailerMode:  extprocv3.ProcessingMode_SKIP,
	ResponseTrailerMode: extprocv3.ProcessingMode_SEND, // keeps the stream (and an in-flight slot) open until the response ends
}

// ObserverFilter is the connection manager's observability-mode ext_proc filter (templates/hcm.yaml).
const ObserverFilter = "sandbox.ext_proc_observer"

// ObservedHeader is the gRPC metadata that tells the processor an observer stream carries this upgrade's frames.
const ObservedHeader = "x-sandbox-observed"

// observedHeadersOnly is headersOnly for an upgrade whose frames go to the observer instead.
var observedHeadersOnly = &extprocv3.ExtProcPerRoute{Override: &extprocv3.ExtProcPerRoute_Overrides{Overrides: &extprocv3.ExtProcOverrides{
	ProcessingMode:      headersOnlyMode,
	GrpcInitialMetadata: []*corev3.HeaderValue{{Key: ObservedHeader, Value: "true"}},
}}}

// observe turns the observer on; its mode is the filter's own.
var observe = &extprocv3.ExtProcPerRoute{Override: &extprocv3.ExtProcPerRoute_Overrides{Overrides: &extprocv3.ExtProcOverrides{}}}

// perRoute is the filter configs a route can carry, marshalled once per route configuration.
type perRoute struct{ headersOnly, observedHeadersOnly, observe *anypb.Any }

// routeConfig puts an upgrade twin before each route that needs one: to reach upgrade when it differs from cluster, or to stream through the observer.
func routeConfig(name, cluster, upgrade string, plan []route) (*routev3.RouteConfiguration, error) {
	var pr perRoute
	var err error
	for _, m := range []struct {
		dst **anypb.Any
		msg *extprocv3.ExtProcPerRoute
	}{{&pr.headersOnly, headersOnly}, {&pr.observedHeadersOnly, observedHeadersOnly}, {&pr.observe, observe}} {
		if *m.dst, err = anypb.New(m.msg); err != nil {
			return nil, err
		}
	}
	var routes []*routev3.Route
	for _, p := range plan {
		if upgrade != cluster || p.streamed {
			routes = append(routes, newRoute(slices.Concat(p.headers, []*routev3.HeaderMatcher{present("upgrade")}), upgrade, p.streamed, true, pr))
		}
		routes = append(routes, newRoute(p.headers, cluster, p.streamed, false, pr))
	}
	rc := &routev3.RouteConfiguration{
		Name: name,
		// Clients must not learn about HTTP/3: UDP 443 is not proxied.
		ResponseHeadersToRemove: []string{"alt-svc"},
		// use_remote_address can add this header with the pod's address.
		RequestHeadersToRemove: []string{"x-envoy-external-address"},
		// One virtual host: domain precedence would reorder the first-match routes.
		VirtualHosts: []*routev3.VirtualHost{{Name: "all", Domains: []string{"*"}, Routes: routes}},
	}
	if err := rc.ValidateAll(); err != nil {
		return nil, err
	}
	return rc, nil
}

func newRoute(headers []*routev3.HeaderMatcher, cluster string, streamed, upgrade bool, pr perRoute) *routev3.Route {
	r := &routev3.Route{
		Match: &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}, Headers: headers},
		Action: &routev3.Route_Route{Route: &routev3.RouteAction{
			ClusterSpecifier: &routev3.RouteAction_Cluster{Cluster: cluster},
			Timeout:          durationpb.New(0), IdleTimeout: durationpb.New(300 * time.Second),
		}},
	}
	switch {
	case !streamed:
		r.TypedPerFilterConfig = map[string]*anypb.Any{"envoy.filters.http.ext_proc": pr.headersOnly}
		return r
	case upgrade:
		// An upgraded stream ends in a reset, which drops a frame ext_proc still holds; so only the observer sees its frames.
		r.TypedPerFilterConfig = map[string]*anypb.Any{"envoy.filters.http.ext_proc": pr.observedHeadersOnly, ObserverFilter: pr.observe}
	}
	// Uncompressed, so the processor reads the stream; set at the router, after ext_proc.
	r.RequestHeadersToAdd = []*corev3.HeaderValueOption{{
		Header:       &corev3.HeaderValue{Key: "accept-encoding", Value: "identity"},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}}
	return r
}
