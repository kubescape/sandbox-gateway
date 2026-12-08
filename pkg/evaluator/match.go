package evaluator

import (
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"

	"github.com/kubescape/sandbox-gateway/internal/hostname"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// Destination classes a target can name.
const (
	// DestClassModelProvider is the class of hosted model inference endpoints.
	DestClassModelProvider = "modelProvider"
	// DestClassMCP is the class of MCP requests over streamable HTTP.
	DestClassMCP = "mcp"
)

// Traffic classes, as the section default names them.
const (
	ClassLLM   = "llm"
	ClassMCP   = "mcp"
	ClassOther = "other"
)

// request is what the rules look at, derived once per request.
type request struct {
	host     string
	method   string
	path     string
	headers  http.Header
	endpoint Endpoint
	provider bool // the host is a model provider endpoint and the request is not MCP
	hasModel bool
	// unknownModel: the request carries a model that could not be read.
	unknownModel bool
	models       []string // the spellings a model entry may match
	account      string   // from a model ARN; empty is unknown
	// hostUnverified: host, destClass, llm and mcp server parts satisfy a deny only.
	hostUnverified bool
	mcp            *plugin.MCPRequest // set for an MCP request, which is never a model request
}

func (e *Evaluator) newRequest(host, method, path string, headers http.Header, model string, hasModel bool) request {
	host = normalizeHost(host)
	ep, ok := e.registry.Endpoint(host)
	r := request{host: host, method: method, path: path, headers: headers, endpoint: ep, provider: ok, hasModel: hasModel}
	raw := strings.ToLower(strings.TrimSpace(model))
	switch {
	case hasModel && raw == "":
		r.unknownModel = true
	case hasModel:
		spellings, account := e.registry.ModelSpellings(ep.Provider, host, raw)
		r.models = append([]string{raw}, spellings...)
		r.account = account
	}
	return r
}

// trafficClasses picks the defaults a request falls to; the most limiting of
// them applies. An MCP request is mcp, even on a provider host. An unverified
// provider host could be anything, so it gets the stricter of llm and other.
func (r request) trafficClasses() []string {
	switch {
	case r.mcp != nil:
		return []string{ClassMCP}
	case r.provider && r.hostUnverified:
		return []string{ClassLLM, ClassOther}
	case r.provider:
		return []string{ClassLLM}
	}
	return []string{ClassOther}
}

// matches reports whether every predicate of t holds. A target with no
// predicate this gateway knows matches nothing, so it never widens a rule.
// An unknown model, account or MCP method satisfies a deny's target and nothing else.
func (r request) matches(t *v1alpha1.HTTPTarget, deny bool) bool {
	if t == nil {
		return false
	}
	matchLLM := func(t *v1alpha1.HTTPTarget) (bool, bool) { return r.matchLLM(t, deny) }
	// Parts derived from the host: an unverified one satisfies a deny only.
	fromHost := func(f func(*v1alpha1.HTTPTarget) (bool, bool)) func(*v1alpha1.HTTPTarget) (bool, bool) {
		return func(t *v1alpha1.HTTPTarget) (bool, bool) {
			applies, ok := f(t)
			return applies, ok && (deny || !r.hostUnverified)
		}
	}
	applied := false
	for _, p := range []func(*v1alpha1.HTTPTarget) (applies, ok bool){
		fromHost(r.matchDestClass), fromHost(r.matchHost), fromHost(matchLLM),
		fromHost(r.matchMCPServer), func(t *v1alpha1.HTTPTarget) (bool, bool) { return r.matchMCPMethod(t, deny) },
		// path and header predicates go here.
	} {
		applies, ok := p(t)
		if applies && !ok {
			return false
		}
		applied = applied || applies
	}
	return applied
}

func (r request) matchDestClass(t *v1alpha1.HTTPTarget) (bool, bool) {
	if len(t.DestClass) == 0 {
		return false, false
	}
	return true, (r.provider && slices.Contains(t.DestClass, DestClassModelProvider)) ||
		(r.mcp != nil && slices.Contains(t.DestClass, DestClassMCP))
}

func (r request) matchHost(t *v1alpha1.HTTPTarget) (bool, bool) {
	if len(t.Host) == 0 {
		return false, false
	}
	return true, slices.ContainsFunc(t.Host, func(p string) bool { return matchHost(p, r.host) })
}

// matchLLM: model applies only to a request that carries one, region only to a
// regional endpoint, account only to an account-scoped provider and a request
// with a model. An llm target none of whose parts applies matches nothing.
func (r request) matchLLM(t *v1alpha1.HTTPTarget, deny bool) (bool, bool) {
	l := t.LLM
	if l == nil || len(l.Provider)+len(l.Region)+len(l.Account)+len(l.Model) == 0 {
		return false, false
	}
	if !r.provider {
		return true, false
	}
	applied := false
	check := func(list []string, applies, unknown bool, f func(string) bool) bool {
		if len(list) == 0 || !applies {
			return true
		}
		applied = true
		if unknown {
			return deny
		}
		return slices.ContainsFunc(list, f)
	}
	ok := check(l.Provider, true, false, func(p string) bool { return strings.EqualFold(p, r.endpoint.Provider) }) &&
		check(l.Region, r.endpoint.Regional || r.endpoint.Region != "", false, func(g string) bool {
			return r.endpoint.Region != "" && glob(g, r.endpoint.Region)
		}) &&
		check(l.Account, r.endpoint.AccountScoped && r.hasModel, r.account == "", func(a string) bool { return a == r.account }) &&
		check(l.Model, r.hasModel, r.unknownModel, r.matchModel)
	return true, ok && applied
}

// matchMCPServer matches an MCP request's host against mcp.server.
func (r request) matchMCPServer(t *v1alpha1.HTTPTarget) (bool, bool) {
	if t.MCP == nil || len(t.MCP.Server) == 0 {
		return false, false
	}
	return true, r.mcp != nil && slices.ContainsFunc(t.MCP.Server, func(p string) bool { return matchHost(p, r.host) })
}

// matchMCPMethod: a deny matches when any call's method is listed, an allow or
// an exception only when every call's is. A method that is not known satisfies
// a deny only; a request with no body has no method, so the list does not apply.
func (r request) matchMCPMethod(t *v1alpha1.HTTPTarget, deny bool) (bool, bool) {
	if t.MCP == nil || len(t.MCP.Method) == 0 {
		return false, false
	}
	m := r.mcp
	switch {
	case m == nil:
		return true, false
	case m.Unreadable || m.Truncated:
		return true, deny
	case len(m.Calls) == 0:
		return false, false
	}
	listed, unlisted := false, false
	for _, c := range m.Calls {
		switch {
		case c.Unreadable:
			return true, deny
		case c.Method == "": // a response to the server runs no method
		case slices.Contains(t.MCP.Method, c.Method):
			listed = true
		default:
			unlisted = true
		}
	}
	return true, listed && (deny || !unlisted)
}

func (r request) matchModel(pattern string) bool {
	return slices.ContainsFunc(r.models, func(m string) bool { return m != "" && glob(pattern, m) })
}

// glob matches s against p, case-insensitively; '*' matches any run.
func glob(p, s string) bool {
	p, s = strings.ToLower(p), strings.ToLower(s)
	parts := strings.Split(p, "*")
	if len(parts) == 1 {
		return p == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, last)
}

// matchHost matches a host entry: a name, or a pattern (see pattern.go).
func matchHost(entry, host string) bool {
	if host == "" {
		return false
	}
	if strings.Contains(entry, "*") {
		return matchPattern(entry, host)
	}
	entry = normalizeHost(entry)
	return entry != "" && entry == host
}

// normalizeHost drops a port and a trailing dot, and lowers the case; an IP literal, bracketed or not, comes out canonical, IPv4-mapped as IPv4.
func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	if ip, ok := hostname.CanonicalIP(h); ok {
		return ip
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}
