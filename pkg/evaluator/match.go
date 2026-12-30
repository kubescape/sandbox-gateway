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
	ClassLLM   = v1alpha1.HTTPClassLLM
	ClassMCP   = v1alpha1.HTTPClassMCP
	ClassOther = v1alpha1.HTTPClassOther
)

// request is what the rules look at, derived once per request.
type request struct {
	host      string
	authority string // the Host as sent
	method    string
	paths     []string // readings of the path; nil when unreadable
	headers   http.Header
	endpoint  Endpoint
	provider  bool // the host is a model provider endpoint and the request is not MCP
	hasModel  bool
	// unknownModel: the request carries a model that could not be read.
	unknownModel bool
	models       []string // the spellings a model entry may match
	account      string   // from a model ARN; empty is unknown
	// hostUnverified: host, destClass, llm and mcp server parts satisfy a deny only.
	hostUnverified bool
	mcp            *plugin.MCPRequest // set for an MCP request, which is never a model request
}

func (e *Evaluator) newRequest(host, method, path string, headers http.Header, model string, hasModel bool) request {
	authority := host
	host = normalizeHost(host)
	ep, ok := e.registry.Endpoint(host)
	r := request{host: host, authority: authority, method: method, paths: readPath(path), headers: headers, endpoint: ep, provider: ok, hasModel: hasModel}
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

// trafficClasses picks the defaults a request falls to, most limiting first wins; an unverified provider host gets llm and other.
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
// An unknown model, account, MCP method or path satisfies a deny's target and nothing else.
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
		func(t *v1alpha1.HTTPTarget) (bool, bool) { return r.matchMethod(t, deny) },
		func(t *v1alpha1.HTTPTarget) (bool, bool) { return r.matchPath(t, deny) },
		func(t *v1alpha1.HTTPTarget) (bool, bool) { return r.matchHeaders(t, deny) },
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

// matchMCPMethod: a deny needs any call listed, an allow every call; an unknown method satisfies a deny only, and no body runs no listed method.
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
	case len(m.Calls) == 0 && deny:
		return true, false // a method deny must not block the stream open or close of its server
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

// matchMethod: a deny also matches a method that differs only in case.
func (r request) matchMethod(t *v1alpha1.HTTPTarget, deny bool) (bool, bool) {
	if len(t.Method) == 0 {
		return false, false
	}
	return true, r.method != "" && slices.ContainsFunc(t.Method, func(m string) bool {
		return m == r.method || deny && strings.EqualFold(m, r.method)
	})
}

// matchPath: a deny needs any reading of the path to match, ignoring case; an
// allow every reading, in exact case. An unreadable path satisfies a deny only.
func (r request) matchPath(t *v1alpha1.HTTPTarget, deny bool) (bool, bool) {
	if len(t.Path) == 0 {
		return false, false
	}
	if r.paths == nil {
		return true, deny
	}
	listed := func(p string) bool {
		return slices.ContainsFunc(t.Path, func(pattern string) bool { return matchPath(pattern, p, deny) })
	}
	return true, anyOrAll(r.paths, listed, deny)
}

// matchHeaders matches when any header entry does.
func (r request) matchHeaders(t *v1alpha1.HTTPTarget, deny bool) (bool, bool) {
	if len(t.Headers) == 0 {
		return false, false
	}
	return true, slices.ContainsFunc(t.Headers, func(h v1alpha1.HTTPHeaderTarget) bool { return r.matchHeader(h, deny) })
}

// matchHeader: with no value the header must be present. A deny needs any
// instance (or comma-separated element) to match, ignoring case; an allow every
// instance, in exact case.
func (r request) matchHeader(h v1alpha1.HTTPHeaderTarget, deny bool) bool {
	// A host entry reads the authority, so an unverified one satisfies a deny only, as the host predicate does.
	if r.hostUnverified && !deny && strings.EqualFold(h.Name, "host") {
		return false
	}
	values := r.headerValues(h.Name)
	if h.Name == "" || len(values) == 0 {
		return false
	}
	if len(h.Value) == 0 {
		return true
	}
	if deny {
		for _, v := range values {
			if strings.Contains(v, ",") {
				for e := range strings.SplitSeq(v, ",") {
					values = append(values, strings.TrimSpace(e))
				}
			}
		}
	}
	listed := func(v string) bool {
		return slices.ContainsFunc(h.Value, func(p string) bool {
			if deny {
				p, v = strings.ToLower(p), strings.ToLower(v)
			}
			return globLabel(p, v)
		})
	}
	return anyOrAll(values, listed, deny)
}

// headerValues are every value of the named header; host is the request's authority.
func (r request) headerValues(name string) []string {
	if strings.EqualFold(name, "host") {
		if r.authority == "" {
			return nil
		}
		return []string{r.authority}
	}
	var out []string
	for k, vs := range r.headers {
		if strings.EqualFold(k, name) {
			out = append(out, vs...)
		}
	}
	return out
}

// anyOrAll: a deny needs any element to match, an allow every one.
func anyOrAll(list []string, f func(string) bool, deny bool) bool {
	if deny {
		return slices.ContainsFunc(list, f)
	}
	return !slices.ContainsFunc(list, func(s string) bool { return !f(s) })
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
