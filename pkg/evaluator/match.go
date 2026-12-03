package evaluator

import (
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// DestClassModelProvider is the destination class of hosted model inference
// endpoints.
const DestClassModelProvider = "modelProvider"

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
	provider bool // the host is a model provider endpoint
	hasModel bool
	models   []string // the spellings a model entry may match
	account  string   // from a model ARN
}

func (e *Evaluator) newRequest(host, method, path string, headers http.Header, model string, hasModel bool) request {
	host = normalizeHost(host)
	ep, ok := e.registry.Endpoint(host)
	r := request{host: host, method: method, path: path, headers: headers, endpoint: ep, provider: ok, hasModel: hasModel}
	if hasModel {
		raw := strings.ToLower(strings.TrimSpace(model))
		spellings, account := e.registry.ModelSpellings(ep.Provider, host, raw)
		r.models = append([]string{raw}, spellings...)
		r.account = account
	}
	return r
}

// trafficClass picks the default a request falls to. MCP is not classified yet.
func (r request) trafficClass() string {
	if r.provider {
		return ClassLLM
	}
	return ClassOther
}

// matches reports whether every predicate of t holds. A target with no
// predicate this gateway knows matches nothing, so it never widens a rule.
func (r request) matches(t *v1alpha1.HTTPTarget) bool {
	if t == nil {
		return false
	}
	applied := false
	for _, p := range []func(*v1alpha1.HTTPTarget) (applies, ok bool){
		r.matchDestClass, r.matchHost, r.matchLLM,
		// method, path and header predicates go here.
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
	return true, r.provider && slices.Contains(t.DestClass, DestClassModelProvider)
}

func (r request) matchHost(t *v1alpha1.HTTPTarget) (bool, bool) {
	if len(t.Host) == 0 {
		return false, false
	}
	return true, slices.ContainsFunc(t.Host, func(p string) bool { return matchHost(p, r.host) })
}

// matchLLM: model applies only to a request that carries one, region only to a
// regional endpoint. An llm target none of whose parts applies matches nothing.
func (r request) matchLLM(t *v1alpha1.HTTPTarget) (bool, bool) {
	l := t.LLM
	if l == nil || len(l.Provider)+len(l.Region)+len(l.Account)+len(l.Model) == 0 {
		return false, false
	}
	if !r.provider {
		return true, false
	}
	applied := false
	check := func(list []string, applies bool, f func(string) bool) bool {
		if len(list) == 0 || !applies {
			return true
		}
		applied = true
		return slices.ContainsFunc(list, f)
	}
	ok := check(l.Provider, true, func(p string) bool { return strings.EqualFold(p, r.endpoint.Provider) }) &&
		check(l.Region, r.endpoint.Regional || r.endpoint.Region != "", func(g string) bool {
			return r.endpoint.Region != "" && glob(g, r.endpoint.Region)
		}) &&
		check(l.Account, true, func(a string) bool { return r.account != "" && a == r.account }) &&
		check(l.Model, r.hasModel, r.matchModel)
	return true, ok && applied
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

// matchHost matches a host entry: a name, or a pattern where a leading "*."
// is one or more labels and any other '*' stays within its label. A pattern
// needs two literal last labels and no empty label.
func matchHost(entry, host string) bool {
	entry = normalizeHost(entry)
	if entry == "" || host == "" {
		return false
	}
	if !strings.Contains(entry, "*") {
		return entry == host
	}
	anyPrefix := strings.HasPrefix(entry, "*.")
	if anyPrefix {
		entry = entry[2:]
	}
	pl, hl := strings.Split(entry, "."), strings.Split(host, ".")
	if len(pl) < 2 || slices.Contains(pl, "") || strings.Contains(pl[len(pl)-1]+pl[len(pl)-2], "*") {
		return false
	}
	switch {
	case anyPrefix && len(hl) <= len(pl):
		return false
	case anyPrefix:
		hl = hl[len(hl)-len(pl):]
	case len(hl) != len(pl):
		return false
	}
	for i := range pl {
		if !glob(pl[i], hl[i]) {
			return false
		}
	}
	return true
}

// normalizeHost drops a port and a trailing dot, and lowers the case.
func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}
