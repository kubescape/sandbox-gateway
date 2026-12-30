// Package evaluator is the gateway's rule evaluator. It judges each request
// against the http sections of the policies that cover the pod: a deny outside
// its own except list wins, then an allow, then the most limiting default for
// the request's traffic class. An allow never cancels a deny, and a policy in
// mode "off" decides nothing. Provider knowledge comes from a Registry.
package evaluator

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/kubescape/sandbox-gateway/pkg/jsonscan"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
)

// RuleDefaultPrefix names a verdict a section default gave, as default/<class>.
const RuleDefaultPrefix = "default/"

// modelField is the top-level body field that carries the model.
const modelField = "model"

// maxModelLen bounds the model value read from a body.
const maxModelLen = 512

// Evaluator implements plugin.Evaluator. It holds no request state.
type Evaluator struct {
	registry Registry
	shapes   ErrorShapes
}

var _ plugin.Evaluator = (*Evaluator)(nil)

// New returns an evaluator. With a nil registry no host is a model provider,
// so destClass modelProvider and llm targets match nothing and no request is class llm.
// A registry that implements ErrorShapes gives the deny and stream answers.
func New(r Registry) *Evaluator {
	if r == nil {
		r = noRegistry{}
	}
	shapes, ok := r.(ErrorShapes)
	if !ok {
		shapes = noShapes{}
	}
	return &Evaluator{registry: r, shapes: shapes}
}

// Classify names the provider from the host and reads the model from the path
// or from the body's top-level model field (the registry may name another). A model that is present but
// cannot be read (a body that is not JSON, fails to read, or has a model that
// is not a string or is too long) gives hasModel with an empty model.
func (e *Evaluator) Classify(host, path string, body io.Reader) (provider, model string, hasModel bool) {
	ep, ok := e.registry.Endpoint(normalizeHost(host))
	if !ok {
		return "", "", false
	}
	if m, ok := e.registry.PathModel(ep.Provider, path); ok {
		if m = strings.TrimSpace(m); m != "" {
			return ep.Provider, m, true
		}
	}
	if body == nil {
		return ep.Provider, "", false
	}
	field := modelField
	if f, ok := e.registry.(BodyModelFields); ok {
		field = cmp.Or(f.BodyModelField(ep.Provider, path), modelField)
	}
	res, err := jsonscan.Scan(body, maxModelLen, field)
	m, read := res.Fields[field]
	switch {
	case res.Empty && err == nil:
		return ep.Provider, "", false
	case err != nil || res.NotObject || (res.Present[field] && !read):
		return ep.Provider, "", true
	}
	if m = strings.TrimSpace(m); m == "" {
		return ep.Provider, "", false
	}
	return ep.Provider, m, true
}

// hit is the rule or default that decides.
type hit struct {
	s      *plugin.PolicySection
	action string
	mode   string
	rule   string
	origin string
}

// Evaluate merges the sections and decides.
func (e *Evaluator) Evaluate(_ context.Context, r plugin.Request) plugin.Verdict {
	req := e.newRequest(r.Host, r.Method, r.Path, r.Headers, r.Model, r.HasModel)
	req.hostUnverified = r.HostUnverified
	if !r.HasModel { // a request that carries a model is never MCP
		req.mcp = r.MCP
	}
	req.provider = req.provider && req.mcp == nil // an MCP request is never a model request
	base := plugin.Verdict{Provider: req.endpoint.Provider, Model: r.Model}
	active := activeSections(r.Sections)
	if len(active) == 0 {
		return base
	}
	var deny, allow *hit
	for _, s := range active {
		for i := range s.HTTP.Rules {
			rule := &s.HTTP.Rules[i]
			if !req.matches(&rule.Target, rule.Action == v1alpha1.ActionDeny) {
				continue
			}
			h := hit{s: s, action: string(rule.Action), mode: ruleMode(rule, s), rule: rule.Name}
			if rule.Origin != nil {
				h.origin = *rule.Origin
			}
			switch rule.Action {
			case v1alpha1.ActionDeny:
				if req.excepted(rule.Except) {
					continue
				}
				// The most limiting deny wins: enforce over audit, then the first.
				if deny == nil || (deny.mode == plugin.ModeAudit && h.mode == plugin.ModeEnforce) {
					deny = &h
				}
			case v1alpha1.ActionAllow:
				if allow == nil {
					allow = &h
				}
			}
		}
	}
	switch {
	case deny != nil && (deny.mode == plugin.ModeEnforce || allow != nil):
		return verdict(base, *deny)
	case deny != nil:
		// The most limiting verdict wins: an enforced default deny beats an audit deny.
		if d := defaultHit(active, req.trafficClasses()...); d.action == plugin.ActionDeny && d.mode == plugin.ModeEnforce {
			return verdict(base, d)
		}
		return verdict(base, *deny)
	case allow != nil:
		return verdict(base, *allow)
	}
	return verdict(base, defaultHit(active, req.trafficClasses()...))
}

// FailPosture merges onUnavailable across the covering objects: deny wins, and
// an object in mode "off" counts for nothing.
func FailPosture(sections []plugin.PolicySection) v1alpha1.HTTPUnavailable {
	for _, s := range activeSections(sections) {
		if s.HTTP.OnUnavailable == v1alpha1.HTTPUnavailableDeny {
			return v1alpha1.HTTPUnavailableDeny
		}
	}
	return v1alpha1.HTTPUnavailableAllow
}

// DenyResponse is the provider's own 403 naming the rule, else a generic JSON 403.
func (e *Evaluator) DenyResponse(provider string, v plugin.Verdict) (int, http.Header, []byte) {
	msg := "request blocked by the sandbox policy"
	if v.Rule != "" {
		msg += " (rule " + v.Rule + ")"
	}
	if st, h, body, ok := e.shapes.DenyResponse(provider, msg); ok {
		return st, h, body
	}
	body, _ := json.Marshal(map[string]any{"error": map[string]string{"type": "sandbox_policy_denied", "message": msg}})
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	return http.StatusForbidden, h, body
}

// StreamError is the provider's own frame; with none the stream just ends.
func (e *Evaluator) StreamError(provider, reason string) []byte {
	frame, _ := e.shapes.StreamError(provider, "stream ended by the sandbox gateway: "+reason)
	return frame
}

// activeSections drops objects in mode "off" and those with no http section.
func activeSections(sections []plugin.PolicySection) []*plugin.PolicySection {
	var active []*plugin.PolicySection
	for i := range sections {
		if sections[i].Mode != string(v1alpha1.ModeOff) && sections[i].HTTP.Default != (v1alpha1.HTTPDefault{}) {
			active = append(active, &sections[i])
		}
	}
	return active
}

func (r request) excepted(except []v1alpha1.HTTPException) bool {
	for _, e := range except {
		if r.matches(e.Target, false) {
			return true
		}
	}
	return false
}

// ruleMode is the rule's own mode, else spec.mode.
func ruleMode(rule *v1alpha1.HTTPRule, s *plugin.PolicySection) string {
	if rule.Mode != "" {
		return string(rule.Mode)
	}
	return sectionMode(s)
}

// sectionMode is spec.mode, audit when unset.
func sectionMode(s *plugin.PolicySection) string {
	if s.Mode == string(v1alpha1.ModeEnforce) {
		return plugin.ModeEnforce
	}
	return plugin.ModeAudit
}

// defaultHit is the most limiting default for the classes across the
// sections. A default runs at its own mode, else spec.mode.
func defaultHit(active []*plugin.PolicySection, classes ...string) hit {
	var best hit
	bestRank := -1
	for _, class := range classes {
		for _, s := range active {
			a := defaultFor(s.HTTP.Default, class)
			h := hit{s: s, action: plugin.ActionAllow, mode: defaultMode(s, class), rule: RuleDefaultPrefix + class}
			if a == v1alpha1.HTTPDefaultDeny {
				h.action = plugin.ActionDeny
			}
			if rank := limitRank(h, a); rank > bestRank {
				best, bestRank = h, rank
			}
		}
	}
	return best
}

// defaultMode is the class default's own mode, else spec.mode.
func defaultMode(s *plugin.PolicySection, class string) string {
	if m := s.HTTP.DefaultMode; m != nil {
		var mode v1alpha1.RuleMode
		switch class {
		case ClassLLM:
			mode = m.LLM
		case ClassMCP:
			mode = m.MCP
		default:
			mode = m.Other
		}
		if mode != "" {
			return string(mode)
		}
	}
	return sectionMode(s)
}

func defaultFor(d v1alpha1.HTTPDefault, class string) v1alpha1.HTTPDefaultAction {
	switch class {
	case ClassLLM:
		return d.LLM
	case ClassMCP:
		return d.MCP
	}
	return d.Other
}

// limitRank orders defaults from least to most limiting.
func limitRank(h hit, a v1alpha1.HTTPDefaultAction) int {
	switch {
	case h.action == plugin.ActionDeny && h.mode == plugin.ModeEnforce:
		return 3
	case h.action == plugin.ActionDeny:
		return 2
	case a == v1alpha1.HTTPDefaultAudit:
		return 1
	}
	return 0
}

func verdict(base plugin.Verdict, h hit) plugin.Verdict {
	v := base
	v.Action, v.Mode, v.Rule, v.Origin = h.action, h.mode, h.rule, h.origin
	v.PolicyUID, v.PolicyRevision = h.s.Ref.UID, h.s.Ref.Generation
	v.WouldDeny = h.action == plugin.ActionDeny && h.mode == plugin.ModeAudit
	return v
}
