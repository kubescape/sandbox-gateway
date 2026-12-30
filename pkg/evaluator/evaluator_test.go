package evaluator

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/kubescape/sandbox-gateway/pkg/plugin"
	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"sigs.k8s.io/yaml"
)

// fakeRegistry knows three providers, enough for the tests.
type fakeRegistry struct{}

func (fakeRegistry) Endpoint(host string) (Endpoint, bool) {
	switch {
	case host == "api.anthropic.com":
		return Endpoint{Provider: "anthropic"}, true
	case host == "api.openai.com":
		return Endpoint{Provider: "openai"}, true
	case strings.HasPrefix(host, "bedrock-runtime.") && strings.HasSuffix(host, ".amazonaws.com"):
		region := strings.TrimSuffix(strings.TrimPrefix(host, "bedrock-runtime."), ".amazonaws.com")
		return Endpoint{Provider: "bedrock", Region: region, Regional: true, AccountScoped: true}, true
	}
	return Endpoint{}, false
}

func (fakeRegistry) PathModel(provider, path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, "/model/")
	if provider != "bedrock" || !ok {
		return "", false
	}
	id, _, _ := strings.Cut(rest, "/")
	id, err := url.PathUnescape(id)
	return id, err == nil && id != ""
}

// ModelSpellings drops a Bedrock region and vendor prefix and reads an ARN's account.
func (fakeRegistry) ModelSpellings(_, _, model string) ([]string, string) {
	account := ""
	if strings.HasPrefix(model, "arn:") {
		parts := strings.SplitN(model, ":", 6)
		account = parts[4]
		_, model, _ = strings.Cut(parts[5], "/")
	}
	out := []string{model}
	for _, p := range []string{"us.", "eu.", "anthropic.", "meta."} {
		if m, ok := strings.CutPrefix(model, p); ok {
			model = m
			out = append(out, model)
		}
	}
	return out, account
}

// designHTTP is the example policy of the design: the model limit as a deny
// with its own except, and an allow so the approved models pass the default.
const designHTTP = `
default: {llm: deny, mcp: deny, other: audit}
onUnavailable: allow
rules:
  - name: approvedModelProviders/http-confine
    target: {destClass: [modelProvider]}
    action: deny
    except:
      - target: {llm: {provider: [anthropic, bedrock], region: [us-east-1], model: ["claude-*"]}}
    mode: audit
    origin: http/M1+M2
  - name: approvedModelProviders/http-models
    target: {destClass: [modelProvider], llm: {provider: [anthropic, bedrock], region: [us-east-1], model: ["claude-*"]}}
    action: allow
    mode: audit
    origin: http/M1+M2
`

func section(t *testing.T, uid, mode, doc string) plugin.PolicySection {
	t.Helper()
	var h v1alpha1.HTTPSection
	if err := yaml.UnmarshalStrict([]byte(doc), &h); err != nil {
		t.Fatal(err)
	}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	return plugin.PolicySection{Ref: plugin.PolicyRef{UID: uid, Generation: 3}, Mode: mode, HTTP: h}
}

func evaluateWith(t *testing.T, e *Evaluator, host, path, body string, sections ...plugin.PolicySection) plugin.Verdict {
	t.Helper()
	_, model, has := e.Classify(host, path, strings.NewReader(body))
	return e.Evaluate(context.Background(), plugin.Request{Host: host, Path: path, Model: model, HasModel: has, Sections: sections})
}

func evaluate(t *testing.T, host, path, body string, sections ...plugin.PolicySection) plugin.Verdict {
	t.Helper()
	return evaluateWith(t, New(fakeRegistry{}), host, path, body, sections...)
}

type want struct {
	action, mode, rule, uid string
	wouldDeny               bool
}

func check(t *testing.T, v plugin.Verdict, w want) {
	t.Helper()
	if v.Action != w.action || v.Mode != w.mode || v.Rule != w.rule || v.WouldDeny != w.wouldDeny {
		t.Errorf("got action=%q mode=%q rule=%q wouldDeny=%v, want %+v", v.Action, v.Mode, v.Rule, v.WouldDeny, w)
	}
	if w.uid != "" && v.PolicyUID != w.uid {
		t.Errorf("policy uid %q, want %q", v.PolicyUID, w.uid)
	}
}

const (
	confine = "approvedModelProviders/http-confine"
	models  = "approvedModelProviders/http-models"
)

func TestDesignExamplePolicy(t *testing.T) {
	t.Parallel()
	// The compiler writes llm: deny only when spec.mode is not enforce or a rule is in enforce.
	p := section(t, "managed", "audit", designHTTP)
	auditDeny := want{plugin.ActionDeny, plugin.ModeAudit, confine, "managed", true}
	auditAllow := want{plugin.ActionAllow, plugin.ModeAudit, models, "managed", false}
	tests := []struct {
		name, host, path, body string
		want                   want
	}{
		{"approved model", "api.anthropic.com", "/v1/messages", `{"model":"claude-sonnet-4-5"}`, auditAllow},
		{"unapproved model on an approved provider", "api.anthropic.com", "/v1/messages", `{"model":"gpt-4o"}`, auditDeny},
		{"unapproved provider", "api.openai.com", "/v1/chat/completions", `{"model":"claude-sonnet-4-5"}`, auditDeny},
		{"bedrock model from the path", "bedrock-runtime.us-east-1.amazonaws.com",
			"/model/us.anthropic.claude-sonnet-4-5-v1%3A0/invoke-with-response-stream", `{}`, auditAllow},
		{"bedrock path model wins over the body", "bedrock-runtime.us-east-1.amazonaws.com",
			"/model/meta.llama3-70b/invoke", `{"model":"claude-sonnet-4-5"}`, auditDeny},
		{"bedrock unapproved region", "bedrock-runtime.us-west-2.amazonaws.com",
			"/model/anthropic.claude-sonnet-4-5/converse", ``, auditDeny},
		{"host with port and trailing dot", "API.anthropic.com.:443", "/v1/messages", `{"model":"claude-3"}`, auditAllow},
		{"model listing on an approved provider", "api.anthropic.com", "/v1/models", ``, auditAllow},
		{"no model in an approved region", "bedrock-runtime.us-east-1.amazonaws.com", "/foundation-models", ``, auditAllow},
		{"no model on an unapproved provider", "api.openai.com", "/v1/models", ``, auditDeny},
		{"no model in an unapproved region", "bedrock-runtime.eu-west-1.amazonaws.com", "/foundation-models", ``, auditDeny},
		// The default runs at spec.mode; audit lets it through.
		{"other traffic falls to the other default", "example.com", "/", ``,
			want{plugin.ActionAllow, plugin.ModeAudit, "default/other", "managed", false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := evaluate(t, tt.host, tt.path, tt.body, p)
			check(t, v, tt.want)
			if tt.want.rule != "default/other" && v.Origin != "http/M1+M2" {
				t.Errorf("origin %q", v.Origin)
			}
		})
	}
}

// A host allow does not lift the model limit: only the deny's own except can.
func TestHostAllowDoesNotLiftModelLimit(t *testing.T) {
	t.Parallel()
	hosts := section(t, "hosts", "audit", `
default: {llm: deny, mcp: deny, other: deny}
rules:
  - {name: approvedDestinations/http-names, target: {host: ["*.anthropic.com"]}, action: allow}
`)
	p := section(t, "managed", "audit", designHTTP)
	for _, order := range [][]plugin.PolicySection{{hosts, p}, {p, hosts}} {
		check(t, evaluate(t, "api.anthropic.com", "/v1/messages", `{"model":"gpt-4o"}`, order...),
			want{plugin.ActionDeny, plugin.ModeAudit, confine, "managed", true})
		if v := evaluate(t, "api.anthropic.com", "/v1/messages", `{"model":"claude-3"}`, order...); v.Action != plugin.ActionAllow {
			t.Errorf("approved model: %+v", v)
		}
	}
}

func TestModeFallback(t *testing.T) {
	t.Parallel()
	doc := `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - {name: no-openai, target: {llm: {provider: [openai]}}, action: deny}
  - {name: no-openai-audit, target: {host: [api.openai.com]}, action: deny, mode: audit}
`
	tests := []struct{ specMode, wantMode string }{
		{"enforce", plugin.ModeEnforce},
		{"audit", plugin.ModeAudit},
		{"", plugin.ModeAudit},
	}
	for _, tt := range tests {
		v := evaluate(t, "api.openai.com", "/v1/models", ``, section(t, "p", tt.specMode, doc))
		check(t, v, want{plugin.ActionDeny, tt.wantMode, "no-openai", "p", tt.wantMode == plugin.ModeAudit})
	}
	// The rule's own mode overrides spec.mode.
	only := section(t, "p", "enforce", `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - {name: audit-only, target: {host: [api.openai.com]}, action: deny, mode: audit}
`)
	check(t, evaluate(t, "api.openai.com", "/", ``, only), want{plugin.ActionDeny, plugin.ModeAudit, "audit-only", "p", true})
}

func TestModeOffIsTheKillSwitch(t *testing.T) {
	t.Parallel()
	off := section(t, "off", "off", `
default: {llm: deny, mcp: deny, other: deny}
onUnavailable: deny
rules:
  - {name: deny-all, target: {destClass: [modelProvider]}, action: deny, mode: enforce}
`)
	v := evaluate(t, "api.openai.com", "/v1/models", ``, off)
	if v.Action != "" || v.Rule != "" || v.Provider != "openai" {
		t.Errorf("a policy in mode off decided: %+v", v)
	}
	allow := section(t, "on", "enforce", `
default: {llm: allow, mcp: allow, other: allow}
`)
	check(t, evaluate(t, "api.openai.com", "/v1/models", ``, off, allow),
		want{plugin.ActionAllow, plugin.ModeEnforce, "default/llm", "on", false})
	if got := FailPosture([]plugin.PolicySection{off, allow}); got != v1alpha1.HTTPUnavailableAllow {
		t.Errorf("fail posture %q: an object in mode off counted", got)
	}
}

func TestClassDefaults(t *testing.T) {
	t.Parallel()
	p := section(t, "p", "enforce", `
default: {llm: deny, mcp: allow, other: audit}
`)
	check(t, evaluate(t, "api.anthropic.com", "/v1/messages", `{"model":"x"}`, p),
		want{plugin.ActionDeny, plugin.ModeEnforce, "default/llm", "p", false})
	check(t, evaluate(t, "example.com", "/", ``, p),
		want{plugin.ActionAllow, plugin.ModeEnforce, "default/other", "p", false})

	// Across objects the most limiting default wins: enforce deny, audit deny, audit, allow.
	allowAll := section(t, "allow", "enforce", `default: {llm: allow, mcp: allow, other: allow}`)
	auditOther := section(t, "audit", "enforce", `default: {llm: allow, mcp: allow, other: audit}`)
	auditDeny := section(t, "audit-deny", "audit", `default: {llm: deny, mcp: allow, other: deny}`)
	enforceDeny := section(t, "enforce-deny", "enforce", `default: {llm: allow, mcp: allow, other: deny}`)
	tests := []struct {
		name     string
		sections []plugin.PolicySection
		want     want
	}{
		{"audit over allow", []plugin.PolicySection{allowAll, auditOther},
			want{plugin.ActionAllow, plugin.ModeEnforce, "default/other", "audit", false}},
		{"audit deny over audit", []plugin.PolicySection{auditOther, auditDeny, allowAll},
			want{plugin.ActionDeny, plugin.ModeAudit, "default/other", "audit-deny", true}},
		{"enforce deny over audit deny", []plugin.PolicySection{auditDeny, enforceDeny},
			want{plugin.ActionDeny, plugin.ModeEnforce, "default/other", "enforce-deny", false}},
	}
	for _, tt := range tests {
		check(t, evaluate(t, "example.com", "/", ``, tt.sections...), tt.want)
	}
}

func TestDenyWinsAcrossObjects(t *testing.T) {
	t.Parallel()
	managed := section(t, "managed", "audit", designHTTP)
	hand := section(t, "hand", "enforce", `
default: {llm: allow, mcp: allow, other: allow}
onUnavailable: deny
rules:
  - {name: no-sonnet, target: {llm: {model: ["claude-sonnet-*"]}}, action: deny}
`)
	allowAll := section(t, "allow", "enforce", `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - {name: anything-anthropic, target: {host: [api.anthropic.com]}, action: allow}
`)
	for _, order := range [][]plugin.PolicySection{{managed, hand, allowAll}, {allowAll, hand, managed}} {
		// The enforce deny beats the audit-mode allow of the managed object and the allow of the third.
		check(t, evaluate(t, "api.anthropic.com", "/v1/messages", `{"model":"claude-sonnet-4-5"}`, order...),
			want{plugin.ActionDeny, plugin.ModeEnforce, "no-sonnet", "hand", false})
		if got := FailPosture(order); got != v1alpha1.HTTPUnavailableDeny {
			t.Errorf("fail posture %q, want deny", got)
		}
	}
	// An enforce deny beats an audit deny whichever object comes first.
	openai := section(t, "e", "enforce", `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - {name: no-openai, target: {llm: {provider: [openai]}}, action: deny}
`)
	for _, order := range [][]plugin.PolicySection{{managed, openai}, {openai, managed}} {
		check(t, evaluate(t, "api.openai.com", "/v1/chat/completions", `{"model":"gpt-4o"}`, order...),
			want{plugin.ActionDeny, plugin.ModeEnforce, "no-openai", "e", false})
	}
	if got := FailPosture([]plugin.PolicySection{managed, openai}); got != v1alpha1.HTTPUnavailableAllow {
		t.Errorf("fail posture %q, want allow", got)
	}
}

func TestModelAppliesOnlyToRequestsWithOne(t *testing.T) {
	t.Parallel()
	p := section(t, "p", "enforce", `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - {name: no-sonnet, target: {llm: {model: ["claude-sonnet-*"]}}, action: deny}
  - name: anthropic-only
    target: {destClass: [modelProvider]}
    action: deny
    except: [{target: {llm: {provider: [anthropic], model: ["claude-*"]}}}]
`)
	// No model: the model-only deny does not apply, the except is judged on the provider.
	check(t, evaluate(t, "api.anthropic.com", "/v1/models", ``, p),
		want{plugin.ActionAllow, plugin.ModeEnforce, "default/llm", "p", false})
	check(t, evaluate(t, "api.openai.com", "/v1/models", ``, p),
		want{plugin.ActionDeny, plugin.ModeEnforce, "anthropic-only", "p", false})
	// With a model both apply.
	check(t, evaluate(t, "api.anthropic.com", "/v1/messages", `{"model":"claude-sonnet-4"}`, p),
		want{plugin.ActionDeny, plugin.ModeEnforce, "no-sonnet", "p", false})
	check(t, evaluate(t, "api.anthropic.com", "/v1/messages", `{"model":"claude-haiku-4"}`, p),
		want{plugin.ActionAllow, plugin.ModeEnforce, "default/llm", "p", false})
}

func TestRegionAndAccount(t *testing.T) {
	t.Parallel()
	p := section(t, "p", "enforce", `
default: {llm: deny, mcp: deny, other: allow}
rules:
  - {name: us, target: {llm: {region: ["us-*"]}}, action: allow}
  - {name: acct, target: {llm: {account: ["123456789012"]}}, action: allow}
`)
	// Region does not apply to a provider with no regions, so the rule matches nothing there.
	check(t, evaluate(t, "api.anthropic.com", "/v1/models", ``, p),
		want{plugin.ActionDeny, plugin.ModeEnforce, "default/llm", "p", false})
	check(t, evaluate(t, "bedrock-runtime.us-west-2.amazonaws.com", "/foundation-models", ``, p),
		want{plugin.ActionAllow, plugin.ModeEnforce, "us", "p", false})
	arn := "/model/" + url.PathEscape("arn:aws:bedrock:eu-west-1:123456789012:inference-profile/eu.anthropic.claude-3") + "/invoke"
	check(t, evaluate(t, "bedrock-runtime.eu-west-1.amazonaws.com", arn, ``, p),
		want{plugin.ActionAllow, plugin.ModeEnforce, "acct", "p", false})
	other := "/model/" + url.PathEscape("arn:aws:bedrock:eu-west-1:999999999999:inference-profile/eu.anthropic.claude-3") + "/invoke"
	check(t, evaluate(t, "bedrock-runtime.eu-west-1.amazonaws.com", other, ``, p),
		want{plugin.ActionDeny, plugin.ModeEnforce, "default/llm", "p", false})
}

// With no registry a model provider is plain other traffic.
func TestNoRegistry(t *testing.T) {
	t.Parallel()
	p := section(t, "p", "enforce", designHTTP)
	v := evaluateWith(t, New(nil), "api.openai.com", "/v1/chat/completions", `{"model":"gpt-4o"}`, p)
	check(t, v, want{plugin.ActionAllow, plugin.ModeEnforce, "default/other", "p", false})
	if v.Provider != "" || v.Model != "" {
		t.Errorf("classified with no registry: %+v", v)
	}
}

// A target with no predicate this gateway knows matches nothing.
func TestEmptyTargetMatchesNothing(t *testing.T) {
	t.Parallel()
	p := plugin.PolicySection{Mode: "enforce", HTTP: v1alpha1.HTTPSection{
		Default: v1alpha1.HTTPDefault{LLM: "allow", MCP: "allow", Other: "allow"},
		Rules: []v1alpha1.HTTPRule{
			{Name: "empty", Action: v1alpha1.ActionDeny},
			{Name: "empty-llm", Action: v1alpha1.ActionDeny, Target: v1alpha1.HTTPTarget{LLM: &v1alpha1.HTTPLLMTarget{}}},
			{Name: "lifted-by-empty", Action: v1alpha1.ActionDeny, Target: v1alpha1.HTTPTarget{Host: []string{"example.com"}},
				Except: []v1alpha1.HTTPException{{Target: &v1alpha1.HTTPTarget{}}}},
		},
	}}
	check(t, evaluate(t, "example.com", "/", ``, p), want{plugin.ActionDeny, plugin.ModeEnforce, "lifted-by-empty", "", false})
	check(t, evaluate(t, "api.openai.com", "/", ``, p), want{plugin.ActionAllow, plugin.ModeEnforce, "default/llm", "", false})
}

func TestClassify(t *testing.T) {
	t.Parallel()
	e := New(fakeRegistry{})
	tests := []struct {
		host, path, body, provider, model string
		has                               bool
	}{
		{"api.anthropic.com", "/v1/messages", `{"stream":true,"model":"claude-3"}`, "anthropic", "claude-3", true},
		{"api.anthropic.com", "/v1/models", ``, "anthropic", "", false},
		{"bedrock-runtime.us-east-1.amazonaws.com", "/model/a.b%3A0/invoke", `{"model":"x"}`, "bedrock", "a.b:0", true},
		{"example.com", "/", `{"model":"x"}`, "", "", false},
	}
	for _, tt := range tests {
		p, m, has := e.Classify(tt.host, tt.path, strings.NewReader(tt.body))
		if p != tt.provider || m != tt.model || has != tt.has {
			t.Errorf("Classify(%s%s) = %q %q %v", tt.host, tt.path, p, m, has)
		}
	}
}

func TestMatchHost(t *testing.T) {
	t.Parallel()
	tests := []struct {
		entry, host string
		want        bool
	}{
		{"api.anthropic.com", "api.anthropic.com", true},
		{"API.Anthropic.com.", "api.anthropic.com", true},
		{"*.openai.azure.com", "res.openai.azure.com", true},
		{"*.openai.azure.com", "a.b.openai.azure.com", true},
		{"*.openai.azure.com", "openai.azure.com", false},
		{"bedrock-runtime.*.amazonaws.com", "bedrock-runtime.us-east-1.amazonaws.com", true},
		{"bedrock-runtime.*.amazonaws.com", "bedrock-runtime.a.b.amazonaws.com", false},
		{"*.com", "example.com", false},
		{"api.*", "api.example", false},
		{"", "example.com", false},
		// IP literals: brackets, ports, spelling and the IPv4-mapped form do not matter.
		{"2001:db8::1", "[2001:db8::1]", true},
		{"2001:db8::1", "[2001:DB8:0::1]:443", true},
		{"[2001:db8::1]", "[2001:db8::1]:8443", true},
		{"10.0.0.1", "[::ffff:10.0.0.1]", true},
		{"::ffff:10.0.0.1", "10.0.0.1:80", true},
		{"2001:db8::1", "[2001:db8::2]", false},
		{"2001:db8::1", "2001-db8--1.example", false},
	}
	for _, tt := range tests {
		if got := matchHost(tt.entry, normalizeHost(tt.host)); got != tt.want {
			t.Errorf("matchHost(%q, %q) = %v", tt.entry, tt.host, got)
		}
	}
}

func TestGlob(t *testing.T) {
	t.Parallel()
	tests := []struct {
		p, s string
		want bool
	}{
		{"claude-*", "claude-3", true},
		{"claude-*", "Claude-3", true},
		{"claude-*", "gpt-4", false},
		{"*sonnet*", "claude-sonnet-4", true},
		{"a*a", "a", false},
		{"us-*-1", "us-east-1", true},
		{"exact", "exact", true},
		{"exact", "exactly", false},
	}
	for _, tt := range tests {
		if got := glob(tt.p, tt.s); got != tt.want {
			t.Errorf("glob(%q, %q) = %v", tt.p, tt.s, got)
		}
	}
}

func TestDenyResponse(t *testing.T) {
	t.Parallel()
	status, h, body := New(nil).DenyResponse("openai", plugin.Verdict{Rule: "no-openai"})
	if status != 403 || h.Get("Content-Type") != "application/json" || !strings.Contains(string(body), "no-openai") {
		t.Errorf("deny response %d %v %s", status, h, body)
	}
}

// The most limiting verdict wins across objects.
func TestAuditDenyAgainstEnforceDefault(t *testing.T) {
	t.Parallel()
	strict := section(t, "a", "enforce", `default: {llm: deny, mcp: deny, other: allow}`)
	auditDeny := section(t, "b", "audit", `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - {name: no-openai, target: {llm: {provider: [openai]}}, action: deny}
`)
	enforceDeny := section(t, "c", "enforce", `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - {name: no-openai-enforce, target: {llm: {provider: [openai]}}, action: deny}
`)
	allowOpenAI := section(t, "d", "audit", `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - {name: openai-ok, target: {host: [api.openai.com]}, action: allow}
`)
	auditDefault := section(t, "e", "audit", `default: {llm: deny, mcp: deny, other: allow}`)
	tests := []struct {
		name     string
		sections []plugin.PolicySection
		want     want
	}{
		{"enforce default deny beats audit deny", []plugin.PolicySection{strict, auditDeny},
			want{plugin.ActionDeny, plugin.ModeEnforce, "default/llm", "a", false}},
		{"the same in the other order", []plugin.PolicySection{auditDeny, strict},
			want{plugin.ActionDeny, plugin.ModeEnforce, "default/llm", "a", false}},
		{"audit default does not beat an audit deny rule", []plugin.PolicySection{auditDefault, auditDeny},
			want{plugin.ActionDeny, plugin.ModeAudit, "no-openai", "b", true}},
		{"enforce deny rule still wins", []plugin.PolicySection{strict, enforceDeny, auditDeny},
			want{plugin.ActionDeny, plugin.ModeEnforce, "no-openai-enforce", "c", false}},
		{"within one object too", []plugin.PolicySection{section(t, "f", "enforce", `
default: {llm: deny, mcp: deny, other: allow}
rules:
  - {name: no-openai, target: {llm: {provider: [openai]}}, action: deny, mode: audit}
`)}, want{plugin.ActionDeny, plugin.ModeEnforce, "default/llm", "f", false}},
		{"an allow beats the defaults", []plugin.PolicySection{strict, allowOpenAI},
			want{plugin.ActionAllow, plugin.ModeAudit, "openai-ok", "d", false}},
		{"with an allow, the audit deny rule stands over the defaults", []plugin.PolicySection{strict, allowOpenAI, auditDeny},
			want{plugin.ActionDeny, plugin.ModeAudit, "no-openai", "b", true}},
	}
	for _, tt := range tests {
		check(t, evaluate(t, "api.openai.com", "/v1/models", ``, tt.sections...), tt.want)
	}
}

// A default runs at its own mode, else spec.mode: an enforce other default blocks under an audit spec.mode.
func TestDefaultOwnMode(t *testing.T) {
	t.Parallel()
	confined := section(t, "p", "audit", `
default: {llm: deny, mcp: deny, other: deny}
defaultMode: {llm: audit, other: enforce}
rules:
  - {name: approvedDestinations/http-names, target: {host: [api.github.com]}, action: allow, mode: enforce}
`)
	check(t, evaluate(t, "example.com", "/", ``, confined),
		want{plugin.ActionDeny, plugin.ModeEnforce, "default/other", "p", false})
	check(t, evaluate(t, "api.github.com", "/", ``, confined),
		want{plugin.ActionAllow, plugin.ModeEnforce, "approvedDestinations/http-names", "p", false})
	check(t, evaluate(t, "api.anthropic.com", "/v1/messages", `{"model":"x"}`, confined),
		want{plugin.ActionDeny, plugin.ModeAudit, "default/llm", "p", true})
	// mcp has no mode of its own here, so it runs at spec.mode.
	check(t, evaluateMCP(t, "mcp.example.com", calls(call("tools/list", "1")), false, confined),
		want{plugin.ActionDeny, plugin.ModeAudit, "default/mcp", "p", true})

	// An audit default only records under an enforce spec.mode.
	recorded := section(t, "q", "enforce", `
default: {llm: allow, mcp: allow, other: deny}
defaultMode: {other: audit}
`)
	check(t, evaluate(t, "example.com", "/", ``, recorded),
		want{plugin.ActionDeny, plugin.ModeAudit, "default/other", "q", true})

	// Policy off still wins over a default's own mode.
	off := section(t, "off", "off", `
default: {llm: deny, mcp: deny, other: deny}
defaultMode: {llm: enforce, mcp: enforce, other: enforce}
`)
	if v := evaluate(t, "example.com", "/", ``, off); v.Action != "" {
		t.Errorf("a policy in mode off decided: %+v", v)
	}
}

// An object with no http section takes no part in the verdict.
func TestNoHTTPSectionIsNotActive(t *testing.T) {
	t.Parallel()
	empty := plugin.PolicySection{Ref: plugin.PolicyRef{UID: "kernel-only"}, Mode: "enforce"}
	v := evaluate(t, "example.com", "/", ``, empty)
	if v.Action != "" || v.PolicyUID != "" {
		t.Errorf("an object with no http section decided: %+v", v)
	}
	p := section(t, "p", "audit", `default: {llm: allow, mcp: allow, other: audit}`)
	for _, order := range [][]plugin.PolicySection{{empty, p}, {p, empty}} {
		check(t, evaluate(t, "example.com", "/", ``, order...),
			want{plugin.ActionAllow, plugin.ModeAudit, "default/other", "p", false})
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("encoded") }

func TestUnreadableModel(t *testing.T) {
	t.Parallel()
	managed := section(t, "managed", "audit", designHTTP)
	noOpus := section(t, "no-opus", "enforce", `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - {name: no-opus, target: {llm: {model: ["claude-opus-*"]}}, action: deny}
`)
	confined := want{plugin.ActionDeny, plugin.ModeAudit, confine, "managed", true}
	passes := want{plugin.ActionAllow, plugin.ModeAudit, models, "managed", false}
	opusDenied := want{plugin.ActionDeny, plugin.ModeEnforce, "no-opus", "no-opus", false}
	opusPasses := want{plugin.ActionAllow, plugin.ModeEnforce, "default/llm", "no-opus", false}
	long := `{"model":"claude-` + strings.Repeat("x", maxModelLen) + `"}`
	tests := []struct {
		name, host, path string
		body             io.Reader
		unknown          bool
		managed, opus    want
	}{
		{"model not a string", "api.anthropic.com", "/v1/messages", strings.NewReader(`{"model":42}`), true, confined, opusDenied},
		{"model over the length cap", "api.anthropic.com", "/v1/messages", strings.NewReader(long), true, confined, opusDenied},
		{"body not JSON", "api.anthropic.com", "/v1/messages", strings.NewReader("\x1f\x8b\x08\x00"), true, confined, opusDenied},
		{"body cut short", "api.anthropic.com", "/v1/messages", strings.NewReader(`{"model":"claude-3"`), true, confined, opusDenied},
		{"body that fails to read", "api.anthropic.com", "/v1/messages", failingReader{}, true, confined, opusDenied},
		{"no body: judged on provider", "api.anthropic.com", "/v1/models", nil, false, passes, opusPasses},
		{"empty body: judged on provider", "api.anthropic.com", "/v1/models", strings.NewReader(""), false, passes, opusPasses},
		{"blank model is no model", "api.anthropic.com", "/v1/messages", strings.NewReader(`{"model":"  "}`), false, passes, opusPasses},
		{"JSON with no model", "api.anthropic.com", "/v1/files", strings.NewReader(`{"purpose":"x"}`), false, passes, opusPasses},
		{"model in the path wins over an unreadable body", "bedrock-runtime.us-east-1.amazonaws.com",
			"/model/anthropic.claude-3/invoke", failingReader{}, false, passes, opusPasses},
	}
	e := New(fakeRegistry{})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, model, has := e.Classify(tt.host, tt.path, tt.body)
			if got := has && model == ""; got != tt.unknown {
				t.Fatalf("Classify gave model %q hasModel %v, want unknown=%v", model, has, tt.unknown)
			}
			if model != strings.TrimSpace(model) {
				t.Errorf("model %q not trimmed", model)
			}
			for _, c := range []struct {
				s plugin.PolicySection
				w want
			}{{managed, tt.managed}, {noOpus, tt.opus}} {
				v := e.Evaluate(context.Background(), plugin.Request{Host: tt.host, Path: tt.path, Model: model, HasModel: has,
					Sections: []plugin.PolicySection{c.s}})
				check(t, v, c.w)
			}
		})
	}
}

func TestAccountScoping(t *testing.T) {
	t.Parallel()
	p := section(t, "p", "enforce", `
default: {llm: deny, mcp: deny, other: allow}
rules:
  - {name: acct, target: {llm: {provider: [anthropic, bedrock], account: ["123456789012"]}}, action: allow}
`)
	d := section(t, "d", "enforce", `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - {name: not-this-account, target: {llm: {account: ["999999999999"]}}, action: deny}
`)
	arn := func(account string) string {
		return "/model/" + url.PathEscape("arn:aws:bedrock:us-east-1:"+account+":inference-profile/us.anthropic.claude-3") + "/invoke"
	}
	allowed := want{plugin.ActionAllow, plugin.ModeEnforce, "acct", "p", false}
	denied := want{plugin.ActionDeny, plugin.ModeEnforce, "default/llm", "p", false}
	accountDeny := want{plugin.ActionDeny, plugin.ModeEnforce, "not-this-account", "d", false}
	passes := want{plugin.ActionAllow, plugin.ModeEnforce, "default/llm", "d", false}
	bedrock := "bedrock-runtime.us-east-1.amazonaws.com"
	tests := []struct {
		name, host, path, body string
		allow, deny            want
	}{
		{"account does not apply to anthropic", "api.anthropic.com", "/v1/messages", `{"model":"claude-3"}`, allowed, passes},
		{"bedrock ARN in the account", bedrock, arn("123456789012"), ``, allowed, passes},
		{"bedrock ARN in another account", bedrock, arn("555555555555"), ``, denied, passes},
		{"bedrock ARN in the denied account", bedrock, arn("999999999999"), ``, denied, accountDeny},
		{"bedrock model with no account is unknown", bedrock, "/model/anthropic.claude-3/invoke", ``, denied, accountDeny},
		{"bedrock unreadable model is unknown", bedrock, "/converse", `{"model":7}`, denied, accountDeny},
		{"bedrock listing: no model, account does not apply", bedrock, "/foundation-models", ``, allowed, passes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			check(t, evaluate(t, tt.host, tt.path, tt.body, p), tt.allow)
			check(t, evaluate(t, tt.host, tt.path, tt.body, d), tt.deny)
		})
	}
}

// emptyField names no body field, so the evaluator falls back to "model".
type emptyField struct{ fakeRegistry }

func (emptyField) BodyModelField(string, string) string { return "" }

func TestEmptyBodyModelFieldFallsBack(t *testing.T) {
	t.Parallel()
	_, model, has := New(emptyField{}).Classify("api.anthropic.com", "/v1/messages", strings.NewReader(`{"model":"claude-x"}`))
	if !has || model != "claude-x" {
		t.Fatalf("got %q %v", model, has)
	}
}

// shapedRegistry knows one provider and its overload answer.
type shapedRegistry struct{ noRegistry }

func (shapedRegistry) Endpoint(host string) (Endpoint, bool) {
	return Endpoint{Provider: "p"}, host == "api.p.example"
}

func (shapedRegistry) OverloadResponse(provider, message string) (int, http.Header, []byte, bool) {
	return 529, http.Header{"X-Shape": {provider}}, []byte(message), provider == "p"
}

func TestOverloadResponse(t *testing.T) {
	t.Parallel()
	st, h, body := OverloadResponse(shapedRegistry{}, "API.P.example.:443")
	if st != 529 || h.Get("X-Shape") != "p" || string(body) != OverloadMessage {
		t.Errorf("known provider: %d %v %s", st, h, body)
	}
	for _, tt := range []struct {
		name string
		r    Registry
		host string
	}{
		{"unknown host", shapedRegistry{}, "example.com"},
		{"registry without shapes", noRegistry{}, "api.p.example"},
		{"no registry", nil, "api.p.example"},
	} {
		st, h, body := OverloadResponse(tt.r, tt.host)
		if st != http.StatusServiceUnavailable || h.Get("Content-Type") != "application/json" || h.Get("Retry-After") != "2" || !strings.Contains(string(body), "sandbox_gateway_overloaded") {
			t.Errorf("%s: %d %v %s", tt.name, st, h, body)
		}
	}
}
