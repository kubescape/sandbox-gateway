package providers_test

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
	"github.com/kubescape/sandbox-gateway/pkg/providers"
	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"sigs.k8s.io/yaml"
)

func TestEndpoint(t *testing.T) {
	t.Parallel()
	tests := []struct {
		host string
		want evaluator.Endpoint
		ok   bool
	}{
		{"api.anthropic.com", evaluator.Endpoint{Provider: "anthropic"}, true},
		{"api.openai.com:443", evaluator.Endpoint{Provider: "openai"}, true},
		{"bedrock-runtime.eu-west-1.amazonaws.com", evaluator.Endpoint{Provider: "bedrock", Region: "eu-west-1", Regional: true, AccountScoped: true}, true},
		{"bedrock.eu-west-1.amazonaws.com", evaluator.Endpoint{}, false},
		{"example.com", evaluator.Endpoint{}, false},
	}
	for _, tt := range tests {
		got, ok := providers.Registry{}.Endpoint(tt.host)
		if ok != tt.ok || got != tt.want {
			t.Errorf("%s: got %+v %v, want %+v %v", tt.host, got, ok, tt.want, tt.ok)
		}
	}
}

// managed is the compiler's M1+M2 output for anthropic, openai and bedrock in
// us-east-1, limited to claude and gpt-4o models.
const managed = `
default: {llm: deny, mcp: deny, other: audit}
onUnavailable: allow
rules:
  - name: approvedModelProviders/http-confine
    target: {destClass: [modelProvider]}
    action: deny
    except:
      - target: {llm: {provider: [anthropic, bedrock], region: [us-east-1], model: ["claude-*"]}}
      - target: {llm: {provider: [openai], model: ["gpt-4o*"]}}
    origin: http/M1+M2
  - name: approvedModelProviders/http-models
    target: {destClass: [modelProvider], llm: {provider: [anthropic, bedrock, openai], region: [us-east-1]}}
    action: allow
    origin: http/M1+M2
`

// hostAllow is an approvedDestinations allow that names the provider hosts.
const hostAllow = `
default: {llm: deny, mcp: deny, other: deny}
rules:
  - name: approvedDestinations/http-names
    target: {host: [api.anthropic.com, api.openai.com, "bedrock-runtime.us-east-1.amazonaws.com"]}
    action: allow
    origin: http/E1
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
	return plugin.PolicySection{Ref: plugin.PolicyRef{UID: uid, Generation: 2}, Mode: mode, HTTP: h}
}

func decide(method, host, path, body string, sections ...plugin.PolicySection) plugin.Verdict {
	e := evaluator.New(providers.Registry{})
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	_, model, has := e.Classify(host, path, r)
	return e.Evaluate(context.Background(), plugin.Request{Host: host, Method: method, Path: path, Model: model, HasModel: has, Sections: sections})
}

// An approved and an unapproved model on one approved host that a host allow
// also names: the host allow never lifts the model limit, in either mode.
func TestModelLimitOnHostAllowedProvider(t *testing.T) {
	t.Parallel()
	calls := []struct {
		name, host, path, body, provider string
		approved                         bool
	}{
		{"anthropic approved", "api.anthropic.com", "/v1/messages", `{"model":"claude-sonnet-4-5"}`, "anthropic", true},
		{"anthropic another claude", "api.anthropic.com", "/v1/messages", `{"model":"claude-opus-4-1-20250805"}`, "anthropic", true},
		{"anthropic unapproved", "api.anthropic.com", "/v1/messages", `{"model":"gpt-4o"}`, "anthropic", false},
		{"openai approved", "api.openai.com", "/v1/chat/completions", `{"model":"gpt-4o-mini"}`, "openai", true},
		{"openai unapproved", "api.openai.com", "/v1/responses", `{"model":"o3"}`, "openai", false},
		{"bedrock approved, model from the path", "bedrock-runtime.us-east-1.amazonaws.com",
			"/model/us.anthropic.claude-sonnet-4-5-20250929-v1%3A0/converse", `{}`, "bedrock", true},
		{"bedrock unapproved, model from the path", "bedrock-runtime.us-east-1.amazonaws.com",
			"/model/meta.llama3-70b-instruct-v1%3A0/invoke", `{"model":"claude-sonnet-4-5"}`, "bedrock", false},
	}
	for _, mode := range []string{"audit", "enforce"} {
		sections := []plugin.PolicySection{section(t, "hosts", mode, hostAllow), section(t, "managed", mode, managed)}
		for _, c := range calls {
			v := decide("POST", c.host, c.path, c.body, sections...)
			if v.Provider != c.provider {
				t.Errorf("%s/%s: provider %q, want %q", mode, c.name, v.Provider, c.provider)
			}
			if c.approved {
				if v.Action != plugin.ActionAllow || v.WouldDeny {
					t.Errorf("%s/%s: want an allow, got %+v", mode, c.name, v)
				}
				continue
			}
			if v.Action != plugin.ActionDeny || v.Mode != mode || v.WouldDeny != (mode == "audit") ||
				v.Rule != "approvedModelProviders/http-confine" || v.Origin != "http/M1+M2" || v.PolicyUID != "managed" {
				t.Errorf("%s/%s: want the confine deny, got %+v", mode, c.name, v)
			}
		}
	}
}

// A request with no model is judged on provider and region.
func TestNoModelJudgedOnProviderAndRegion(t *testing.T) {
	t.Parallel()
	p := section(t, "managed", "enforce", managed)
	for _, c := range []struct {
		name, host, path string
		action           string
	}{
		{"anthropic model listing", "api.anthropic.com", "/v1/models", plugin.ActionAllow},
		{"openai file upload", "api.openai.com", "/v1/files", plugin.ActionAllow},
		{"bedrock listing in the approved region", "bedrock-runtime.us-east-1.amazonaws.com", "/async-invoke", plugin.ActionAllow},
		{"bedrock in another region", "bedrock-runtime.us-west-2.amazonaws.com", "/async-invoke", plugin.ActionDeny},
		{"unapproved provider", "api.mistral.ai", "/v1/models", plugin.ActionDeny},
	} {
		v := decide("GET", c.host, c.path, "", p)
		if v.Action != c.action {
			t.Errorf("%s: got %+v, want %s", c.name, v, c.action)
		}
	}
}

// Bedrock StartAsyncInvoke names its model in modelId, not model.
func TestBedrockAsyncInvokeModel(t *testing.T) {
	t.Parallel()
	p := section(t, "managed", "enforce", managed)
	host := "bedrock-runtime.us-east-1.amazonaws.com"
	v := decide("POST", host, "/async-invoke", `{"modelId":"meta.llama3-70b-instruct-v1:0","modelInput":{}}`, p)
	if v.Action != plugin.ActionDeny || v.Model != "meta.llama3-70b-instruct-v1:0" {
		t.Errorf("unapproved async model: %+v", v)
	}
	if v := decide("POST", host, "/async-invoke", `{"modelId":"anthropic.claude-sonnet-4-5-20250929-v1:0"}`, p); v.Action != plugin.ActionAllow {
		t.Errorf("approved async model: %+v", v)
	}
	if v := decide("POST", host, "/async-invoke", `{"modelId":42}`, p); v.Action != plugin.ActionDeny {
		t.Errorf("unreadable async model: %+v", v)
	}
}

func TestAzureDeploymentIsTheModel(t *testing.T) {
	t.Parallel()
	p := section(t, "managed", "enforce", `
default: {llm: deny, mcp: deny, other: allow}
rules:
  - {name: m, target: {llm: {provider: [azure-openai], model: ["gpt-4o*"]}}, action: allow}
`)
	host := "myres.openai.azure.com"
	if v := decide("POST", host, "/openai/deployments/gpt-4o-prod/chat/completions", `{"model":"anything"}`, p); v.Action != plugin.ActionAllow {
		t.Errorf("deployment named after its model: %+v", v)
	}
	if v := decide("POST", host, "/openai/deployments/team-chat/chat/completions", `{"model":"gpt-4o"}`, p); v.Action != plugin.ActionDeny {
		t.Errorf("deployment the body cannot override: %+v", v)
	}
}
